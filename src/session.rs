use std::borrow::Cow;
use std::collections::HashSet;

use crate::ast::{
    BinaryOp, CreateTableStmt, DeleteStmt, Expr, ExprKind, InsertStmt, SelectItem, SelectStmt,
    SortDirection, Statement, UpdateStmt, WhereEq,
};
use crate::catalog::{Catalog, ColumnDef, Table, TableSchema, TableStorage};
use crate::error::{ErrorCategory, SqlError};
use crate::parser::parse_statement;
use crate::types::{ColumnMeta, ColumnType, QueryOutput, Value};

/// Session configuration controlling SQL mode, row-count mode, and parser bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Enforce strict integer range and VARCHAR length checks (default: `true`).
    pub strict_mode: bool,
    /// When `true`, `UPDATE` reports matched rows as `affected_rows` (matching `mysql2`'s
    /// `CLIENT_FOUND_ROWS`). When `false`, `UPDATE` reports changed rows (matching MySQL CLI).
    pub found_rows: bool,
    /// When `false` (MySQL default), `\` starts an escape sequence in single-quoted strings.
    /// When `true` (`NO_BACKSLASH_ESCAPES`), `\` is a literal character.
    pub no_backslash_escapes: bool,
    /// Maximum allowed SQL statement length in bytes (default: `4096`).
    pub max_sql_bytes: usize,
    /// Maximum allowed expression nesting depth (default: `24`).
    pub max_nesting: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            strict_mode: true,
            found_rows: false,
            no_backslash_escapes: false,
            max_sql_bytes: 4096,
            max_nesting: 24,
        }
    }
}

/// Stateful in-memory SQL execution session.
///
/// CLI, native Rust callers, and future protocol adapters all execute statements through this API.
#[derive(Debug, Clone)]
pub struct Session {
    config: SessionConfig,
    catalog: Catalog,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self::with_config(SessionConfig::default())
    }

    pub fn with_config(config: SessionConfig) -> Self {
        Self {
            config,
            catalog: Catalog::new(),
        }
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut SessionConfig {
        &mut self.config
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Clears all tables while preserving the current `SessionConfig`.
    pub fn reset(&mut self) {
        self.catalog.clear();
    }

    /// Parses, binds, validates, and executes a single SQL statement without parameters.
    pub fn execute_one(&mut self, sql: &str) -> Result<QueryOutput, SqlError> {
        self.execute_with_params(sql, &[])
    }

    /// Parses, binds, validates, and executes a single SQL statement with positional `?` parameters.
    pub fn execute_with_params(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let stmt = parse_statement(sql, &self.config)?;
        self.execute_statement(&stmt, params)
    }

    /// Executes an already-parsed statement against the session catalog.
    pub fn execute_statement(
        &mut self,
        stmt: &Statement<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        match stmt {
            Statement::Select(s) => self.exec_select(s, params),
            Statement::CreateTable(c) => self.exec_create_table(c),
            Statement::Insert(i) => self.exec_insert(i, params),
            Statement::Update(u) => self.exec_update(u, params),
            Statement::Delete(d) => self.exec_delete(d, params),
        }
    }

    fn exec_create_table(&mut self, stmt: &CreateTableStmt<'_>) -> Result<QueryOutput, SqlError> {
        if self.catalog.get_table(stmt.table.name.as_ref()).is_ok() {
            return Err(SqlError::duplicate_table(
                stmt.table.name.as_ref(),
                Some(stmt.table.span),
            ));
        }

        let mut seen_cols: Vec<String> = Vec::with_capacity(stmt.columns.len());
        let mut columns: Vec<ColumnDef> = Vec::with_capacity(stmt.columns.len());
        let mut pk_index: Option<usize> = None;

        for (idx, col) in stmt.columns.iter().enumerate() {
            let name = col.name.name.as_ref();
            if seen_cols.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                return Err(SqlError::duplicate_column(name, Some(col.name.span)));
            }
            if col.primary_key {
                if pk_index.is_some() {
                    return Err(SqlError::multiple_primary_keys(Some(col.name.span)));
                }
                pk_index = Some(idx);
            }
            seen_cols.push(name.to_owned());
            columns.push(ColumnDef {
                name: name.to_owned(),
                col_type: col.col_type,
                not_null: col.not_null,
                primary_key: col.primary_key,
            });
        }

        let schema = TableSchema {
            name: stmt.table.name.as_ref().to_owned(),
            columns,
            pk_index,
        };
        self.catalog.create_table(schema)?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_select(
        &self,
        stmt: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let Some(from_ident) = &stmt.from else {
            // Scalar SELECT without FROM.
            let mut columns = Vec::with_capacity(stmt.projection.len());
            let mut row = Vec::with_capacity(stmt.projection.len());
            for item in &stmt.projection {
                let meta = resolve_select_meta(item, None, params)?;
                let val = eval_projected_value(&item.expr, None, params, "field list")?;
                columns.push(meta);
                row.push(val);
            }
            return Ok(QueryOutput::Rows {
                columns,
                rows: vec![row],
            });
        };

        let table = self
            .catalog
            .get_table(from_ident.name.as_ref())
            .map_err(|_| {
                SqlError::unknown_table(from_ident.name.as_ref(), Some(from_ident.span))
            })?;
        let schema = &table.schema;

        // Validate projection and build column metadata upfront (preserved even on empty results).
        let mut columns = Vec::with_capacity(stmt.projection.len());
        for item in &stmt.projection {
            columns.push(resolve_select_meta(item, Some(schema), params)?);
        }

        // Validate ORDER BY column upfront (even if WHERE matches 0 rows).
        let order_col_idx = match &stmt.order_by {
            Some(ob) => {
                let (idx, _) = schema.find_column(ob.column.name.as_ref()).ok_or_else(|| {
                    SqlError::unknown_column(
                        ob.column.name.as_ref(),
                        "order clause",
                        Some(ob.column.span),
                    )
                })?;
                Some((idx, ob.direction))
            }
            None => None,
        };

        // Bind WHERE clause upfront (validating column names and expression types).
        let bound_where = match &stmt.where_clause {
            Some(w) => Some(bind_where(w, schema, params)?),
            None => None,
        };

        // Collect matching row references.
        let mut matched: Vec<&[Value]> = Vec::new();
        collect_matching_rows(table, bound_where.as_ref(), params, &mut matched)?;

        // Sort if ORDER BY is requested and more than 1 row matched.
        if let Some((sort_idx, direction)) = order_col_idx
            && matched.len() > 1
        {
            let already_pk_asc = direction == SortDirection::Asc
                && matches!(
                    &table.storage,
                    TableStorage::IntPk { pk_col, .. } | TableStorage::VarcharPk { pk_col, .. }
                        if *pk_col == sort_idx
                );
            if !already_pk_asc {
                matched.sort_by(|a, b| match direction {
                    SortDirection::Asc => a[sort_idx].cmp(&b[sort_idx]),
                    SortDirection::Desc => b[sort_idx].cmp(&a[sort_idx]),
                });
            }
        }

        // Evaluate projection for every matched row.
        let mut rows = Vec::with_capacity(matched.len());
        for row_slice in matched {
            let mut out_row = Vec::with_capacity(stmt.projection.len());
            for item in &stmt.projection {
                out_row.push(eval_projected_value(
                    &item.expr,
                    Some((schema, row_slice)),
                    params,
                    "field list",
                )?);
            }
            rows.push(out_row);
        }

        Ok(QueryOutput::Rows { columns, rows })
    }

    fn exec_insert(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let table = self
            .catalog
            .get_table(stmt.table.name.as_ref())
            .map_err(|_| {
                SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
            })?;
        let schema = &table.schema;

        // Resolve target columns and reject unknown or duplicate target columns.
        let mut target_indices = Vec::with_capacity(stmt.columns.len());
        let mut col_present = vec![false; schema.columns.len()];
        for ident in &stmt.columns {
            let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
            })?;
            if col_present[idx] {
                return Err(SqlError::duplicate_insert_column(
                    ident.name.as_ref(),
                    Some(ident.span),
                ));
            }
            col_present[idx] = true;
            target_indices.push(idx);
        }

        // Verify all required (NOT NULL / PRIMARY KEY) columns are supplied.
        for (idx, col) in schema.columns.iter().enumerate() {
            if col.not_null && !col_present[idx] {
                return Err(SqlError::missing_required_field(&col.name));
            }
        }

        // Validate and stage ALL rows before mutating the table (atomic multi-row INSERT).
        let mut staged_rows: Vec<Vec<Value>> = Vec::with_capacity(stmt.rows.len());
        let check_batch_dups = stmt.rows.len() > 1;
        let mut batch_int_pks: Option<HashSet<i32>> = None;
        let mut batch_str_pks: Option<HashSet<String>> = None;

        for (row_offset, exprs) in stmt.rows.iter().enumerate() {
            let row_num = row_offset + 1;
            if exprs.len() != target_indices.len() {
                return Err(SqlError::column_count_mismatch(row_num));
            }

            let mut row = vec![Value::Null; schema.columns.len()];
            for (&col_idx, expr) in target_indices.iter().zip(exprs.iter()) {
                let eval_val = eval_expr(expr, None, params, "field list")?;
                row[col_idx] = coerce_for_column(
                    eval_val,
                    &schema.columns[col_idx],
                    row_num,
                    self.config.strict_mode,
                )?;
            }

            // Check primary key against existing table rows and earlier rows in this batch.
            match &table.storage {
                TableStorage::IntPk { pk_col, rows } => {
                    let Value::Int(pk) = row[*pk_col] else {
                        unreachable!("validated INT primary key");
                    };
                    if rows.contains_key(&pk) {
                        return Err(SqlError::duplicate_primary_key(
                            &schema.name,
                            &pk.to_string(),
                        ));
                    }
                    if check_batch_dups {
                        let set = batch_int_pks
                            .get_or_insert_with(|| HashSet::with_capacity(stmt.rows.len()));
                        if !set.insert(pk) {
                            return Err(SqlError::duplicate_primary_key(
                                &schema.name,
                                &pk.to_string(),
                            ));
                        }
                    }
                }
                TableStorage::VarcharPk { pk_col, rows } => {
                    let Value::Text(ref pk) = row[*pk_col] else {
                        unreachable!("validated VARCHAR primary key");
                    };
                    if rows.contains_key(pk.as_str()) {
                        return Err(SqlError::duplicate_primary_key(&schema.name, pk));
                    }
                    if check_batch_dups {
                        let set = batch_str_pks
                            .get_or_insert_with(|| HashSet::with_capacity(stmt.rows.len()));
                        if !set.insert(pk.clone()) {
                            return Err(SqlError::duplicate_primary_key(&schema.name, pk));
                        }
                    }
                }
                TableStorage::Heap { .. } => {}
            }

            staged_rows.push(row);
        }

        // All rows validated; commit atomically.
        let inserted = staged_rows.len() as u64;
        let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
        match &mut table_mut.storage {
            TableStorage::IntPk { pk_col, rows } => {
                let pk_col = *pk_col;
                for row in staged_rows {
                    let Value::Int(pk) = row[pk_col] else {
                        unreachable!();
                    };
                    rows.insert(pk, row);
                }
            }
            TableStorage::VarcharPk { pk_col, rows } => {
                let pk_col = *pk_col;
                for row in staged_rows {
                    let Value::Text(pk) = row[pk_col].clone() else {
                        unreachable!();
                    };
                    rows.insert(pk, row);
                }
            }
            TableStorage::Heap { rows } => {
                rows.extend(staged_rows);
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        })
    }

    fn exec_update(
        &mut self,
        stmt: &UpdateStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let table = self
            .catalog
            .get_table(stmt.table.name.as_ref())
            .map_err(|_| {
                SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
            })?;
        let schema = &table.schema;

        // Resolve assignment targets and validate every RHS expression column reference upfront.
        let mut target_cols = Vec::with_capacity(stmt.assignments.len());
        for assign in &stmt.assignments {
            let (idx, _) = schema
                .find_column(assign.column.name.as_ref())
                .ok_or_else(|| {
                    SqlError::unknown_column(
                        assign.column.name.as_ref(),
                        "field list",
                        Some(assign.column.span),
                    )
                })?;
            validate_expr_columns(&assign.value, Some(schema), params, "field list")?;
            target_cols.push(idx);
        }

        let bound_where = match &stmt.where_clause {
            Some(w) => Some(bind_where(w, schema, params)?),
            None => None,
        };

        let strict_mode = self.config.strict_mode;

        // Validate and stage all updated rows before mutating any row.
        match &table.storage {
            TableStorage::IntPk { pk_col, rows } => {
                let pk_col = *pk_col;
                let mut matched_keys: Vec<i32> = Vec::new();
                collect_matching_int_pks(
                    schema,
                    pk_col,
                    rows,
                    bound_where.as_ref(),
                    params,
                    &mut matched_keys,
                )?;

                let mut updates: Vec<(i32, i32, Vec<Value>, bool)> =
                    Vec::with_capacity(matched_keys.len());
                let mut pk_changed_any = false;
                for (i, &old_pk) in matched_keys.iter().enumerate() {
                    let old_row = &rows[&old_pk];
                    let mut new_row = old_row.clone();
                    for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                        let eval_val = eval_expr(
                            &assign.value,
                            Some((schema, old_row.as_slice())),
                            params,
                            "field list",
                        )?;
                        new_row[col_idx] = coerce_for_column(
                            eval_val,
                            &schema.columns[col_idx],
                            i + 1,
                            strict_mode,
                        )?;
                    }
                    let Value::Int(new_pk) = new_row[pk_col] else {
                        unreachable!();
                    };
                    if new_pk != old_pk {
                        pk_changed_any = true;
                    }
                    let changed = new_row != *old_row;
                    updates.push((old_pk, new_pk, new_row, changed));
                }

                // If any PK changed, validate no collisions with remaining or updated keys.
                if pk_changed_any {
                    let removed: HashSet<i32> = updates.iter().map(|(old, _, _, _)| *old).collect();
                    let mut new_set: HashSet<i32> = HashSet::with_capacity(updates.len());
                    for &(_, new_pk, _, _) in &updates {
                        if !new_set.insert(new_pk)
                            || (!removed.contains(&new_pk) && rows.contains_key(&new_pk))
                        {
                            return Err(SqlError::duplicate_primary_key(
                                &schema.name,
                                &new_pk.to_string(),
                            ));
                        }
                    }
                }

                let matched_rows = updates.len() as u64;
                let changed_rows = updates.iter().filter(|(_, _, _, ch)| *ch).count() as u64;
                let affected_rows = if self.config.found_rows {
                    matched_rows
                } else {
                    changed_rows
                };

                // Apply staged mutations.
                let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                let TableStorage::IntPk { rows, .. } = &mut table_mut.storage else {
                    unreachable!();
                };
                if pk_changed_any {
                    for &(old_pk, _, _, _) in &updates {
                        rows.remove(&old_pk);
                    }
                    for (_, new_pk, new_row, _) in updates {
                        rows.insert(new_pk, new_row);
                    }
                } else {
                    for (old_pk, _, new_row, changed) in updates {
                        if changed {
                            rows.insert(old_pk, new_row);
                        }
                    }
                }

                Ok(QueryOutput::Exec {
                    matched_rows,
                    changed_rows,
                    affected_rows,
                })
            }
            TableStorage::VarcharPk { pk_col, rows } => {
                let pk_col = *pk_col;
                let mut matched_keys: Vec<String> = Vec::new();
                collect_matching_str_pks(
                    schema,
                    pk_col,
                    rows,
                    bound_where.as_ref(),
                    params,
                    &mut matched_keys,
                )?;

                let mut updates: Vec<(String, String, Vec<Value>, bool)> =
                    Vec::with_capacity(matched_keys.len());
                let mut pk_changed_any = false;
                for (i, old_pk) in matched_keys.iter().enumerate() {
                    let old_row = &rows[old_pk.as_str()];
                    let mut new_row = old_row.clone();
                    for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                        let eval_val = eval_expr(
                            &assign.value,
                            Some((schema, old_row.as_slice())),
                            params,
                            "field list",
                        )?;
                        new_row[col_idx] = coerce_for_column(
                            eval_val,
                            &schema.columns[col_idx],
                            i + 1,
                            strict_mode,
                        )?;
                    }
                    let Value::Text(ref new_pk) = new_row[pk_col] else {
                        unreachable!();
                    };
                    if new_pk != old_pk {
                        pk_changed_any = true;
                    }
                    let changed = new_row != *old_row;
                    updates.push((old_pk.clone(), new_pk.clone(), new_row, changed));
                }

                if pk_changed_any {
                    let removed: HashSet<&str> =
                        updates.iter().map(|(old, _, _, _)| old.as_str()).collect();
                    let mut new_set: HashSet<&str> = HashSet::with_capacity(updates.len());
                    for (_, new_pk, _, _) in &updates {
                        if !new_set.insert(new_pk.as_str())
                            || (!removed.contains(new_pk.as_str())
                                && rows.contains_key(new_pk.as_str()))
                        {
                            return Err(SqlError::duplicate_primary_key(&schema.name, new_pk));
                        }
                    }
                }

                let matched_rows = updates.len() as u64;
                let changed_rows = updates.iter().filter(|(_, _, _, ch)| *ch).count() as u64;
                let affected_rows = if self.config.found_rows {
                    matched_rows
                } else {
                    changed_rows
                };

                let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                let TableStorage::VarcharPk { rows, .. } = &mut table_mut.storage else {
                    unreachable!();
                };
                if pk_changed_any {
                    for (old_pk, _, _, _) in &updates {
                        rows.remove(old_pk.as_str());
                    }
                    for (_, new_pk, new_row, _) in updates {
                        rows.insert(new_pk, new_row);
                    }
                } else {
                    for (old_pk, _, new_row, changed) in updates {
                        if changed {
                            rows.insert(old_pk, new_row);
                        }
                    }
                }

                Ok(QueryOutput::Exec {
                    matched_rows,
                    changed_rows,
                    affected_rows,
                })
            }
            TableStorage::Heap { rows } => {
                let mut updates: Vec<(usize, Vec<Value>, bool)> = Vec::new();
                for (row_idx, old_row) in rows.iter().enumerate() {
                    if row_matches(schema, old_row, bound_where.as_ref(), params)? {
                        let mut new_row = old_row.clone();
                        let row_num = updates.len() + 1;
                        for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                            let eval_val = eval_expr(
                                &assign.value,
                                Some((schema, old_row.as_slice())),
                                params,
                                "field list",
                            )?;
                            new_row[col_idx] = coerce_for_column(
                                eval_val,
                                &schema.columns[col_idx],
                                row_num,
                                strict_mode,
                            )?;
                        }
                        let changed = new_row != *old_row;
                        updates.push((row_idx, new_row, changed));
                    }
                }

                let matched_rows = updates.len() as u64;
                let changed_rows = updates.iter().filter(|(_, _, ch)| *ch).count() as u64;
                let affected_rows = if self.config.found_rows {
                    matched_rows
                } else {
                    changed_rows
                };

                let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                let TableStorage::Heap { rows } = &mut table_mut.storage else {
                    unreachable!();
                };
                for (idx, new_row, changed) in updates {
                    if changed {
                        rows[idx] = new_row;
                    }
                }

                Ok(QueryOutput::Exec {
                    matched_rows,
                    changed_rows,
                    affected_rows,
                })
            }
        }
    }

    fn exec_delete(
        &mut self,
        stmt: &DeleteStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let table = self
            .catalog
            .get_table(stmt.table.name.as_ref())
            .map_err(|_| {
                SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
            })?;
        let schema = &table.schema;

        let bound_where = match &stmt.where_clause {
            Some(w) => Some(bind_where(w, schema, params)?),
            None => None,
        };

        let deleted: u64 = match &table.storage {
            TableStorage::IntPk { pk_col, rows } => {
                let pk_col = *pk_col;
                let mut keys = Vec::new();
                collect_matching_int_pks(
                    schema,
                    pk_col,
                    rows,
                    bound_where.as_ref(),
                    params,
                    &mut keys,
                )?;
                let count = keys.len() as u64;
                if count > 0 {
                    let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                    let TableStorage::IntPk { rows, .. } = &mut table_mut.storage else {
                        unreachable!();
                    };
                    for k in keys {
                        rows.remove(&k);
                    }
                }
                count
            }
            TableStorage::VarcharPk { pk_col, rows } => {
                let pk_col = *pk_col;
                let mut keys = Vec::new();
                collect_matching_str_pks(
                    schema,
                    pk_col,
                    rows,
                    bound_where.as_ref(),
                    params,
                    &mut keys,
                )?;
                let count = keys.len() as u64;
                if count > 0 {
                    let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                    let TableStorage::VarcharPk { rows, .. } = &mut table_mut.storage else {
                        unreachable!();
                    };
                    for k in keys {
                        rows.remove(&k);
                    }
                }
                count
            }
            TableStorage::Heap { rows } => {
                let mut keep = Vec::with_capacity(rows.len());
                let mut count = 0u64;
                for row in rows {
                    if row_matches(schema, row, bound_where.as_ref(), params)? {
                        count += 1;
                    } else {
                        keep.push(row.clone());
                    }
                }
                if count > 0 {
                    let table_mut = self.catalog.get_table_mut(stmt.table.name.as_ref())?;
                    let TableStorage::Heap { rows } = &mut table_mut.storage else {
                        unreachable!();
                    };
                    *rows = keep;
                }
                count
            }
        };

        Ok(QueryOutput::Exec {
            matched_rows: deleted,
            changed_rows: deleted,
            affected_rows: deleted,
        })
    }
}

#[derive(Debug, Clone)]
enum EvalValue<'a> {
    Int(i128),
    Text(Cow<'a, str>),
    Null,
}

enum BoundWhere<'a> {
    Const {
        col_idx: usize,
        rhs: EvalValue<'a>,
    },
    PerRow {
        col_idx: usize,
        col_type: ColumnType,
        expr: &'a Expr<'a>,
    },
}

fn bind_where<'a>(
    w: &'a WhereEq<'a>,
    schema: &TableSchema,
    params: &'a [Value],
) -> Result<BoundWhere<'a>, SqlError> {
    let (col_idx, col_def) = schema.find_column(w.column.name.as_ref()).ok_or_else(|| {
        SqlError::unknown_column(w.column.name.as_ref(), "where clause", Some(w.column.span))
    })?;

    if expr_has_column(&w.value) {
        validate_expr_columns(&w.value, Some(schema), params, "where clause")?;
        Ok(BoundWhere::PerRow {
            col_idx,
            col_type: col_def.col_type,
            expr: &w.value,
        })
    } else {
        let rhs = eval_expr(&w.value, None, params, "where clause")?;
        check_where_type_compat(col_def.col_type, &rhs, &w.value)?;
        Ok(BoundWhere::Const { col_idx, rhs })
    }
}

fn check_where_type_compat(
    col_type: ColumnType,
    rhs: &EvalValue<'_>,
    expr: &Expr<'_>,
) -> Result<(), SqlError> {
    match (col_type, rhs) {
        (_, EvalValue::Null) => Ok(()),
        (ColumnType::Int | ColumnType::BigInt, EvalValue::Int(_)) => Ok(()),
        (ColumnType::Varchar(_), EvalValue::Text(_)) => Ok(()),
        (ColumnType::Int | ColumnType::BigInt, EvalValue::Text(_)) => Err(SqlError::type_error(
            "Cannot compare integer column against string literal",
            Some(expr.span),
        )),
        (ColumnType::Varchar(_), EvalValue::Int(_)) => Err(SqlError::type_error(
            "Cannot compare VARCHAR column against integer literal",
            Some(expr.span),
        )),
    }
}

fn value_equals_eval(cell: &Value, rhs: &EvalValue<'_>) -> bool {
    match (cell, rhs) {
        (Value::Int(a), EvalValue::Int(b)) => i128::from(*a) == *b,
        (Value::BigInt(a), EvalValue::Int(b)) => i128::from(*a) == *b,
        (Value::Text(a), EvalValue::Text(b)) => a.as_str() == b.as_ref(),
        _ => false,
    }
}

fn row_matches(
    schema: &TableSchema,
    row: &[Value],
    bound_where: Option<&BoundWhere<'_>>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let Some(bw) = bound_where else {
        return Ok(true);
    };
    match bw {
        BoundWhere::Const { col_idx, rhs, .. } => Ok(value_equals_eval(&row[*col_idx], rhs)),
        BoundWhere::PerRow {
            col_idx,
            col_type,
            expr,
        } => {
            let rhs = eval_expr(expr, Some((schema, row)), params, "where clause")?;
            check_where_type_compat(*col_type, &rhs, expr)?;
            Ok(value_equals_eval(&row[*col_idx], &rhs))
        }
    }
}

fn collect_matching_rows<'t>(
    table: &'t Table,
    bound_where: Option<&BoundWhere<'_>>,
    params: &[Value],
    out: &mut Vec<&'t [Value]>,
) -> Result<(), SqlError> {
    match &table.storage {
        TableStorage::IntPk { pk_col, rows } => {
            if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
                && *col_idx == *pk_col
            {
                if let EvalValue::Int(n) = rhs
                    && let Ok(key) = i32::try_from(*n)
                    && let Some(row) = rows.get(&key)
                {
                    out.push(row.as_slice());
                }
                return Ok(());
            }
            for row in rows.values() {
                if row_matches(&table.schema, row, bound_where, params)? {
                    out.push(row.as_slice());
                }
            }
        }
        TableStorage::VarcharPk { pk_col, rows } => {
            if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
                && *col_idx == *pk_col
            {
                if let EvalValue::Text(s) = rhs
                    && let Some(row) = rows.get(s.as_ref())
                {
                    out.push(row.as_slice());
                }
                return Ok(());
            }
            for row in rows.values() {
                if row_matches(&table.schema, row, bound_where, params)? {
                    out.push(row.as_slice());
                }
            }
        }
        TableStorage::Heap { rows } => {
            for row in rows {
                if row_matches(&table.schema, row, bound_where, params)? {
                    out.push(row.as_slice());
                }
            }
        }
    }
    Ok(())
}

fn collect_matching_int_pks(
    schema: &TableSchema,
    pk_col: usize,
    rows: &std::collections::BTreeMap<i32, Vec<Value>>,
    bound_where: Option<&BoundWhere<'_>>,
    params: &[Value],
    out: &mut Vec<i32>,
) -> Result<(), SqlError> {
    if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
        && *col_idx == pk_col
    {
        if let EvalValue::Int(n) = rhs
            && let Ok(key) = i32::try_from(*n)
            && rows.contains_key(&key)
        {
            out.push(key);
        }
        return Ok(());
    }
    for (&k, row) in rows {
        if row_matches(schema, row, bound_where, params)? {
            out.push(k);
        }
    }
    Ok(())
}

fn collect_matching_str_pks(
    schema: &TableSchema,
    pk_col: usize,
    rows: &std::collections::BTreeMap<String, Vec<Value>>,
    bound_where: Option<&BoundWhere<'_>>,
    params: &[Value],
    out: &mut Vec<String>,
) -> Result<(), SqlError> {
    if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
        && *col_idx == pk_col
    {
        if let EvalValue::Text(s) = rhs
            && rows.contains_key(s.as_ref())
        {
            out.push(s.as_ref().to_owned());
        }
        return Ok(());
    }
    for (k, row) in rows {
        if row_matches(schema, row, bound_where, params)? {
            out.push(k.clone());
        }
    }
    Ok(())
}

fn expr_has_column(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Column(_) => true,
        ExprKind::IntLit(_) | ExprKind::StrLit(_) | ExprKind::Placeholder(_) => false,
        ExprKind::UnaryPos(inner) | ExprKind::UnaryNeg(inner) => expr_has_column(inner),
        ExprKind::Binary { left, right, .. } => expr_has_column(left) || expr_has_column(right),
    }
}

fn validate_expr_columns(
    expr: &Expr<'_>,
    schema: Option<&TableSchema>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::IntLit(_) | ExprKind::StrLit(_) => Ok(()),
        ExprKind::Placeholder(idx) => {
            if *idx >= params.len() {
                Err(SqlError::unbound_placeholder(Some(expr.span)))
            } else {
                Ok(())
            }
        }
        ExprKind::Column(ident) => match schema {
            Some(s) if s.find_column(ident.name.as_ref()).is_some() => Ok(()),
            _ => Err(SqlError::unknown_column(
                ident.name.as_ref(),
                context,
                Some(ident.span),
            )),
        },
        ExprKind::UnaryPos(inner) | ExprKind::UnaryNeg(inner) => {
            validate_expr_columns(inner, schema, params, context)
        }
        ExprKind::Binary { left, right, .. } => {
            validate_expr_columns(left, schema, params, context)?;
            validate_expr_columns(right, schema, params, context)
        }
    }
}

fn resolve_select_meta(
    item: &SelectItem<'_>,
    schema: Option<&TableSchema>,
    params: &[Value],
) -> Result<ColumnMeta, SqlError> {
    validate_expr_columns(&item.expr, schema, params, "field list")?;

    match &item.expr.kind {
        ExprKind::Column(ident) => {
            let s = schema.ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
            })?;
            let (idx, _) = s.find_column(ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
            })?;
            Ok(s.column_meta(idx))
        }
        ExprKind::StrLit(s) => Ok(ColumnMeta::new(
            s.as_ref(),
            "",
            ColumnType::Varchar(s.chars().count() as u32),
            true,
            false,
        )),
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(item.expr.span)))?;
            let col_type = match val {
                Value::Int(_) | Value::BigInt(_) | Value::Null => ColumnType::BigInt,
                Value::Text(s) => ColumnType::Varchar(s.chars().count() as u32),
            };
            Ok(ColumnMeta::new(
                item.raw_text,
                "",
                col_type,
                !matches!(val, Value::Null),
                false,
            ))
        }
        ExprKind::IntLit(_)
        | ExprKind::UnaryPos(_)
        | ExprKind::UnaryNeg(_)
        | ExprKind::Binary { .. } => Ok(ColumnMeta::new(
            item.raw_text,
            "",
            ColumnType::BigInt,
            true,
            false,
        )),
    }
}

fn eval_projected_value(
    expr: &Expr<'_>,
    row_ctx: Option<(&TableSchema, &[Value])>,
    params: &[Value],
    context: &str,
) -> Result<Value, SqlError> {
    if let ExprKind::Column(ident) = &expr.kind {
        let Some((schema, row)) = row_ctx else {
            return Err(SqlError::unknown_column(
                ident.name.as_ref(),
                context,
                Some(ident.span),
            ));
        };
        let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(ident.name.as_ref(), context, Some(ident.span))
        })?;
        return Ok(row[idx].clone());
    }

    match eval_expr(expr, row_ctx, params, context)? {
        EvalValue::Int(n) => {
            let v = i64::try_from(n).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("BIGINT value is out of range: {n}"),
                    Some(expr.span),
                )
            })?;
            Ok(Value::BigInt(v))
        }
        EvalValue::Text(s) => Ok(Value::Text(s.into_owned())),
        EvalValue::Null => Ok(Value::Null),
    }
}

fn eval_expr<'a>(
    expr: &'a Expr<'a>,
    row_ctx: Option<(&TableSchema, &'a [Value])>,
    params: &'a [Value],
    context: &str,
) -> Result<EvalValue<'a>, SqlError> {
    match &expr.kind {
        ExprKind::IntLit(n) => Ok(EvalValue::Int(*n)),
        ExprKind::StrLit(s) => Ok(EvalValue::Text(Cow::Borrowed(s.as_ref()))),
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(expr.span)))?;
            Ok(match val {
                Value::Int(v) => EvalValue::Int(i128::from(*v)),
                Value::BigInt(v) => EvalValue::Int(i128::from(*v)),
                Value::Text(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
                Value::Null => EvalValue::Null,
            })
        }
        ExprKind::Column(ident) => {
            let Some((schema, row)) = row_ctx else {
                return Err(SqlError::unknown_column(
                    ident.name.as_ref(),
                    context,
                    Some(ident.span),
                ));
            };
            let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), context, Some(ident.span))
            })?;
            Ok(match &row[idx] {
                Value::Int(v) => EvalValue::Int(i128::from(*v)),
                Value::BigInt(v) => EvalValue::Int(i128::from(*v)),
                Value::Text(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
                Value::Null => EvalValue::Null,
            })
        }
        ExprKind::UnaryPos(inner) => match eval_expr(inner, row_ctx, params, context)? {
            EvalValue::Int(n) => Ok(EvalValue::Int(n)),
            EvalValue::Null => Ok(EvalValue::Null),
            EvalValue::Text(_) => Err(SqlError::type_error(
                "Unary '+' requires an integer operand",
                Some(expr.span),
            )),
        },
        ExprKind::UnaryNeg(inner) => match eval_expr(inner, row_ctx, params, context)? {
            EvalValue::Int(n) => n.checked_neg().map(EvalValue::Int).ok_or_else(|| {
                SqlError::scalar_out_of_range("Integer negation overflow", Some(expr.span))
            }),
            EvalValue::Null => Ok(EvalValue::Null),
            EvalValue::Text(_) => Err(SqlError::type_error(
                "Unary '-' requires an integer operand",
                Some(expr.span),
            )),
        },
        ExprKind::Binary { op, left, right } => {
            let l = eval_expr(left, row_ctx, params, context)?;
            let r = eval_expr(right, row_ctx, params, context)?;
            match (l, r) {
                (EvalValue::Int(a), EvalValue::Int(b)) => {
                    let res = match op {
                        BinaryOp::Add => a.checked_add(b),
                        BinaryOp::Sub => a.checked_sub(b),
                    };
                    res.map(EvalValue::Int).ok_or_else(|| {
                        SqlError::scalar_out_of_range(
                            "Integer arithmetic overflow",
                            Some(expr.span),
                        )
                    })
                }
                (EvalValue::Null, _) | (_, EvalValue::Null) => Ok(EvalValue::Null),
                _ => Err(SqlError::type_error(
                    "Arithmetic operators require integer operands",
                    Some(expr.span),
                )),
            }
        }
    }
}

fn coerce_for_column(
    val: EvalValue<'_>,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match col.col_type {
        ColumnType::Int => match val {
            EvalValue::Int(n) => match i32::try_from(n) {
                Ok(v) => Ok(Value::Int(v)),
                Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
                Err(_) => {
                    let clamped = if n < i128::from(i32::MIN) {
                        i32::MIN
                    } else {
                        i32::MAX
                    };
                    Ok(Value::Int(clamped))
                }
            },
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Text(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::BigInt => match val {
            EvalValue::Int(n) => match i64::try_from(n) {
                Ok(v) => Ok(Value::BigInt(v)),
                Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
                Err(_) => {
                    let clamped = if n < i128::from(i64::MIN) {
                        i64::MIN
                    } else {
                        i64::MAX
                    };
                    Ok(Value::BigInt(clamped))
                }
            },
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Text(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Varchar(max_chars) => match val {
            EvalValue::Text(s) => {
                let max = max_chars as usize;
                let char_len = s.chars().count();
                if char_len <= max {
                    Ok(Value::Text(s.into_owned()))
                } else if strict_mode {
                    Err(SqlError::data_too_long(&col.name, row_num))
                } else {
                    let truncated: String = s.chars().take(max).collect();
                    Ok(Value::Text(truncated))
                }
            }
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Int(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect string value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_by_desc_and_non_projected_column() {
        let mut s = Session::new();
        s.execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();
        s.execute_one(
            "INSERT INTO stock (id, item, qty) VALUES (1, 'A', 10), (2, 'B', 30), (3, 'C', 20);",
        )
        .unwrap();

        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT item FROM stock ORDER BY qty DESC;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Text("B".into())],
                vec![Value::Text("C".into())],
                vec![Value::Text("A".into())],
            ]
        );
    }

    #[test]
    fn pk_update_collision_rolls_back_atomically() {
        let mut s = Session::new();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);")
            .unwrap();
        s.execute_one("INSERT INTO items (id, name) VALUES (1, 'One'), (2, 'Two');")
            .unwrap();

        let err = s
            .execute_one("UPDATE items SET id = 2 WHERE id = 1;")
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::Constraint);
        assert_eq!(err.errno, 1062);

        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT id, name FROM items ORDER BY id;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::Text("One".into())],
                vec![Value::Int(2), Value::Text("Two".into())],
            ]
        );
    }

    #[test]
    fn varchar_pk_and_heap_tables_work() {
        let mut s = Session::new();
        s.execute_one("CREATE TABLE kv (k VARCHAR(16) PRIMARY KEY, v INT NOT NULL);")
            .unwrap();
        s.execute_one("INSERT INTO kv (k, v) VALUES ('alpha', 1), ('beta', 2);")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO kv (k, v) VALUES ('alpha', 9);")
                .unwrap_err()
                .errno,
            1062
        );
        s.execute_one("UPDATE kv SET v = v + 10 WHERE k = 'alpha';")
            .unwrap();
        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT v FROM kv WHERE k = 'alpha';")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Value::Int(11)]]);

        // Heap table (no primary key, nullable column allowed).
        s.execute_one("CREATE TABLE log (tag VARCHAR(16) NOT NULL, note VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO log (tag) VALUES ('init');")
            .unwrap();
        s.execute_one("UPDATE log SET note = 'ok' WHERE tag = 'init';")
            .unwrap();
        s.execute_one("DELETE FROM log WHERE tag = 'init';")
            .unwrap();
        let QueryOutput::Rows { rows, .. } = s.execute_one("SELECT tag, note FROM log;").unwrap()
        else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());
    }
}
