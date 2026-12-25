//! The names `ON DUPLICATE KEY UPDATE` may use besides the columns of its table: the column
//! aliases of `VALUES ... AS v(x, y)`, and the columns of the tables of `INSERT ... SELECT`.

use super::*;
use crate::ast::CastType;

/// `params` followed by what the assignments read from the source row `row_num`.
pub(super) fn with_source_row<'a>(
    ctx: EvalCtx<'_>,
    row_num: usize,
    params: &'a [Value],
) -> Cow<'a, [Value]> {
    match ctx.config.functions.row_params(row_num) {
        Some(read) => Cow::Owned([params, &read].concat()),
        None => Cow::Borrowed(params),
    }
}

/// The column an `ON DUPLICATE KEY UPDATE` reads from the rows of its `SELECT`.
struct SourceColumns<'a> {
    /// Name or alias, and schema, of each base table of the `SELECT`.
    tables: Vec<(String, TableSchema)>,
    read: Vec<Expr<'a>>,
}

fn ambiguous(name: &str) -> SqlError {
    SqlError::new(
        ErrorCategory::UnknownColumn,
        1052,
        "23000",
        format!("Column '{name}' in field list is ambiguous"),
        None,
    )
}

fn has_column(columns: &[String], name: &str) -> bool {
    columns.iter().any(|c| c.eq_ignore_ascii_case(name))
}

/// Finds the names in the assignments of an insert into the view `chain` that the new row called
/// `alias` does not have, or has as well as the view. `given` are the columns of the table that
/// the statement gives values for.
pub(super) fn check_view_names(
    stmt: &InsertStmt<'_>,
    alias: &Ident<'_>,
    chain: &ResolvedViewChain,
    given: &[Ident<'_>],
) -> Result<(), SqlError> {
    if alias.name == chain.outer_view_name {
        return Err(SqlError::non_unique_table_alias(
            &alias.name,
            Some(alias.span),
        ));
    }
    let is_given = |name: &str| given.iter().any(|c| c.name.eq_ignore_ascii_case(name));
    let is_shown = |name: &str| {
        let mut columns = chain.col_map.iter();
        columns.any(|(shown, _)| shown.eq_ignore_ascii_case(name))
    };
    for assignment in &stmt.on_duplicate {
        let wrong = std::cell::Cell::new(None);
        crate::exec::expr_any(&assignment.value, &|kind| {
            let ExprKind::Column { table, column, .. } = kind else {
                return false;
            };
            let name = column.name.as_ref();
            match table {
                None if is_given(name) && is_shown(name) => wrong.set(Some(ambiguous(name))),
                Some(table) if table.name.eq_ignore_ascii_case(&alias.name) && !is_given(name) => {
                    wrong.set(Some(SqlError::unknown_column(
                        &format!("{}.{name}", table.name),
                        "field list",
                        Some(column.span),
                    )));
                }
                _ => {}
            }
            false
        });
        if let Some(err) = wrong.take() {
            return Err(err);
        }
    }
    Ok(())
}

impl Session {
    /// Rewrites the column aliases of a row alias to the names of the columns they stand for.
    pub(super) fn rename_row_columns<'a>(
        &self,
        stmt: &InsertStmt<'a>,
    ) -> Result<Option<InsertStmt<'a>>, SqlError> {
        // A qualifier of an assigned column names the table written. Those of a view are checked
        // when the statement is rewritten for its table.
        let base = self.lookup_table_schema(&stmt.table, false);
        if base.is_ok()
            && let Some(assignment) = stmt.on_duplicate.iter().find(|a| {
                a.table
                    .as_ref()
                    .is_some_and(|t| !t.name.eq_ignore_ascii_case(stmt.table.table_name()))
            })
            && let Some(qualifier) = &assignment.table
        {
            return Err(SqlError::unknown_column(
                &format!("{}.{}", qualifier.name, assignment.column.name),
                "field list",
                Some(qualifier.span),
            ));
        }
        let Some(alias) = &stmt.row_alias else {
            return Ok(None);
        };
        if base.is_ok() && alias.name.eq_ignore_ascii_case(stmt.table.table_name()) {
            return Err(SqlError::new(
                ErrorCategory::UnknownTable,
                1066,
                "42000",
                format!("Not unique table/alias: '{}'", alias.name),
                Some(alias.span),
            ));
        }
        let (db, called, columns, targets) = match base {
            Ok((db, _, schema)) => {
                let targets: Vec<String> = if stmt.columns.is_empty() {
                    schema
                        .visible_columns()
                        .map(|(_, c)| c.name.clone())
                        .collect()
                } else {
                    stmt.columns.iter().map(|c| c.name.to_string()).collect()
                };
                let columns: Vec<String> = schema.columns.into_iter().map(|c| c.name).collect();
                (db, schema.name, columns, targets)
            }
            // The names of a view are checked when the statement is rewritten for its table.
            Err(_) if stmt.row_columns.is_empty() => return Ok(None),
            Err(err) => {
                let found = (stmt.table.schema_name())
                    .or(self.config.database.as_deref())
                    .and_then(|db| self.lookup_view_def_in_db(db, stmt.table.table_name()));
                let Some((db, view)) = found else {
                    return Err(err);
                };
                let Some(chain) = self.resolve_view_chain_in_session(&db, &view) else {
                    return Ok(None);
                };
                let of_table = |at: Option<usize>| match at {
                    Some(at) => chain.base_schema.columns[at].name.clone(),
                    None => String::new(),
                };
                let targets: Vec<String> = if stmt.columns.is_empty() {
                    chain.col_map.iter().map(|(_, at)| of_table(*at)).collect()
                } else {
                    (stmt.columns.iter())
                        .map(|given| {
                            let mut shown = chain.col_map.iter();
                            let named = shown.find(|(n, _)| n.eq_ignore_ascii_case(&given.name));
                            named.map_or_else(String::new, |(_, at)| of_table(*at))
                        })
                        .collect()
                };
                let columns = chain.col_map.iter().map(|(n, _)| n.clone()).collect();
                (db, chain.outer_view_name, columns, targets)
            }
        };
        let unknown = |table: &Ident<'_>, column: &Ident<'_>| {
            SqlError::unknown_column(
                &format!("{}.{}", table.name, column.name),
                "field list",
                Some(column.span),
            )
        };
        // The row alias has only some of the columns, but it is taken to have all of them where a
        // subquery reads it. A column that it does not have is therefore named in full.
        let of_table = |column: &Ident<'a>| ExprKind::Column {
            schema: Some(Box::new(Ident {
                name: Cow::Owned(db.clone()),
                ..column.clone()
            })),
            table: Some(Ident {
                name: Cow::Owned(called.clone()),
                ..column.clone()
            }),
            column: column.clone(),
        };
        if stmt.row_columns.is_empty() {
            let mut renamed = stmt.clone();
            let mut has_subquery = false;
            for assignment in &mut renamed.on_duplicate {
                let reads_tables = expr_has_subquery(&assignment.value);
                has_subquery |= reads_tables;
                self.each_outer_name(&mut assignment.value, &mut |expr, _| {
                    let ExprKind::Column { table, column, .. } = &expr.kind else {
                        return Ok(());
                    };
                    if targets.iter().any(|t| t.eq_ignore_ascii_case(&column.name)) {
                        // The table and the new row both have it.
                        return match table {
                            None if !reads_tables => Err(ambiguous(&column.name)),
                            _ => Ok(()),
                        };
                    }
                    match table {
                        Some(table) if table.name.eq_ignore_ascii_case(&alias.name) => {
                            return Err(unknown(table, column));
                        }
                        None if reads_tables && has_column(&columns, &column.name) => {
                            expr.kind = of_table(column);
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
            }
            return Ok(has_subquery.then_some(renamed));
        }
        if targets.len() != stmt.row_columns.len() {
            return Err(SqlError::new(
                ErrorCategory::Syntax,
                1353,
                "HY000",
                "In definition of view, derived table or common table expression, SELECT list \
                 and column names list have different column counts",
                Some(alias.span),
            ));
        }
        for (i, column) in stmt.row_columns.iter().enumerate() {
            if stmt.row_columns[..i]
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&column.name))
            {
                return Err(SqlError::new(
                    ErrorCategory::DuplicateColumn,
                    1060,
                    "42S21",
                    format!("Duplicate column name '{}'", column.name),
                    Some(column.span),
                ));
            }
        }
        let target_of = |name: &str| {
            stmt.row_columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(name))
                .map(|i| targets[i].clone())
        };
        let mut renamed = stmt.clone();
        renamed.row_columns.clear();
        for assignment in &mut renamed.on_duplicate {
            let reads_tables = expr_has_subquery(&assignment.value);
            self.each_outer_name(&mut assignment.value, &mut |expr, _| {
                let ExprKind::Column { table, column, .. } = &mut expr.kind else {
                    return Ok(());
                };
                match table {
                    Some(table) if table.name.eq_ignore_ascii_case(&alias.name) => {
                        let target =
                            target_of(&column.name).ok_or_else(|| unknown(table, column))?;
                        column.name = Cow::Owned(target);
                    }
                    Some(_) => {}
                    None => {
                        if let Some(target) = target_of(&column.name) {
                            if has_column(&columns, &column.name) {
                                return Err(ambiguous(&column.name));
                            }
                            column.name = Cow::Owned(target);
                            *table = Some(alias.clone());
                        } else if reads_tables && has_column(&columns, &column.name) {
                            expr.kind = of_table(column);
                        }
                    }
                }
                Ok(())
            })?;
        }
        Ok(Some(renamed))
    }

    /// Replaces the source columns that the assignments of an upsert read with what
    /// `replacement` gives for the number of each, and returns them. `None` if they read none.
    fn take_source_columns<'a>(
        &self,
        stmt: &InsertStmt<'a>,
        mut replacement: impl FnMut(usize) -> ExprKind<'a>,
    ) -> Result<Option<(InsertStmt<'a>, Vec<Expr<'a>>)>, SqlError> {
        let InsertSource::Query(body) = &stmt.source else {
            return Ok(None);
        };
        let QueryBody::Select(select) = &**body else {
            return Ok(None);
        };
        // Grouped rows have no source columns left to read.
        if stmt.on_duplicate.is_empty() || !select.group_by.is_empty() || select.distinct {
            return Ok(None);
        }
        let mut tables = Vec::new();
        for table in select
            .from
            .iter()
            .chain(select.joins.iter().map(|j| &j.table))
        {
            if let TableSource::Named { schema, name } = &table.source {
                let target = QualifiedTable {
                    schema: schema.clone(),
                    table: name.clone(),
                };
                // A `WITH` table or view has no schema here; its columns stay unknown.
                if let Ok((_, _, schema)) = self.lookup_table_schema(&target, false) {
                    let shown = table.alias.as_ref().unwrap_or(name);
                    tables.push((shown.name.to_string(), schema));
                }
            }
        }
        let target = match self.lookup_table_schema(&stmt.table, false) {
            Ok((_, _, schema)) => schema.columns.into_iter().map(|c| c.name).collect(),
            // A view.
            Err(err) => self.columns_of_table(&stmt.table).ok_or(err)?,
        };
        let mut source = SourceColumns {
            tables,
            read: Vec::new(),
        };
        let mut rewritten = stmt.clone();
        for assignment in &mut rewritten.on_duplicate {
            self.each_outer_name(&mut assignment.value, &mut |expr, _| {
                let ExprKind::Column { table, column, .. } = &expr.kind else {
                    return Ok(());
                };
                let read = source.tables.iter().find_map(|(shown, schema)| {
                    let named = table
                        .as_ref()
                        .is_none_or(|t| t.name.eq_ignore_ascii_case(shown));
                    schema.find_column(&column.name).filter(|_| named)
                });
                let Some((_, read)) = read else {
                    return Ok(());
                };
                // A parameter does not say how many fraction digits its time has.
                let time = match read.col_type {
                    ColumnType::Time => Some(CastType::Time(read.temporal_fsp)),
                    ColumnType::DateTime | ColumnType::Timestamp => {
                        Some(CastType::DateTime(read.temporal_fsp))
                    }
                    _ => None,
                };
                let in_target = match table {
                    Some(t) => t.name.eq_ignore_ascii_case(stmt.table.table_name()),
                    None => (target.iter()).any(|c| c.eq_ignore_ascii_case(&column.name)),
                };
                if in_target {
                    return Err(ambiguous(&match table {
                        Some(t) => format!("{}.{}", t.name, column.name),
                        None => column.name.to_string(),
                    }));
                }
                let index = source.read.len();
                source.read.push(expr.clone());
                expr.kind = replacement(index);
                if let Some(target) = time {
                    let value = Box::new(expr.clone());
                    expr.kind = ExprKind::Cast {
                        expr: value,
                        target,
                    };
                }
                Ok(())
            })?;
        }
        Ok((!source.read.is_empty()).then_some((rewritten, source.read)))
    }

    /// The statement as `PREPARE` can check it: the source columns are only known to exist.
    pub(super) fn without_source_columns<'a>(
        &self,
        stmt: &InsertStmt<'a>,
    ) -> Result<Option<InsertStmt<'a>>, SqlError> {
        Ok(self
            .take_source_columns(stmt, |_| ExprKind::NullLit)?
            .map(|(rewritten, _)| rewritten))
    }

    /// Runs the `SELECT` of an upsert with the source columns its assignments read, and binds
    /// them as parameters of each row. `None` if the assignments read none.
    pub(super) fn exec_upsert_from_source(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
    ) -> Result<Option<QueryOutput>, SqlError> {
        let Some((rewritten, read)) =
            self.take_source_columns(stmt, |index| ExprKind::Placeholder(params.len() + index))?
        else {
            return Ok(None);
        };
        let InsertSource::Query(body) = &stmt.source else {
            return Ok(None);
        };
        let QueryBody::Select(select) = &**body else {
            return Ok(None);
        };
        let mut wider = (**select).clone();
        wider
            .projection
            .extend(read.into_iter().map(|expr| SelectProjectionItem::Expr {
                expr,
                alias: None,
                raw_text: Cow::Borrowed("source"),
            }));
        let extra = wider.projection.len() - select.projection.len();
        let wider = QueryBody::Select(Box::new(wider));
        let QueryOutput::Rows { columns, mut rows } =
            self.read_and_lock(|sess| sess.exec_latest_query_body(&wider, params))?
        else {
            unreachable!("a SELECT returns rows");
        };
        let width = columns.len() - extra;
        let mut read: Vec<Vec<Value>> = rows.iter_mut().map(|row| row.split_off(width)).collect();
        if read.is_empty() {
            // The assignments are still checked.
            read.push(vec![Value::Null; extra]);
        }
        if let Ok((_, _, target)) = self.lookup_table_schema(&stmt.table, false)
            && let Ok(targets) = resolve_insert_column_indices(&target, stmt)
        {
            assign_query_rows(&mut rows, &columns[..width], body, &target, &targets);
        }
        self.config.functions.set_row_params(read);
        let outcome = self.exec_insert_outcome(&rewritten, params, Some((width, rows)))?;
        Ok(Some(outcome.output))
    }
}
