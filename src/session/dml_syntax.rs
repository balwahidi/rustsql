//! `INSERT`/`UPDATE` forms that need something computed before or between the ordinary steps:
//! subqueries in `VALUES` and `SET`, and `VALUES` that read other columns of the new row.

use super::*;
use crate::exec::is_hex_literal;
use crate::exec::temporal_text;
use crate::exec::{
    NullRule, default_reads_columns, eval_dml_set_subquery, expr_reads_columns, table_scope,
    validate_dml_set_subquery,
};

/// Whether a `SET` list contains a subquery.
pub(super) fn assignments_have_subquery(assignments: &[Assignment<'_>]) -> bool {
    assignments.iter().any(|a| expr_has_subquery(&a.value))
}

/// Evaluates one `SET` value that contains a subquery against the row being updated.
pub(super) type SetSubquery<'f> =
    dyn FnMut(usize, &Expr<'_>, &[Value], &ColumnDef) -> Result<Value, SqlError> + 'f;

/// Runs `apply` with an evaluator of subqueries in `SET`, reading from `store`.
pub(super) fn with_set_subqueries<R>(
    store: &mut QueryStore<'_>,
    schema: &TableSchema,
    alias: Option<&str>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    apply: impl FnOnce(&mut SetSubquery<'_>) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    let mut caches: Vec<DmlSubqueryCache> = Vec::new();
    apply(&mut |index, expr, row, column| {
        if caches.len() <= index {
            caches.resize_with(index + 1, DmlSubqueryCache::new);
        }
        eval_dml_set_subquery(
            store,
            expr,
            schema,
            alias,
            row,
            ctx,
            params,
            &mut caches[index],
            stores_times_as_text(column),
        )
    })
}

/// Finds unknown names in the subqueries in `SET`, also if the statement updates no row.
pub(super) fn check_set_subqueries(
    store: &QueryStore<'_>,
    schema: &TableSchema,
    alias: Option<&str>,
    stmt: &UpdateStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    for assign in &stmt.assignments {
        if expr_has_subquery(&assign.value) {
            validate_dml_set_subquery(store, &assign.value, schema, alias, ctx, params)?;
        }
    }
    Ok(())
}

/// Whether an insert reads tables before the statement that adds the rows starts.
pub(super) fn reads_before_insert(stmt: &InsertStmt<'_>) -> bool {
    match &stmt.source {
        InsertSource::Values(rows) => rows.iter().flatten().any(expr_has_subquery),
        InsertSource::Query(_) => !stmt.on_duplicate.is_empty(),
    }
}

/// The literal that stores the same as `value`, the result of `expr`.
pub(super) fn literal(value: Value, expr: &Expr<'_>) -> Expr<'static> {
    let span = expr.span;
    let kind = match value {
        Value::Null => ExprKind::NullLit,
        Value::TinyInt(v) => ExprKind::IntLit(v.into()),
        Value::SmallInt(v) => ExprKind::IntLit(v.into()),
        Value::Int(v) => ExprKind::IntLit(v.into()),
        Value::BigInt(v) => ExprKind::IntLit(v.into()),
        Value::UInt(v) => ExprKind::IntLit(v.into()),
        Value::Year(v) => ExprKind::IntLit(v.into()),
        Value::Bit { value, .. } => ExprKind::IntLit(value.into()),
        Value::Decimal(d) => ExprKind::DecLit(Cow::Owned(d.to_string())),
        Value::Bytes(b) if is_hex_literal(expr) => ExprKind::HexLit(b),
        // Only a literal gives a numeric column the number of its bytes.
        Value::Bytes(b) => ExprKind::UnaryPos(Box::new(Expr {
            kind: ExprKind::HexLit(b),
            span,
        })),
        Value::Text(s) => ExprKind::StrLit(Cow::Owned(s)),
        // A column for numbers takes a document as another number than a string.
        Value::Json(s) => ExprKind::Cast {
            expr: Box::new(Expr {
                kind: ExprKind::StrLit(Cow::Owned(s.into_string())),
                span,
            }),
            target: crate::ast::CastType::Json,
        },
        other => ExprKind::StrLit(Cow::Owned(other.to_string())),
    };
    Expr { kind, span }
}

impl Session {
    /// Replaces every `VALUES` expression of `stmt` that holds a subquery with its value, read
    /// before the insert starts, as the rows of `INSERT ... SELECT` are. `None` if there is none, or
    /// if triggers can change what they read: user variables.
    pub(super) fn bind_insert_subqueries(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
    ) -> Result<Option<InsertStmt<'static>>, SqlError> {
        let InsertSource::Values(rows) = &stmt.source else {
            return Ok(None);
        };
        // What the keys change while the rows go in is read for each row when it is its turn.
        if !rows.iter().flatten().any(expr_has_subquery) || self.insert_reads_live(stmt)? {
            return Ok(None);
        }
        if let Some(at) = (rows.iter()).position(|row| row.len() != rows[0].len()) {
            return Err(SqlError::column_count_mismatch(at + 1));
        }
        if rows.iter().flatten().any(trigger_rows::reads_user_vars)
            && !self.is_temporary(&stmt.table)
            && (self.resolve_dml_target_and_triggers(&stmt.table)?)
                .is_some_and(|target| target.triggers.has_insert())
        {
            return Ok(None);
        }
        let target = self.row_target(stmt)?;
        let mut bound = Vec::with_capacity(rows.len());
        for (index, row) in rows.iter().enumerate() {
            match self.bind_row(target.as_ref(), row, index + 1, params) {
                Ok(values) => bound.push(values),
                Err(err) if index > 0 && !new_rows::is_found_first(&err) => {
                    self.config.functions.set_next_row_error(err);
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        let mut owned = InsertStmt {
            mode: stmt.mode,
            table: stmt.table.clone(),
            columns: stmt.columns.clone(),
            source: InsertSource::Values(Vec::new()),
            row_alias: stmt.row_alias.clone(),
            row_columns: stmt.row_columns.clone(),
            delayed: stmt.delayed,
            on_duplicate: stmt.on_duplicate.clone(),
        }
        .into_owned();
        owned.source = InsertSource::Values(bound);
        Ok(Some(owned))
    }

    /// The row `row` of a `VALUES` list with the values of its subqueries.
    pub(super) fn bind_row(
        &mut self,
        target: Option<&RowTarget>,
        row: &[Expr<'_>],
        row_num: usize,
        params: &[Value],
    ) -> Result<Vec<Expr<'static>>, SqlError> {
        if let Some(target) = target
            && row.len() == target.columns.len()
            && self.subqueries_read_row(row)
        {
            return self.bind_row_in_order(target, row, row_num, params);
        }
        let mut values = Vec::with_capacity(row.len());
        for expr in row {
            values.push(if expr_has_subquery(expr) {
                let value = self.read_and_lock(|sess| {
                    sess.eval_tableless_expr(expr, params, "field list", true)
                })?;
                literal(value, expr)
            } else {
                expr.clone().into_owned()
            });
        }
        Ok(values)
    }

    /// The table that `stmt` inserts into, unless it names a view.
    fn row_target(&mut self, stmt: &InsertStmt<'_>) -> Result<Option<RowTarget>, SqlError> {
        let Ok((db, _, schema)) = self.lookup_table_schema(&stmt.table, false) else {
            return Ok(None);
        };
        let columns = resolve_insert_column_indices(&schema, stmt)?;
        let has_trigger = !self.is_temporary(&stmt.table)
            && (self.resolve_dml_target_and_triggers(&stmt.table)?)
                .is_some_and(|target| !target.triggers.before_insert.is_empty());
        Ok(Some(RowTarget {
            db,
            schema,
            columns,
            has_trigger,
        }))
    }

    /// Whether a subquery of the row reads columns of the row itself.
    fn subqueries_read_row(&self, row: &[Expr<'_>]) -> bool {
        // `NEW` and `OLD` are the rows of a trigger.
        let of_trigger = |table: &Ident<'_>| {
            self.active_trigger_ctx.is_some()
                && (["NEW", "OLD"].iter()).any(|row| table.name.eq_ignore_ascii_case(row))
        };
        let mut reads = false;
        for expr in row.iter().filter(|expr| expr_has_subquery(expr)) {
            let _ = self.each_outer_name(&mut expr.clone(), &mut |name, _| {
                reads |= matches!(
                    &name.kind,
                    ExprKind::Column { table, .. } if !table.as_ref().is_some_and(of_trigger)
                );
                Ok(())
            });
        }
        reads
    }

    /// The values of a row whose subqueries read what the values before them stored.
    fn bind_row_in_order(
        &mut self,
        target: &RowTarget,
        row: &[Expr<'_>],
        row_num: usize,
        params: &[Value],
    ) -> Result<Vec<Expr<'static>>, SqlError> {
        let mut refs = Vec::new();
        for expr in row {
            collect_expr_table_refs(expr, &mut refs);
        }
        let needs = self.virtual_schema_needs_for_refs(&refs, self.config.database.as_deref());
        let RowTarget { schema, .. } = target;
        let values = self.read_and_lock(|sess| {
            sess.with_latest_store(needs, |store, ctx| {
                let ctx = EvalCtx {
                    dml_target_db: Some(&target.db),
                    ..ctx
                };
                let _kept = (target.has_trigger).then(|| ctx.config.functions.keep_nulls());
                with_set_subqueries(store, schema, None, ctx, params, |subquery| {
                    let columns = &target.columns;
                    let subquery = Some(subquery);
                    eval_row_reading_columns(schema, columns, row, row_num, ctx, params, subquery)
                })
            })
        })?;
        Ok((row.iter().zip(values))
            .map(|(expr, value)| match expr.kind {
                ExprKind::DefaultVal => expr.clone().into_owned(),
                _ => literal(eval_val_to_value(value), expr),
            })
            .collect())
    }
}

/// The table that a `VALUES` row is for.
pub(super) struct RowTarget {
    pub(super) db: String,
    pub(super) schema: TableSchema,
    pub(super) columns: Vec<usize>,
    /// Whether a `BEFORE` trigger still replaces the `NULL`s that the columns refuse.
    pub(super) has_trigger: bool,
}

impl Session {
    /// `SELECT ... INTO @a, @b`: stores the only row of the query.
    pub(super) fn exec_select_into(
        &mut self,
        select: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.warn_of_into(select);
        let output = if select.calc_found_rows {
            let mut query = select.clone();
            query.into.clear();
            self.exec_query_body(&QueryBody::Select(Box::new(query)), params)?
        } else {
            self.exec_query_stmt(QueryRef::Select(select), params)?
        };
        let QueryOutput::Rows { columns, mut rows } = output else {
            unreachable!("a SELECT returns rows");
        };
        if columns.len() != select.into.len() {
            return Err(SqlError::subquery_column_count(None));
        }
        let more = rows.len() > 1;
        rows.truncate(1);
        let stored = rows.len() as u64;
        if !select.calc_found_rows {
            self.config.functions.set_found_rows(stored);
        }
        match rows.pop() {
            Some(row) => {
                let ctx = self.make_eval_ctx();
                for ((name, value), column) in select.into.iter().zip(row).zip(&columns) {
                    let value = match value {
                        Value::DateTime(_) | Value::Time(_) => {
                            Value::Text(temporal_text(&value_to_eval_val(value), column.decimals))
                        }
                        value => value,
                    };
                    let collation = match column.col_type {
                        ColumnType::Bit(_)
                        | ColumnType::Date
                        | ColumnType::DateTime
                        | ColumnType::Timestamp
                        | ColumnType::Time => Some(DerivedCollation::numeric()),
                        _ => Collation::from_wire_id(column.collation_id)
                            .map(|c| DerivedCollation::new(c, Coercibility::Implicit)),
                    };
                    ctx.set_user_var(name, value, collation)?;
                }
            }
            None => self.last_warnings.push(WarningEntry {
                level: "Warning",
                code: 1329,
                message: "No data - zero rows fetched, selected, or processed".into(),
            }),
        }
        // As in MySQL, the first row is stored before the second one is found.
        if more {
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                1172,
                "42000",
                "Result consisted of more than one row",
                None,
            ));
        }
        Ok(QueryOutput::Exec {
            matched_rows: stored,
            changed_rows: stored,
            affected_rows: stored,
        })
    }
}

/// The values of one `VALUES` row that names columns, as `INSERT ... SET a = 1, b = a + 1` does.
/// A column reads as what was already assigned to it, or else as its default. The values are
/// already those that the columns store.
pub(super) fn eval_row_reading_columns(
    schema: &TableSchema,
    target_indices: &[usize],
    exprs: &[Expr<'_>],
    row_num: usize,
    ctx: EvalCtx<'_>,
    params: &[Value],
    mut subquery: Option<&mut SetSubquery<'_>>,
) -> Result<Vec<EvalValue<'static>>, SqlError> {
    let mut row: Vec<Value> = schema
        .columns
        .iter()
        .enumerate()
        .map(|(idx, col)| {
            if col.auto_increment {
                make_zero_int_for_col(col.col_type)
            } else if is_required_column(schema, idx) || has_implicit_default(col) {
                (schema.column_default(idx).map(Cow::into_owned))
                    .or_else(|| omitted_default(col))
                    .unwrap_or(Value::Null)
            } else {
                schema
                    .column_default(idx)
                    .map_or(Value::Null, Cow::into_owned)
            }
        })
        .collect();
    let mut out = Vec::with_capacity(exprs.len());
    for (i, (&col_idx, expr)) in target_indices.iter().zip(exprs).enumerate() {
        // Only `DEFAULT` may name it, and it is computed from the whole row.
        if schema.columns[col_idx].is_generated() {
            out.push(EvalValue::Null);
            continue;
        }
        let value = if matches!(expr.kind, ExprKind::DefaultVal) {
            resolve_insert_default_eval_value(schema, col_idx, &row, ctx)?
        } else if let Some(subquery) = subquery.as_mut().filter(|_| expr_has_subquery(expr)) {
            let column = &schema.columns[col_idx];
            sql_value_to_eval_value(queried_value(
                expr,
                subquery(i, expr, &row, column)?,
                column,
            ))
        } else {
            let value =
                eval_single_table_expr(expr, Some(schema), Some(&row), ctx, params, "field list")?;
            let column = &schema.columns[col_idx];
            let scope = table_scope(ctx, schema);
            let value = assigned_value(expr, value, column, Some(&scope), None, ctx, params);
            crate::exec::to_store(expr, value).into_owned()
        };
        let col = &schema.columns[col_idx];
        if col.auto_increment && matches!(value, EvalValue::Null) {
            row[col_idx] = make_zero_int_for_col(col.col_type);
            out.push(value);
            continue;
        }
        let stored = coerce_dml(value, col, row_num, ctx.config.strict_mode, ctx)?;
        row[col_idx] = stored.clone();
        out.push(sql_value_to_eval_value(stored));
    }
    Ok(out)
}

/// What `stmt` does with a `NULL` for a `NOT NULL` column.
pub(super) fn null_rule(stmt: &Statement<'_>, strict_mode: bool) -> NullRule {
    let (loose, warns_once) = match stmt {
        // An `INSERT` of one row fails even without strict mode.
        Statement::Insert(insert) => (
            !matches!(&insert.source, InsertSource::Values(rows) if rows.len() == 1),
            true,
        ),
        Statement::Update(_) | Statement::MultiUpdate(_) => (true, false),
        _ => (false, false),
    };
    NullRule {
        stores_default: loose && !strict_mode,
        warns_once,
        kept: false,
        fails_in_upsert: matches!(
            stmt,
            Statement::Insert(insert) if matches!(insert.source, InsertSource::Query(_))
        ),
    }
}

/// [`coerce_dml`] for a value that `ON DUPLICATE KEY UPDATE` assigns.
pub(super) fn coerce_assigned(
    value: EvalValue<'_>,
    column: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
    ctx: EvalCtx<'_>,
) -> Result<Value, SqlError> {
    let _rule = matches!(value, EvalValue::Null).then(|| ctx.config.functions.assign_nulls());
    coerce_dml(value, column, row_num, strict_mode, ctx)
}

/// Applies the statement's rule to the `NULL`s that are still in `NOT NULL` columns after the
/// `BEFORE` triggers have run.
pub(super) fn settle_nulls(
    schema: &TableSchema,
    row: &mut [Value],
    ctx: EvalCtx<'_>,
    skip: impl Fn(usize) -> bool,
) -> Result<(), SqlError> {
    for (idx, col) in schema.columns.iter().enumerate() {
        if col.not_null && !col.is_generated() && matches!(row[idx], Value::Null) && !skip(idx) {
            row[idx] = coerce_dml(EvalValue::Null, col, 1, ctx.config.strict_mode, ctx)?;
        }
    }
    Ok(())
}

/// Whether any expression of a `VALUES` row names a column, or is the `DEFAULT` of a column whose
/// expression reads others.
pub(super) fn row_reads_columns(
    schema: &TableSchema,
    target_indices: &[usize],
    exprs: &[Expr<'_>],
) -> bool {
    target_indices.iter().zip(exprs).any(|(&index, expr)| {
        if matches!(expr.kind, ExprKind::DefaultVal) {
            default_reads_columns(&schema.columns[index])
        } else {
            expr_reads_columns(expr)
        }
    })
}

/// Adds `more` to the `Warnings:` count of an info text.
pub(super) fn count_warnings_in_info(info: &mut String, more: usize) {
    if more == 0 {
        return;
    }
    let Some(at) = info.rfind("Warnings: ") else {
        return;
    };
    let at = at + "Warnings: ".len();
    if let Ok(count) = info[at..].parse::<usize>() {
        info.truncate(at);
        info.push_str(&(count + more).to_string());
    }
}

impl Session {
    /// The info text of an `INSERT` or `REPLACE`, which MySQL sends for more than one row and
    /// for `INSERT ... SELECT`, and the warning for the deprecated `VALUES()`.
    pub(super) fn report_insert(&mut self, stmt: &InsertStmt<'_>, outcome: &InsertOutcome) {
        self.warn_of_values_calls(&stmt.on_duplicate);
        if matches!(&stmt.source, InsertSource::Values(rows) if rows.len() < 2) {
            return;
        }
        let QueryOutput::Exec {
            matched_rows,
            changed_rows,
            affected_rows,
        } = outcome.output
        else {
            return;
        };
        let records = self.config.functions.records();
        // Rows that an upsert wrote without changing them count as affected once more.
        let rewritten = (self.config.functions).auto_values(|auto| auto.rewritten);
        let duplicates = if stmt.mode == InsertMode::Replace {
            affected_rows.saturating_sub(records)
        } else if stmt.mode == InsertMode::Ignore {
            records.saturating_sub(changed_rows + rewritten)
        } else if stmt.on_duplicate.is_empty() {
            0
        } else if self.config.found_rows && !matches!(stmt.source, InsertSource::Values(_)) {
            // `INSERT ... SELECT` counts the changed rows also for a client that counts found ones.
            affected_rows.saturating_sub(matched_rows + rewritten)
        } else {
            // The rows changed, or those found by a client that counts found rows.
            affected_rows.saturating_sub(changed_rows + rewritten)
        };
        self.last_info = Some(format!(
            "Records: {records}  Duplicates: {duplicates}  Warnings: {}",
            self.last_warnings.len() + crate::stmt_env::warning_count()
        ));
    }
}

pub(super) fn calls_values(expr: &Expr<'_>) -> bool {
    fn walk(expr: &mut Expr<'_>) -> Result<(), ()> {
        if matches!(&expr.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("VALUES"))
        {
            return Err(());
        }
        expr.for_each_child_mut(&mut walk)
    }
    walk(&mut expr.clone()).is_err()
}
