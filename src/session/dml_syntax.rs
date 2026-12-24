//! `INSERT`/`UPDATE` forms that need something computed before or between the ordinary steps:
//! subqueries in `VALUES` and `SET`, and `VALUES` that read other columns of the new row.

use super::*;
use crate::exec::{
    NullRule, default_reads_columns, eval_dml_set_subquery, expr_reads_columns, table_scope,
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

/// Whether an insert reads tables before the statement that adds the rows starts.
pub(super) fn reads_before_insert(stmt: &InsertStmt<'_>) -> bool {
    match &stmt.source {
        InsertSource::Values(rows) => rows.iter().flatten().any(expr_has_subquery),
        InsertSource::Query(_) => !stmt.on_duplicate.is_empty(),
    }
}

/// The literal that stores the same as `value`.
fn literal(value: Value, span: Span) -> Expr<'static> {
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
        Value::Bytes(b) => ExprKind::HexLit(b),
        Value::Text(s) => ExprKind::StrLit(Cow::Owned(s)),
        other => ExprKind::StrLit(Cow::Owned(other.to_string())),
    };
    Expr { kind, span }
}

impl Session {
    /// Replaces every `VALUES` expression of `stmt` that holds a subquery with its value, read
    /// before the insert starts, as the rows of `INSERT ... SELECT` are. `None` if there is none.
    pub(super) fn bind_insert_subqueries(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
    ) -> Result<Option<InsertStmt<'static>>, SqlError> {
        let InsertSource::Values(rows) = &stmt.source else {
            return Ok(None);
        };
        if !rows.iter().flatten().any(expr_has_subquery) {
            return Ok(None);
        }
        let mut bound = Vec::with_capacity(rows.len());
        for row in rows {
            let mut values = Vec::with_capacity(row.len());
            for expr in row {
                values.push(if expr_has_subquery(expr) {
                    let value = self.read_and_lock(|sess| {
                        sess.eval_tableless_expr(expr, params, "field list", true)
                    })?;
                    literal(value, expr.span)
                } else {
                    expr.clone().into_owned()
                });
            }
            bound.push(values);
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
}

impl Session {
    /// `SELECT ... INTO @a, @b`: stores the only row of the query.
    pub(super) fn exec_select_into(
        &mut self,
        select: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.warn_of_into(select);
        let QueryOutput::Rows { columns, mut rows } =
            self.exec_query_stmt(QueryRef::Select(select), params)?
        else {
            unreachable!("a SELECT returns rows");
        };
        if columns.len() != select.into.len() {
            return Err(SqlError::subquery_column_count(None));
        }
        let more = rows.len() > 1;
        rows.truncate(1);
        let stored = rows.len() as u64;
        match rows.pop() {
            Some(row) => {
                let mut vars = self.user_vars.borrow_mut();
                for (name, value) in select.into.iter().zip(row) {
                    let value = match value {
                        Value::Decimal(d) => Value::Decimal(d.unhidden()),
                        other => other,
                    };
                    vars.insert(name.to_ascii_lowercase(), value);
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
) -> Result<Vec<EvalValue<'static>>, SqlError> {
    let mut row: Vec<Value> = schema
        .columns
        .iter()
        .enumerate()
        .map(|(idx, col)| {
            if col.auto_increment {
                make_zero_int_for_col(col.col_type)
            } else if is_required_column(schema, idx) {
                ignored_default(col).unwrap_or(Value::Null)
            } else {
                schema.column_default(idx).cloned().unwrap_or(Value::Null)
            }
        })
        .collect();
    let mut out = Vec::with_capacity(exprs.len());
    for (&col_idx, expr) in target_indices.iter().zip(exprs) {
        // Only `DEFAULT` may name it, and it is computed from the whole row.
        if schema.columns[col_idx].is_generated() {
            out.push(EvalValue::Null);
            continue;
        }
        let value = if matches!(expr.kind, ExprKind::DefaultVal) {
            resolve_insert_default_eval_value(schema, col_idx, &row, ctx)?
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
    }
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
        if stmt.on_duplicate.iter().any(|a| calls_values(&a.value)) {
            self.last_warnings.push(WarningEntry {
                level: "Warning",
                code: 1287,
                message:
                    "'VALUES function' is deprecated and will be removed in a future release. \
                    Please use an alias (INSERT INTO ... VALUES (...) AS alias) and replace \
                    VALUES(col) in the ON DUPLICATE KEY UPDATE clause with alias.col instead"
                        .into(),
            });
        }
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
        // MySQL does not count a row that a `CHECK` rejected.
        let checked = outcome
            .warnings
            .iter()
            .filter(|w| matches!(w.code, 3819 | 1369))
            .count() as u64;
        let records = self.config.functions.records().saturating_sub(checked);
        let duplicates = if stmt.mode == InsertMode::Replace {
            affected_rows.saturating_sub(records)
        } else if stmt.mode == InsertMode::Ignore {
            records.saturating_sub(changed_rows)
        } else if stmt.on_duplicate.is_empty() {
            0
        } else {
            let unchanged = if self.config.found_rows {
                matched_rows.saturating_sub(changed_rows)
            } else {
                0
            };
            affected_rows.saturating_sub(changed_rows + unchanged)
        };
        self.last_info = Some(format!(
            "Records: {records}  Duplicates: {duplicates}  Warnings: {}",
            self.last_warnings.len()
        ));
    }
}

fn calls_values(expr: &Expr<'_>) -> bool {
    fn walk(expr: &mut Expr<'_>) -> Result<(), ()> {
        if matches!(&expr.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("VALUES"))
        {
            return Err(());
        }
        expr.for_each_child_mut(&mut walk)
    }
    walk(&mut expr.clone()).is_err()
}
