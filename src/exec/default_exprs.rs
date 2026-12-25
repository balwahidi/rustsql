//! `DEFAULT (expr)`: what the expression may read, and its value for a row.

use super::*;
use crate::ast::DefaultExprAst;

/// Checks what does not depend on the other columns, before the column exists.
pub(crate) fn check_default_expr(expr: &Expr<'_>, column: &str) -> Result<(), SqlError> {
    let is_row = |kind: &ExprKind<'_>| matches!(kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("ROW"));
    if is_row(&expr.kind) {
        return Err(refused(
            3771,
            format!("Default value expression of column '{column}' cannot refer to a row value."),
        ));
    }
    validate_deterministic_expr(expr, None, &DeterministicExprContext::Default(column))?;
    Ok(())
}

fn refused(errno: u16, message: String) -> SqlError {
    SqlError::new(ErrorCategory::Constraint, errno, "HY000", message, None)
}

/// Error 3773, for `DEFAULT(column)` of a column with a `DEFAULT (expr)`.
pub(super) fn no_default_function(span: Option<Span>) -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        3773,
        "HY000",
        "DEFAULT function cannot be used with default value expressions",
        span,
    )
}

/// Error 1364, for `DEFAULT(column)` of a column that has none.
pub(super) fn has_no_default(column: &ColumnDef, span: Option<Span>) -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        1364,
        "HY000",
        format!("Field '{}' doesn't have a default value", column.name),
        span,
    )
}

/// The columns that the `DEFAULT (expr)` of a column reads.
fn columns_read(schema: &TableSchema, expr: &Expr<'_>) -> Vec<usize> {
    let columns = schema.columns.iter().enumerate();
    columns
        .filter(|(_, column)| expr_references_column(expr, &column.name))
        .map(|(index, _)| index)
        .collect()
}

/// Checks each `DEFAULT (expr)` of a table against its columns: they exist, and those that come
/// later have a value before the expression is computed.
pub(crate) fn check_default_exprs(schema: &TableSchema, ctx: EvalCtx<'_>) -> Result<(), SqlError> {
    for (index, column) in schema.columns.iter().enumerate() {
        let Some(sql) = column.default_expr() else {
            continue;
        };
        let expr = stored_exprs::parsed(sql)?;
        let context = DeterministicExprContext::Default(&column.name);
        for read in validate_deterministic_expr(&expr, Some(schema), &context)? {
            let other = &schema.columns[read];
            if other.auto_increment {
                return Err(refused(
                    3768,
                    format!(
                        "Default value expression of column '{}' cannot refer to an \
                         auto-increment column.",
                        column.name
                    ),
                ));
            }
            // Its own `DEFAULT (expr)` makes a column that reads itself one of these.
            if read >= index && (other.is_generated() || other.default_expr().is_some()) {
                if read == index && calls_default(&expr) {
                    return Err(no_default_function(None));
                }
                return Err(refused(
                    3767,
                    format!(
                        "Default value expression of column '{}' cannot refer to a column \
                         defined after it if that column is a generated column or has an \
                         expression as default value.",
                        column.name
                    ),
                ));
            }
        }
        check_default_calls(&expr, schema)?;
        validate_single_table_expr(&expr, Some(schema), ctx, &[], "default value expression")?;
    }
    Ok(())
}

fn calls_default(expr: &Expr<'_>) -> bool {
    scan::expr_any(
        expr,
        &|kind| matches!(kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("DEFAULT")),
    )
}

/// `DEFAULT(column)` needs a column with a literal default.
fn check_default_calls(expr: &Expr<'_>, schema: &TableSchema) -> Result<(), SqlError> {
    let mut result = Ok(());
    if let ExprKind::FuncCall { name, args } = &expr.kind
        && name.eq_ignore_ascii_case("DEFAULT")
        && let [
            Expr {
                kind: ExprKind::Column { column, .. },
                ..
            },
        ] = args.as_slice()
        && let Some((index, _)) = schema.find_column(&column.name)
    {
        result = literal_default(schema, index, None).map(drop);
    }
    scan::for_each_operand(expr, &mut |operand| {
        if result.is_ok() {
            result = check_default_calls(operand, schema);
        }
    });
    result
}

/// The value of `DEFAULT(column)`.
pub(super) fn literal_default(
    schema: &TableSchema,
    index: usize,
    span: Option<Span>,
) -> Result<EvalValue<'static>, SqlError> {
    let column = &schema.columns[index];
    if let Some(value) = schema.column_default(index) {
        return Ok(value_to_eval(&value).into_owned());
    }
    if column.default_expr().is_some() {
        return Err(no_default_function(span));
    }
    if column.has_no_default() {
        return Err(has_no_default(column, span));
    }
    if column.auto_increment {
        return Ok(EvalValue::Int(0));
    }
    if column.is_generated() || (column.not_null && !column.default_current_timestamp) {
        return Err(has_no_default(column, span));
    }
    Ok(EvalValue::Null)
}

/// The value of the column's `DEFAULT (expr)` for `row`, if it has one. It reads the columns that
/// the row already has values for.
pub(crate) fn default_expr_value(
    schema: &TableSchema,
    index: usize,
    row: &[Value],
    ctx: EvalCtx<'_>,
) -> Result<Option<EvalValue<'static>>, SqlError> {
    let column = &schema.columns[index];
    let Some(sql) = column.default_expr() else {
        return Ok(None);
    };
    let expr = stored_exprs::parsed(sql)?;
    let scope = expr_reads_columns(&expr).then(|| table_scope(ctx, schema));
    let source = if scope.is_some() {
        EvalSource::Row(row)
    } else {
        EvalSource::None
    };
    let label = "default value expression";
    let value = eval_expr_inner(&expr, scope.as_deref(), source, None, ctx, &[], label)?;
    let value = assigned_value(&expr, value, column, scope.as_deref(), None, ctx, &[]);
    Ok(Some(to_store(&expr, value).into_owned()))
}

/// Whether the `DEFAULT (expr)` of the column reads others, so that it depends on the row.
pub(crate) fn default_reads_columns(column: &ColumnDef) -> bool {
    let expr = column.default_expr().map(stored_exprs::parsed);
    matches!(expr, Some(Ok(expr)) if expr_reads_columns(&expr))
}

/// Computes the `DEFAULT (expr)` of the columns that a statement does not name, once the others
/// have their values. They are computed in the order of the columns, together with
/// `CURRENT_TIMESTAMP`, and an expression sees `NULL` in those that come later. A generated column
/// has the value that it has before.
pub(crate) fn fill_default_exprs(
    schema: &TableSchema,
    row: &mut [Value],
    is_named: impl Fn(usize) -> bool,
    row_num: usize,
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    let columns = || schema.columns.iter().enumerate();
    let is_computed = |(index, column): &(usize, &ColumnDef)| {
        column.default_expr().is_some() && !is_named(*index)
    };
    if !columns().any(|column| is_computed(&column)) {
        return Ok(());
    }
    let mut read = Vec::new();
    for (_, column) in columns().filter(is_computed) {
        if let Some(sql) = column.default_expr() {
            read.extend(columns_read(schema, &*stored_exprs::parsed(sql)?));
        }
    }
    let mut times = Vec::new();
    for (index, column) in columns() {
        if column.default_current_timestamp && !is_named(index) && read.contains(&index) {
            times.push((index, std::mem::replace(&mut row[index], Value::Null)));
        }
    }
    if read
        .iter()
        .any(|&index| schema.columns[index].is_generated())
    {
        // The row is not complete: an error here is one of the values that are still missing.
        let _ = preview_generated_columns(schema, None, row, ctx.config);
    }
    for (index, column) in columns() {
        if let Some((_, time)) = times.iter_mut().find(|(at, _)| *at == index) {
            row[index] = std::mem::replace(time, Value::Null);
        } else if is_computed(&(index, column))
            && let Some(value) = default_expr_value(schema, index, row, ctx)?
        {
            row[index] = coerce_dml(value, column, row_num, ctx.config.strict_mode, ctx)?;
        }
    }
    Ok(())
}

/// Computes the last column of a row, which `ALTER TABLE` adds.
pub(crate) fn fill_added_column(
    schema: &TableSchema,
    row: &mut [Value],
    row_num: usize,
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    let last = schema.columns.len() - 1;
    if let Some(value) = default_expr_value(schema, last, row, ctx)? {
        let column = &schema.columns[last];
        row[last] = coerce_dml(value, column, row_num, ctx.config.strict_mode, ctx)?;
        return Ok(());
    }
    compute_added_column(schema, row, ctx.config)
}

/// Error 3766 if `column` is read by the default of one of the columns that `is_kept` names.
pub(crate) fn check_not_read_by_default(
    schema: &TableSchema,
    column: &str,
    is_kept: impl Fn(&ColumnDef) -> bool,
) -> Result<(), SqlError> {
    for other in schema.columns.iter().filter(|other| is_kept(other)) {
        if let Some(sql) = other.default_expr()
            && expr_references_column(&*stored_exprs::parsed(sql)?, column)
        {
            return Err(refused(
                3766,
                format!(
                    "Column '{column}' of table '{}' has a default value expression dependency \
                     and cannot be dropped or renamed.",
                    schema.name
                ),
            ));
        }
    }
    Ok(())
}

/// Error 1674 for an expression whose value would differ on a replica that runs the `ALTER TABLE`.
pub(crate) fn check_added_default(default: &DefaultExprAst<'_>) -> Result<(), SqlError> {
    const UNSAFE: [&str; 9] = [
        "RAND",
        "UUID",
        "UUID_SHORT",
        "RANDOM_BYTES",
        "SYSDATE",
        "USER",
        "CURRENT_USER",
        "SESSION_USER",
        "SYSTEM_USER",
    ];
    let is_unsafe = |kind: &ExprKind<'_>| match kind {
        ExprKind::CurrentUser => true,
        ExprKind::FuncCall { name, .. } => UNSAFE.iter().any(|f| f.eq_ignore_ascii_case(name)),
        _ => false,
    };
    if scan::expr_any(&default.expr, &is_unsafe) {
        return Err(refused(
            1674,
            "Statement is unsafe because it uses a system function that may return a different \
             value on the replica."
                .to_owned(),
        ));
    }
    Ok(())
}
