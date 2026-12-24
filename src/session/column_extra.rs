//! `ON UPDATE CURRENT_TIMESTAMP`, `DEFAULT (expr)` and column comments.

use super::*;
use crate::catalog::ColumnExtra;
use crate::exec::{check_default_expr, expr_reads_columns};

/// Checks the clauses of `column` and returns what the catalog has to keep of them.
pub(crate) fn column_extra(
    column: &ColumnDefAst<'_>,
    ctx: EvalCtx<'_>,
) -> Result<Option<Box<ColumnExtra>>, SqlError> {
    let name = column.name.name.as_ref();
    let span = Some(column.name.span);
    if let Some(fsp) = column.on_update_now
        && (!matches!(
            column.col_type,
            ColumnType::DateTime | ColumnType::Timestamp
        ) || fsp != column.temporal_fsp)
    {
        return Err(SqlError::new(
            ErrorCategory::Constraint,
            1294,
            "HY000",
            format!("Invalid ON UPDATE clause for '{name}' column"),
            span,
        ));
    }
    if let Some(default) = &column.default_expr {
        if column.auto_increment {
            return Err(SqlError::invalid_default(name, span));
        }
        check_default_expr(&default.expr, name)?;
        if expr_reads_columns(&default.expr) {
            return Err(SqlError::unsupported(
                "DEFAULT expressions that read other columns are not supported",
                span,
            ));
        }
        validate_single_table_expr(&default.expr, None, ctx, &[], "default value expression")?;
    }
    let extra = ColumnExtra {
        on_update_now: column.on_update_now.is_some(),
        default_expr: column.default_expr.as_ref().map(|d| d.sql.to_string()),
        comment: column.comment.clone(),
        float_scale: column.float_scale,
        legacy_collation: column.legacy_collation,
        unsigned: column.unsigned_number,
        invisible: column.invisible,
    };
    Ok((extra != ColumnExtra::default()).then(|| Box::new(extra)))
}

/// The value of the column's `DEFAULT (expr)` for one row, if it has one.
pub(super) fn default_expr_value(
    column: &ColumnDef,
    ctx: EvalCtx<'_>,
) -> Result<Option<EvalValue<'static>>, SqlError> {
    let Some(sql) = column.default_expr() else {
        return Ok(None);
    };
    let expr = crate::parser::parse_expr_standalone(sql, ctx.config)?;
    let value = eval_single_table_expr_with_alias(&expr, None, None, None, ctx, &[], "default")?;
    let value = assigned_value(&expr, value, column, None, None, ctx, &[]);
    Ok(Some(value.into_owned()))
}

/// Sets the `ON UPDATE CURRENT_TIMESTAMP` columns of a row that an update has changed, except
/// those the statement assigned itself.
pub(super) fn stamp_on_update(
    schema: &TableSchema,
    before: &[Value],
    after: &mut [Value],
    assigned: impl Fn(usize) -> bool,
    ctx: EvalCtx<'_>,
) {
    if !schema.columns.iter().any(ColumnDef::on_update_now) || before == after {
        return;
    }
    for (index, column) in schema.columns.iter().enumerate() {
        if column.on_update_now() && !assigned(index) {
            after[index] = Value::DateTime(truncate_datetime_us_to_fsp(
                ctx.now_utc_us,
                column.temporal_fsp,
            ));
        }
    }
}
