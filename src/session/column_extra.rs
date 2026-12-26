//! `ON UPDATE CURRENT_TIMESTAMP`, `DEFAULT (expr)` and column comments.

use super::*;
use crate::catalog::ColumnExtra;
use crate::exec::check_default_expr;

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
    }
    let extra = ColumnExtra {
        on_update_now: column.on_update_now.is_some(),
        default_expr: column.default_expr.as_ref().map(|default| {
            canonicalize_check_constraint_sql(&default.sql, ctx.config.no_backslash_escapes)
        }),
        comment: column.comment.clone(),
        float_scale: column.float_scale,
        legacy_collation: column.legacy_collation,
        unsigned: column.unsigned_number,
        invisible: column.invisible,
        ..ColumnExtra::default()
    };
    Ok((extra != ColumnExtra::default()).then(|| Box::new(extra)))
}

/// A literal default as the catalog keeps it: that of a `TIMESTAMP` is a moment in UTC, and no
/// default is the same as `DEFAULT NULL`, as a dump writes both alike.
pub(crate) fn stored_default(
    column: &mut ColumnDef,
    default: Option<Value>,
    ctx: EvalCtx<'_>,
) -> Option<Value> {
    let (moment, default) = match default {
        Some(Value::DateTime(us)) if column.col_type == ColumnType::Timestamp => {
            let utc = us.saturating_sub(ctx.config.tz_offset_us());
            (true, Some(Value::DateTime(utc)))
        }
        other => (false, other.filter(|value| !matches!(value, Value::Null))),
    };
    column.set_default_is_moment(moment);
    default
}

/// What `DEFAULT` stands for in a column that has none.
pub(super) fn without_default(col: &ColumnDef, ctx: EvalCtx<'_>) -> Result<Value, SqlError> {
    if !col.not_null && !col.has_no_default() {
        return Ok(Value::Null);
    }
    if has_implicit_default(col)
        && let Some(value) = omitted_default(col)
    {
        return Ok(value);
    }
    let missing = SqlError::missing_required_field(&col.name);
    if (!ctx.config.strict_mode || ctx.config.functions.ignores_errors())
        && let Some(value) = omitted_default(col)
    {
        crate::stmt_env::warn(missing.errno, missing.message);
        return Ok(value);
    }
    Err(missing)
}

/// Whether MySQL hands a row to the engine although the update stores what is there: it has set a
/// `NULL` to `NULL` in a column whose literal `DEFAULT` is neither zero nor empty.
///
/// MySQL first compares the records, also under a `NULL`. There a row that was read has the bytes of
/// the default, and a column that was just set to `NULL` has none.
pub(super) fn rewrites_null(
    schema: &TableSchema,
    before: &[Value],
    after: &[Value],
    assigned: impl Fn(usize) -> bool,
) -> bool {
    let is_null = |row: &[Value], index: usize| matches!(row[index], Value::Null);
    (0..schema.columns.len()).any(|index| {
        is_null(before, index)
            && is_null(after, index)
            && assigned(index)
            && has_default_bytes(schema, index)
    })
}

/// Whether the default of a column is stored as something else than all zeros and no text.
fn has_default_bytes(schema: &TableSchema, index: usize) -> bool {
    let Some(default) = schema.stored_default(index) else {
        return false;
    };
    let column_type = schema.columns[index].col_type;
    match default {
        Value::Null => false,
        Value::TinyInt(n) => *n != 0,
        Value::SmallInt(n) => *n != 0,
        Value::Int(n) => *n != 0,
        Value::BigInt(n) => *n != 0,
        Value::UInt(n) => *n != 0,
        Value::Float32(n) => n.to_bits() != 0,
        Value::Float(n) => n.to_bits() != 0,
        Value::Decimal(n) => !n.is_zero(),
        Value::Time(n) => *n != 0,
        Value::Year(n) => *n != 0,
        Value::Bit { value, .. } => *value != 0,
        Value::Set { bits, .. } => *bits != 0,
        // `CHAR` is padded with spaces and `BINARY` with zeros, as an emptied one is.
        Value::Text(text) if matches!(column_type, ColumnType::Char(_)) => {
            !text.trim_end_matches(' ').is_empty()
        }
        Value::Text(text) => !text.is_empty(),
        Value::Bytes(bytes) if matches!(column_type, ColumnType::Binary(_)) => {
            bytes.iter().any(|&byte| byte != 0)
        }
        Value::Bytes(bytes) => !bytes.is_empty(),
        Value::Date(_) | Value::DateTime(_) | Value::Enum { .. } | Value::Json(_) => true,
    }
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
    if !schema.columns.iter().any(ColumnDef::on_update_now)
        || (before == after && !rewrites_null(schema, before, after, &assigned))
    {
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
