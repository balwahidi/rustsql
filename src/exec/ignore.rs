//! What `IGNORE` does with a value a column cannot take: MySQL stores the closest value it can
//! and warns, where the statement would otherwise fail.

use super::{EvalCtx, EvalValue, coerce_column_value, coerce_for_column, stored_json};
use crate::catalog::ColumnDef;
use crate::error::SqlError;
use crate::types::{ColumnType, Value};

/// `coerce_for_column` for a value that an `INSERT`, `UPDATE` or `LOAD DATA` stores.
pub fn coerce_dml(
    val: EvalValue<'_>,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
    ctx: EvalCtx<'_>,
) -> Result<Value, SqlError> {
    if matches!(val, EvalValue::Null) && col.not_null {
        let rule = ctx.config.functions.null_rule();
        if rule.kept {
            return Ok(Value::Null);
        }
        if rule.stores_default || ctx.config.functions.ignores_errors() {
            let error = SqlError::cannot_be_null(&col.name);
            let value = ignored_default(col).ok_or_else(|| error.clone())?;
            ctx.config.functions.warn_null(error.errno, error.message);
            return Ok(value);
        }
    }
    if !ctx.config.functions.ignores_errors() {
        return coerce_for_column(val, col, row_num, strict_mode);
    }
    if let EvalValue::Json(text) = &val
        && let Some(converted) = stored_json::for_column(text, col, row_num)
    {
        if let Some(problem) = converted.problem {
            ctx.config.functions.warn(problem.errno, problem.message);
        }
        return coerce_dml(converted.value, col, row_num, strict_mode, ctx);
    }
    let val = super::convert::for_time_column(val, col, row_num, false);
    let error = match coerce_for_column(val.clone(), col, row_num, true) {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let warn = |code: u16, message: String| ctx.config.functions.warn(code, message);
    let truncated = || format!("Data truncated for column '{}' at row {row_num}", col.name);
    if let EvalValue::Text(text) = &val
        && let Some(kind) = numeric_kind(col.col_type)
    {
        let prefix = numeric_prefix(text);
        if prefix.is_empty() {
            let value = ignored_default(col).ok_or(error)?;
            warn(
                1366,
                format!(
                    "Incorrect {kind} value: '{text}' for column '{}' at row {row_num}",
                    col.name
                ),
            );
            return Ok(value);
        }
        if prefix.len() < text.trim().len() {
            warn(1265, truncated());
        }
        let prefix = || EvalValue::Text(prefix.to_owned().into());
        return coerce_for_column(prefix(), col, row_num, true).or_else(|error| {
            let value = coerce_column_value(prefix(), col, row_num, false)?;
            warn(error.errno, error.message);
            Ok(value)
        });
    }
    match coerce_column_value(val, col, row_num, false) {
        Ok(value) => {
            if error.errno == 1406 && !matches!(col.col_type, ColumnType::Bit(_)) {
                warn(1265, truncated());
            } else {
                warn(error.errno, error.message);
            }
            Ok(value)
        }
        Err(_) => Err(error),
    }
}

/// The value MySQL stores in a `NOT NULL` column that is given `NULL`. `None` for the types whose
/// zero value RustSQL cannot hold.
pub fn ignored_default(col: &ColumnDef) -> Option<Value> {
    let zero = match col.col_type {
        ColumnType::Char(_)
        | ColumnType::Varchar(_)
        | ColumnType::Text
        | ColumnType::Blob
        | ColumnType::VarBinary(_)
        | ColumnType::Binary(_) => EvalValue::Text("".into()),
        ColumnType::Enum => {
            return Some(Value::Enum {
                idx: 0,
                label: "".into(),
            });
        }
        ColumnType::Json => EvalValue::Text("null".into()),
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => return None,
        _ => EvalValue::Int(0),
    };
    coerce_for_column(zero, col, 1, true).ok()
}

/// What a column without a default stores when nothing names it and the statement goes on.
pub fn omitted_default(col: &ColumnDef) -> Option<Value> {
    if !col.not_null {
        Some(Value::Null)
    } else if col.col_type == ColumnType::Enum {
        // The first member, and not the empty value that a given `NULL` becomes.
        coerce_for_column(EvalValue::Int(1), col, 1, true).ok()
    } else {
        ignored_default(col)
    }
}

/// The error for a string that a column of numbers cannot take.
pub(super) fn no_number(text: &str, col: &ColumnDef, row_num: usize) -> SqlError {
    match numeric_kind(col.col_type) {
        Some(kind @ ("integer" | "decimal")) if numeric_prefix(text).is_empty() => {
            SqlError::type_error(
                format!(
                    "Incorrect {kind} value: '{text}' for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )
        }
        _ => SqlError::data_truncated(&col.name, row_num),
    }
}

fn numeric_kind(col_type: ColumnType) -> Option<&'static str> {
    match col_type {
        ColumnType::TinyInt
        | ColumnType::TinyIntUnsigned
        | ColumnType::SmallInt
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumInt
        | ColumnType::MediumIntUnsigned
        | ColumnType::Int
        | ColumnType::IntUnsigned
        | ColumnType::BigInt
        | ColumnType::BigIntUnsigned
        | ColumnType::Year => Some("integer"),
        ColumnType::Decimal { .. } => Some("decimal"),
        ColumnType::Float => Some("float"),
        ColumnType::Double => Some("double"),
        _ => None,
    }
}

/// The longest start of `text` that reads as a number.
pub(crate) fn numeric_prefix(text: &str) -> &str {
    let text = text.trim();
    let bytes = text.as_bytes();
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let sign = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let mut end = sign + digits(sign);
    let mut seen = end > sign;
    if bytes.get(end) == Some(&b'.') {
        let fraction = digits(end + 1);
        seen |= fraction > 0;
        end += 1 + fraction;
    }
    if !seen {
        return "";
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
        let exponent = digits((end + 1 + sign).min(bytes.len()));
        if exponent > 0 {
            end += 1 + sign + exponent;
        }
    }
    &text[..end]
}
