//! What a non-strict `sql_mode` stores where a strict one raises an error: the value is
//! clipped, truncated or replaced by the column type's implicit default, with a warning.

use super::{EvalValue, coerce_column_value};
use crate::catalog::ColumnDef;
use crate::error::SqlError;
use crate::stmt_env;
use crate::types::{ColumnType, Value};

/// The value a `NOT NULL` column without a default takes. Temporal types have none here,
/// because zero dates cannot be stored.
pub(crate) fn implicit_default(col: &ColumnDef) -> Option<EvalValue<'static>> {
    Some(match col.col_type {
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Json => {
            return None;
        }
        ColumnType::Enum => EvalValue::Int(1),
        t if t.is_text_like() || matches!(t, ColumnType::Blob | ColumnType::VarBinary(_)) => {
            EvalValue::Text(std::borrow::Cow::Borrowed(""))
        }
        _ => EvalValue::Int(0),
    })
}

/// The number a string starts with, which is what MySQL keeps of one that is not a number.
fn leading_number(text: &str) -> &str {
    let text = text.trim_start();
    let mut end = 0;
    let mut dot = false;
    for (i, c) in text.char_indices() {
        match c {
            '+' | '-' if i == 0 => {}
            '0'..='9' => end = i + 1,
            '.' if !dot => dot = true,
            _ => break,
        }
    }
    if end == 0 { "0" } else { &text[..end] }
}

/// Stores `val` after the strict conversion failed with `error`.
pub(crate) fn coerce_loosely(
    val: EvalValue<'_>,
    col: &ColumnDef,
    row_num: usize,
    error: SqlError,
) -> Result<Value, SqlError> {
    let numeric = !col.col_type.is_text_like();
    // A number followed by other text is truncated; anything else is an incorrect value.
    let truncated = matches!(&val, EvalValue::Text(t) if leading_number(t) != "0");
    let stored = match coerce_column_value(val.clone(), col, row_num, false) {
        Ok(stored) => stored,
        Err(still) => {
            let EvalValue::Text(text) = val else {
                return Err(still);
            };
            if !numeric {
                return Err(still);
            }
            let number = EvalValue::Text(std::borrow::Cow::Borrowed(leading_number(&text)));
            coerce_column_value(number, col, row_num, false).map_err(|_| still)?
        }
    };
    let (code, message) = match error.errno {
        1366 | 1292 if !truncated => (error.errno, error.message),
        1406 | 1265 | 1366 | 1292 => (
            1265,
            format!("Data truncated for column '{}' at row {row_num}", col.name),
        ),
        code => (code, error.message),
    };
    stmt_env::warn(code, message);
    Ok(stored)
}
