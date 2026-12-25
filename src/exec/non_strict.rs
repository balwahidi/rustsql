//! What a non-strict `sql_mode` stores where a strict one raises an error: the value is
//! clipped, truncated or replaced by the column type's implicit default, with a warning.

use super::{EvalValue, coerce_column_value};
use crate::catalog::ColumnDef;
use crate::error::SqlError;
use crate::stmt_env;
use crate::types::{ColumnType, Value};

/// The number a string starts with, which is what MySQL keeps of one that is not a number.
pub(super) fn leading_number(text: &str) -> &str {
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
    if col.col_type == ColumnType::Json {
        return Err(error);
    }
    let numeric = !col.col_type.is_text_like();
    // A number followed by other text is truncated; anything else is an incorrect value.
    let truncated = matches!(&val, EvalValue::Text(t) if leading_number(t) != "0");
    let warnings = stmt_env::warning_count();
    let stored = match coerce_column_value(val.clone(), col, row_num, false) {
        Ok(stored) => stored,
        Err(still) => {
            let EvalValue::Text(text) = val else {
                return Err(still);
            };
            if !numeric {
                return Err(still);
            }
            let number = match leading_number(&text) {
                // Not the string '0', which is the year 2000.
                "0" => EvalValue::Int(0),
                number => EvalValue::Text(std::borrow::Cow::Borrowed(number)),
            };
            coerce_column_value(number, col, row_num, false).map_err(|_| still)?
        }
    };
    if stmt_env::warning_count() > warnings {
        return Ok(stored);
    }
    let (code, message) = match error.errno {
        1406 if matches!(col.col_type, ColumnType::Bit(_)) => {
            let error = SqlError::out_of_range(&col.name, row_num);
            (error.errno, error.message)
        }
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
