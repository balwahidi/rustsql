//! How MySQL reads the string of one column as a number for another column, which differs from
//! how it stores the same string from a statement.

use std::borrow::Cow;

use crate::catalog::{ColumnDef, legacy_max_bytes};
use crate::error::{ErrorCategory, SqlError};
use crate::exec::EvalValue;
use crate::exec::ignore::numeric_prefix;
use crate::stmt_env;
use crate::types::{ColumnType, DecimalVal};

/// A `TEXT` or `BLOB` is read with fewer warnings than other strings.
fn is_lob(column: &ColumnDef) -> bool {
    matches!(column.col_type, ColumnType::Text | ColumnType::Blob)
}

fn truncated(kind: &str, text: &str) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1292,
        "22007",
        format!("Truncated incorrect {kind} value: '{text}'"),
        None,
    )
}

/// An error in a strict mode, and else a warning.
fn refuse(error: SqlError, strict: bool) -> Result<(), SqlError> {
    if strict {
        return Err(error);
    }
    stmt_env::warn(error.errno, error.message);
    Ok(())
}

/// The value for a `DECIMAL` column: the number that the string starts with. What follows it is
/// not looked at in a `TEXT` or `BLOB`.
pub(super) fn decimal(
    text: &str,
    from: &ColumnDef,
    to: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let prefix = numeric_prefix(text);
    let parsed = DecimalVal::parse_str(prefix);
    let too_large = matches!(parsed, Err(crate::decimal::OVERFLOW));
    if prefix.is_empty() {
        let message = format!(
            "Incorrect decimal value: '{text}' for column '{}' at row {row}",
            to.name
        );
        refuse(SqlError::type_error(message, None), strict)?;
    }
    let cut = prefix.len() < text.trim().len();
    if (prefix.is_empty() || cut || too_large) && !is_lob(from) {
        refuse(truncated("DECIMAL", text), strict)?;
    }
    if too_large {
        refuse(truncated("DECIMAL", text), strict)?;
        // Storing it says that it is out of range.
        return Ok(EvalValue::Text(Cow::Owned(prefix.to_owned())));
    }
    Ok(EvalValue::Decimal(
        parsed.unwrap_or_else(|_| DecimalVal::from_i128(0)),
    ))
}

/// The value for a `BIT` column: the integer that the string starts with, as a signed 64-bit
/// number whose bits are taken.
pub(super) fn bit(
    text: &str,
    from: &ColumnDef,
    strict: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let start = text.trim_start();
    let negative = start.starts_with('-');
    let unsigned = start.strip_prefix(['-', '+']).unwrap_or(start);
    let digits = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    let rest = &unsigned[digits..];
    let number = unsigned[..digits].bytes().try_fold(0i64, |n, digit| {
        let digit = i64::from(digit - b'0');
        let n = n.checked_mul(10)?;
        if negative {
            n.checked_sub(digit)
        } else {
            n.checked_add(digit)
        }
    });
    let good = digits > 0 && number.is_some();
    // MySQL 8.4 also says nothing if exactly two bytes follow in a `VARCHAR` or `VARBINARY`
    // whose length takes one byte.
    let quiet = rest.trim_ascii().is_empty() || rest.len() == 2 && has_short_length(from);
    if !(good && quiet) && !is_lob(from) {
        refuse(truncated("INTEGER", text), strict)?;
    }
    let number = number.unwrap_or(if negative { i64::MIN } else { i64::MAX });
    Ok(EvalValue::UInt(number as u64))
}

fn has_short_length(column: &ColumnDef) -> bool {
    let extra = column.extra.as_deref();
    let legacy = extra.and_then(|extra| extra.legacy_collation);
    match column.col_type {
        ColumnType::Varchar(chars) => chars * legacy.map_or(4, legacy_max_bytes) <= 255,
        ColumnType::VarBinary(bytes) => bytes <= 255,
        _ => false,
    }
}

/// The value of a binary column for a column that is none, which reads it as a string.
pub(super) fn of_binary<'v>(
    bytes: &[u8],
    to: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<EvalValue<'v>, SqlError> {
    use ColumnType as T;
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        // A string column takes what is UTF-8 before the first byte that is not.
        Err(error) if matches!(to.col_type, T::Char(_) | T::Varchar(_) | T::Text) => {
            let message = format!(
                "Incorrect string value for column '{}' at row {row}",
                to.name
            );
            refuse(SqlError::type_error(message, None), strict)?;
            String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    };
    // To a binary string, a space at the end of a number is not one to skip.
    let number = to.col_type.is_integer() || matches!(to.col_type, T::Float | T::Double | T::Year);
    let text = if number && text.ends_with(' ') && !text.trim().is_empty() {
        text + "\0"
    } else {
        text
    };
    Ok(EvalValue::Text(Cow::Owned(text)))
}
