//! How MySQL reads the value of one column for another, which differs from how it stores the same
//! value from a statement.

use std::borrow::Cow;

use crate::catalog::{ColumnDef, legacy_max_bytes};
use crate::error::{ErrorCategory, SqlError};
use crate::exec::EvalValue;
use crate::exec::ignore::numeric_prefix;
use crate::json::{JsonValue, parse_json};
use crate::stmt_env;
use crate::types::{ColumnType, DecimalVal, Value, format_f64};

/// `2^63`, the first number that is no `BIGINT`.
const I64_LIMIT: f64 = 9_223_372_036_854_775_808.0;
/// The first number of more digits than a `DECIMAL` has.
pub(super) const DECIMAL_LIMIT: f64 = 1e65;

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

/// The value of a JSON document for a `DECIMAL` or `BIT` column.
pub(super) fn of_json(
    document: &str,
    to: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let bit = matches!(to.col_type, ColumnType::Bit(_));
    let kind = if bit { "INTEGER" } else { "DECIMAL" };
    let invalid = |errno| {
        SqlError::new(
            ErrorCategory::TypeError,
            errno,
            "22018",
            format!(
                "Invalid JSON value for CAST to {kind} from column {} at row {row}",
                to.name
            ),
            None,
        )
    };
    // As a `BIT` takes the bits of a signed number, so a `DECIMAL` reads a large one as negative.
    let signed = |n: i64| {
        if bit {
            EvalValue::UInt(n as u64)
        } else {
            EvalValue::Int(n.into())
        }
    };
    Ok(match parse_json(document, None)? {
        JsonValue::Bool(value) => signed(value.into()),
        JsonValue::Int(number) => signed(number),
        JsonValue::UInt(number) if bit => EvalValue::UInt(number),
        JsonValue::UInt(number) => signed(number as i64),
        JsonValue::Decimal(number) if bit => signed(number.to_bits() as i64),
        JsonValue::Decimal(number) => EvalValue::Decimal(number),
        JsonValue::Double(number) if bit => {
            if number.abs() >= I64_LIMIT {
                refuse(invalid(3155), strict)?;
                EvalValue::UInt(u64::MAX)
            } else {
                signed(number.round_ties_even() as i64)
            }
        }
        JsonValue::Double(number) => {
            if number.abs() >= DECIMAL_LIMIT {
                refuse(truncated(kind, &format_f64(number)), strict)?;
                refuse(invalid(3155), strict)?;
            }
            EvalValue::Float(number)
        }
        JsonValue::String(text) => {
            let number = numeric_prefix(&text);
            let number = match number.find(['.', 'e', 'E']) {
                Some(end) if bit => &number[..end],
                _ => number,
            };
            if number.is_empty() || number.len() < text.trim().len() {
                refuse(invalid(3156), strict)?;
            }
            let parsed = DecimalVal::parse_str(number).unwrap_or(DecimalVal::from_i128(0));
            if bit {
                signed(parsed.to_bits() as i64)
            } else {
                EvalValue::Decimal(parsed)
            }
        }
        JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => {
            refuse(invalid(3156), strict)?;
            signed(0)
        }
    })
}

/// The integer that a number column hands to an integer, `YEAR` or `BIT` column.
pub(super) fn integer(value: &Value, strict: bool) -> Result<Option<i64>, SqlError> {
    Ok(Some(match value {
        Value::TinyInt(n) => (*n).into(),
        Value::SmallInt(n) => (*n).into(),
        Value::Int(n) => (*n).into(),
        Value::BigInt(n) => *n,
        Value::UInt(n) | Value::Bit { value: n, .. } => *n as i64,
        Value::Year(year) => (*year).into(),
        Value::Decimal(number) => number.to_bits() as i64,
        // MySQL does not check the range of a `FLOAT`: what is beyond it is the smallest number.
        Value::Float32(number) if f64::from(number.abs()) >= I64_LIMIT => i64::MIN,
        Value::Float32(number) => f64::from(*number).round_ties_even() as i64,
        Value::Float(number) => {
            if number.abs() >= I64_LIMIT {
                refuse(truncated("INTEGER", &format_f64(*number)), strict)?;
            }
            number.round_ties_even() as i64
        }
        _ => return Ok(None),
    }))
}

/// What `cp1252`, which MySQL calls `latin1`, has from `0x80` to `0x9F`.
const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

pub(super) fn is_latin1(column: &ColumnDef) -> bool {
    let extra = column.extra.as_deref();
    extra
        .and_then(|extra| extra.legacy_collation)
        .is_some_and(|name| name.starts_with("latin1"))
}

pub(super) fn latin1_bytes(text: &str) -> Vec<u8> {
    let byte = |c: char| match CP1252.iter().position(|&high| high == c) {
        Some(at) => 0x80 + at as u8,
        None => u8::try_from(u32::from(c)).unwrap_or(b'?'),
    };
    text.chars().map(byte).collect()
}

pub(super) fn latin1_text(bytes: &[u8]) -> String {
    let character = |&byte: &u8| match byte {
        0x80..=0x9f => CP1252[usize::from(byte - 0x80)],
        byte => char::from(byte),
    };
    bytes.iter().map(character).collect()
}
