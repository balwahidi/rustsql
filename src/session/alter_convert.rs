//! The values of a column whose type `ALTER TABLE` changes. MySQL copies them from column to column,
//! which is not always what an `INSERT` of the same value does.

use std::borrow::Cow;

use super::alter_copy::copies_varchar;
use super::alter_text;
use super::sql_value_to_eval_value;
use crate::catalog::ColumnDef;
use crate::error::{ErrorCategory, SqlError};
use crate::exec::convert::time_for_number_column;
use crate::exec::ignore::{ignored_default, numeric_prefix};
use crate::exec::{EvalValue, coerce_for_column, stores_times_as_text, temporal_text};
use crate::json::parse_json;
use crate::stmt_env;
use crate::temporal::parse_datetime;
use crate::types::{ColumnType, DecimalVal, MICROS_PER_DAY, Value, bit_to_be_bytes, format_f64};

/// `10000-01-01 00:00:00`, the first moment that no `DATETIME` holds.
const END_OF_TIME_US: i64 = 253_402_300_800_000_000;

/// The text of a number for a date column. `101112.7` is read here as a date and a time.
fn packed(text: String) -> EvalValue<'static> {
    let timed = parse_datetime(&text)
        .filter(|p| p.has_time && !p.truncated && text.contains('.'))
        .and_then(|p| p.micros());
    match timed {
        Some(us) => EvalValue::DateTime(us),
        None => EvalValue::Text(Cow::Owned(text)),
    }
}

/// What column `to` holds after the change for a value that column `from` holds. `copies` says
/// whether MySQL copies the rows, or could change the table in place.
pub(super) fn convert(
    value: &Value,
    from: &ColumnDef,
    to: &ColumnDef,
    row: usize,
    strict: bool,
    copies: bool,
) -> Result<Value, SqlError> {
    if matches!(value, Value::Null) {
        return convert_null(from, to, row, strict, copies);
    }
    let text = match value {
        Value::Text(text) => Some(Cow::Borrowed(text.as_str())),
        Value::Bytes(bytes) => Some(String::from_utf8_lossy(bytes)),
        Value::Json(text) => Some(Cow::Borrowed(text.as_ref())),
        _ => None,
    };
    let source = field_value(value, text.as_deref(), from, to, row, strict)?;
    // `SET` takes no part of a value that does not fit.
    if to.col_type == ColumnType::Set && !strict {
        return coerce_for_column(source, to, row, true).or_else(|_| {
            stmt_env::warn(1265, SqlError::data_truncated(&to.name, row).message);
            coerce_for_column(EvalValue::Text("".into()), to, row, true)
        });
    }
    coerce_for_column(source.clone(), to, row, strict)
        .map_err(|error| refused(error, &source, text.as_deref(), from, to, row))
}

fn convert_null(
    from: &ColumnDef,
    to: &ColumnDef,
    row: usize,
    strict: bool,
    copies: bool,
) -> Result<Value, SqlError> {
    if !to.not_null {
        return Ok(Value::Null);
    }
    if !strict && let Some(default) = ignored_default(to) {
        stmt_env::warn(1265, SqlError::data_truncated(&to.name, row).message);
        return Ok(default);
    }
    // A `NULL` that is copied, or that also changes type, is a failed conversion to MySQL.
    Err(if from.col_type == to.col_type && !copies {
        SqlError::invalid_use_of_null("Invalid use of NULL value", None)
    } else {
        SqlError::data_truncated(&to.name, row)
    })
}

/// The value as the column `from` hands it to `to`.
fn field_value<'v>(
    value: &'v Value,
    text: Option<&'v str>,
    from: &ColumnDef,
    to: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<EvalValue<'v>, SqlError> {
    use ColumnType as T;
    let plain = || sql_value_to_eval_value(value.clone());
    if let Value::DateTime(us) = value
        && (to.col_type.is_integer() || matches!(to.col_type, T::Year | T::Bit(_)))
        && us.saturating_add(500_000) >= END_OF_TIME_US
    {
        // Rounded to a number, the last half second is past the last day, and the time is lost.
        let error = SqlError::datetime_overflow();
        if strict {
            return Err(error);
        }
        stmt_env::warn(error.errno, error.message);
        let midnight = Value::DateTime(us - us.rem_euclid(MICROS_PER_DAY));
        let number = time_for_number_column(sql_value_to_eval_value(midnight), T::BigInt);
        return Ok(number);
    }
    let digits = |s: String| EvalValue::Text(Cow::Owned(s));
    let float = match value {
        Value::Float(number) => Some(*number),
        Value::Float32(number) => Some(f64::from(*number)),
        _ => None,
    };
    Ok(match (value, to.col_type) {
        (Value::Json(document), T::Decimal { .. } | T::Bit(_)) => {
            alter_text::of_json(document, to, row, strict)?
        }
        (Value::Bit { .. }, T::Json) => return Err(SqlError::json_from_binary(None)),
        (Value::Enum { label, .. } | Value::Set { label, .. }, T::Json) => {
            EvalValue::Text(Cow::Borrowed(label))
        }
        // The number is the bits, also of a negative one.
        (_, T::Bit(_)) if let Some(number) = alter_text::integer(value, strict)? => {
            EvalValue::UInt(number as u64)
        }
        (_, t) if float.is_some() && (t.is_integer() || t == T::Year) => {
            let number = alter_text::integer(value, strict)?.unwrap_or_default();
            EvalValue::Int(number.into())
        }
        (_, T::Decimal { .. })
            if let Some(number) = float
                && number.abs() >= alter_text::DECIMAL_LIMIT =>
        {
            let error = truncated_number("DECIMAL", &format_f64(number));
            if strict {
                return Err(error);
            }
            stmt_env::warn(error.errno, error.message);
            plain()
        }
        // A `FLOAT` or `DOUBLE` reaches strings and documents as it is shown.
        (
            Value::Float(_) | Value::Float32(_),
            T::Char(_)
            | T::Varchar(_)
            | T::Text
            | T::Binary(_)
            | T::VarBinary(_)
            | T::Blob
            | T::Enum
            | T::Set
            | T::Json,
        ) => digits(from.format_value_text(value)),
        // Zero is the empty value of an `ENUM`, without an error.
        (_, T::Enum) if alter_text::integer(value, strict)? == Some(0) => EvalValue::Enum {
            idx: 0,
            label: Cow::Borrowed(""),
        },
        (Value::Bit { value, .. }, T::Enum | T::Set | T::Year) => EvalValue::UInt(*value),
        // For a `SET`, a number is read as a label before it is read as bits.
        (
            Value::TinyInt(_)
            | Value::SmallInt(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::UInt(_)
            | Value::Year(_),
            T::Set,
        ) => digits(value.to_string()),
        (Value::Text(text), T::Float) if text.trim().parse::<f64>().is_ok_and(f64::is_infinite) => {
            // Beyond a `DOUBLE`, and then beyond the column.
            let error = SqlError::out_of_range(&to.name, row);
            if strict {
                return Err(error);
            }
            stmt_env::warn(error.errno, error.message);
            plain()
        }
        (Value::Text(text), T::Binary(_) | T::VarBinary(_) | T::Blob)
            if alter_text::is_latin1(from) =>
        {
            EvalValue::RawStringBytes(Cow::Owned(alter_text::latin1_bytes(text)))
        }
        (Value::Bytes(bytes), T::Char(_) | T::Varchar(_) | T::Text)
            if alter_text::is_latin1(to) =>
        {
            digits(alter_text::latin1_text(bytes))
        }
        (Value::Bit { value, width }, T::Text) => {
            alter_text::of_binary(&bit_to_be_bytes(*value, *width), to, row, strict)?
        }
        (Value::Text(_) | Value::Bytes(_), T::Decimal { .. }) => {
            alter_text::decimal(text.unwrap_or_default(), from, to, row, strict)?
        }
        (Value::Text(_) | Value::Bytes(_), T::Bit(_)) => {
            alter_text::bit(text.unwrap_or_default(), from, strict)?
        }
        (Value::Bytes(bytes), t)
            if !matches!(t, T::Binary(_) | T::VarBinary(_) | T::Blob | T::Json) =>
        {
            alter_text::of_binary(bytes, to, row, strict)?
        }
        // A fraction after the digits of a date is the time.
        (
            Value::Float(_) | Value::Float32(_) | Value::Decimal(_),
            T::Date | T::DateTime | T::Timestamp,
        ) => packed(value.to_string()),
        // Numbers and members are copied into moments and times as their text.
        (
            Value::TinyInt(_)
            | Value::SmallInt(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::UInt(_)
            | Value::Decimal(_)
            | Value::Float32(_)
            | Value::Float(_)
            | Value::Enum { .. }
            | Value::Set { .. },
            T::Date | T::DateTime | T::Timestamp | T::Time,
        ) => digits(value.to_string()),
        (Value::Bit { value, .. }, T::Date | T::DateTime | T::Timestamp) => {
            digits(value.to_string())
        }
        (Value::Bit { value, .. }, T::Time) => EvalValue::UInt(*value),
        // The day of that time of today, the last half second counting for the next.
        (Value::Time(time), T::Date) => {
            let now = stmt_env::get().now_us;
            let us = now - now.rem_euclid(MICROS_PER_DAY) + time + 500_000;
            if us.rem_euclid(MICROS_PER_DAY) >= 1_000_000 {
                let note = SqlError::data_truncated(&to.name, row);
                stmt_env::note(note.errno, note.message);
            }
            EvalValue::Date(us.div_euclid(MICROS_PER_DAY) as i32)
        }
        // A negative time keeps its bits.
        (Value::Time(_), T::Bit(_)) => match time_for_number_column(plain(), T::BigInt) {
            EvalValue::Int(number) => EvalValue::UInt(number as u64),
            number => number,
        },
        (Value::Date(_), T::Enum | T::Set) => digits(value.to_string()),
        // The number that the digits spell, and not the year of the date.
        (Value::Date(_) | Value::DateTime(_) | Value::Time(_), T::Year | T::Bit(_)) => {
            time_for_number_column(plain(), T::BigInt)
        }
        (Value::DateTime(_) | Value::Time(_), _) if stores_times_as_text(to) => {
            digits(temporal_text(&plain(), from.temporal_fsp))
        }
        // The zeros of `ZEROFILL` become part of a string.
        (Value::UInt(_), _) if from.zerofill && stores_times_as_text(to) => {
            digits(from.format_value_text(value))
        }
        (Value::Year(year), T::Time) => EvalValue::Int(i128::from(*year)),
        (Value::Decimal(number), T::Enum | T::Set) => digits(number.to_string()),
        (
            Value::TinyInt(_)
            | Value::SmallInt(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::UInt(_)
            | Value::Decimal(_)
            | Value::Year(_),
            T::Json,
        ) => {
            let number = match value {
                // The digits are read as JSON: `3.00` is a double, and `3` an integer.
                Value::Decimal(number) => parse_json(&number.to_string(), None)?,
                _ => return Ok(EvalValue::Json(Cow::Owned(value.to_string()))),
            };
            EvalValue::Json(Cow::Owned(number.to_canonical_string()))
        }
        // The bytes of a bit value stay together only in a `BLOB`; elsewhere it is its number.
        (Value::Bit { value, width }, T::Blob) => {
            EvalValue::RawStringBytes(Cow::Owned(bit_to_be_bytes(*value, *width)))
        }
        (Value::Bit { value, .. }, T::Char(_) | T::Varchar(_) | T::Binary(_) | T::VarBinary(_)) => {
            digits(value.to_string())
        }
        (Value::Enum { idx, .. }, T::Year | T::Decimal { .. } | T::Bit(_)) => {
            EvalValue::Int(i128::from(*idx))
        }
        (Value::Set { bits, .. }, T::Year | T::Decimal { .. } | T::Bit(_)) => {
            EvalValue::UInt(*bits)
        }
        (Value::Enum { label, .. }, T::Set) | (Value::Set { label, .. }, T::Enum) => {
            EvalValue::Text(Cow::Borrowed(label))
        }
        // The text of the document, with the quotes of a string.
        (Value::Json(text), t) if t.is_number() || is_moment(t) => {
            EvalValue::Text(Cow::Borrowed(text))
        }
        (_, T::Bit(_)) if let Some(text) = text => bit_of_text(text, to, row, strict)?,
        (_, T::Time) if let Some(text) = text => {
            if text.trim().is_empty() {
                EvalValue::Time(0)
            } else {
                EvalValue::Text(Cow::Borrowed(text))
            }
        }
        _ => plain(),
    })
}

fn is_moment(col_type: ColumnType) -> bool {
    use ColumnType as T;
    matches!(col_type, T::Date | T::DateTime | T::Timestamp | T::Year)
}

/// A string becomes a bit value by the number that it spells, not by its bytes.
fn bit_of_text(
    text: &str,
    to: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let prefix = numeric_prefix(text);
    if prefix.len() < text.trim().len() || prefix.is_empty() {
        let error = truncated_number("INTEGER", text);
        if strict {
            return Err(error);
        }
        stmt_env::warn(error.errno, error.message);
    }
    if prefix.is_empty() {
        return Ok(EvalValue::Int(0));
    }
    DecimalVal::parse_str(prefix)
        .map(EvalValue::Decimal)
        .map_err(|_| SqlError::data_too_long(&to.name, row))
}

fn truncated_number(kind: &str, text: &str) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1292,
        "22007",
        format!("Truncated incorrect {kind} value: '{text}'"),
        None,
    )
}

/// Whether MySQL copies a `CHAR`, `BINARY` or `VARBINARY` to its own kind by cutting it.
fn cuts(from: &ColumnDef, to: &ColumnDef) -> bool {
    use ColumnType as T;
    let legacy = |column: &ColumnDef| column.extra.as_deref().and_then(|e| e.legacy_collation);
    matches!(
        (from.col_type, to.col_type),
        (T::Char(_), T::Char(_))
            | (T::Binary(_), T::Binary(_))
            | (T::VarBinary(_), T::VarBinary(_))
    ) && from.collation == to.collation
        && legacy(from) == legacy(to)
}

/// The error for a value that `to` does not take, which names the value as MySQL does.
fn refused(
    error: SqlError,
    source: &EvalValue<'_>,
    text: Option<&str>,
    from: &ColumnDef,
    to: &ColumnDef,
    row: usize,
) -> SqlError {
    let truncated = || SqlError::data_truncated(&to.name, row);
    if let Some(text) = text {
        let prefix = numeric_prefix(text);
        let begins = !prefix.is_empty();
        let kind = to.col_type;
        if matches!(kind, ColumnType::Float | ColumnType::Double) && error.errno == 1366 {
            return truncated();
        }
        if (kind.is_integer() || kind == ColumnType::Year) && begins {
            // The number at the start may itself be too large.
            return match coerce_for_column(EvalValue::Text(prefix.into()), to, row, true) {
                Err(error) if error.errno == 1264 && prefix != text.trim() => error,
                Ok(_) => truncated(),
                Err(_) => error,
            };
        }
        if matches!(kind, ColumnType::Decimal { .. }) && begins && error.errno == 1366 {
            return truncated_number("DECIMAL", text);
        }
        if kind == ColumnType::Year {
            return SqlError::type_error(
                format!(
                    "Incorrect integer value: '{text}' for column '{}' at row {row}",
                    to.name
                ),
                None,
            );
        }
        if error.errno == 1406 && (copies_varchar(from, to) || cuts(from, to)) {
            return truncated();
        }
    }
    if matches!(error.errno, 1292 | 1366) && error.message.contains(" value for column") {
        let shown = match source {
            EvalValue::Text(s) | EvalValue::Json(s) => s.to_string(),
            EvalValue::RawStringBytes(b) => String::from_utf8_lossy(b).into_owned(),
            EvalValue::Int(n) => n.to_string(),
            EvalValue::UInt(n) => n.to_string(),
            EvalValue::Decimal(n) => n.to_string(),
            EvalValue::Float(n) => format_f64(*n),
            EvalValue::Year(n) => format!("{n:04}"),
            EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => label.to_string(),
            _ => return error,
        };
        let message = error.message.replacen(
            " value for column",
            &format!(" value: '{shown}' for column"),
            1,
        );
        return SqlError { message, ..error };
    }
    error
}
