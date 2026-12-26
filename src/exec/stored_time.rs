//! What a `TIME`, `DATE`, `DATETIME`, `TIMESTAMP` or `YEAR` column stores of a value.

use super::functions::datetime::round_to;
use super::temporal_delimiters::{LongNumber, has_exponent, long_number};
use super::{
    EvalValue, bytes_to_u64_be, coerce_eval_to_i128_int, convert, datetime_to_ymdhms_us,
    days_to_ymd,
};
use crate::catalog::ColumnDef;
use crate::error::{ErrorCategory, SqlError};
use crate::stmt_env;
use crate::temporal::{MAX_TIME, parse_time, time_from_number};
use crate::types::{ColumnType, MICROS_PER_DAY, Value, format_datetime, parse_year_i64};

/// `10000-01-01 00:00:00`, the first moment that no `DATETIME` holds.
const END_OF_TIME_US: i64 = 253_402_300_800_000_000;
/// `2038-01-19 03:14:07.999999`, the last `TIMESTAMP`, in UTC.
const TIMESTAMP_MAX_US: i64 = 2_147_483_647_999_999;

/// `us` with the fraction digits of the column.
fn with_digits(us: i64, col: &ColumnDef) -> i64 {
    let fsp = if col.col_type == ColumnType::Date {
        0
    } else {
        col.temporal_fsp.min(6)
    };
    round_to(us, fsp)
}

/// The value as MySQL quotes it in the message about it.
fn quoted(value: &EvalValue<'_>) -> String {
    match value {
        EvalValue::Text(s) => format!(": '{s}'"),
        EvalValue::Int(n) => format!(": '{n}'"),
        EvalValue::UInt(n) => format!(": '{n}'"),
        EvalValue::Decimal(d) => format!(": '{d}'"),
        _ => String::new(),
    }
}

fn incorrect(kind: &str, value: &EvalValue<'_>, col: &ColumnDef, row: usize) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1292,
        "22007",
        format!(
            "Incorrect {kind} value{} for column '{}' at row {row}",
            quoted(value),
            col.name
        ),
        None,
    )
}

/// What a `TIME` column stores. A value that is none, or more than a time, is an error in a strict
/// mode; otherwise the part that could be read is stored with a warning.
pub(super) fn time(
    value: &EvalValue<'_>,
    col: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<Value, SqlError> {
    let stored = |us| Ok(Value::Time(with_digits(us, col)));
    let number = |whole: i128, fraction: f64| {
        time_from_number(whole, (fraction.abs() * 1e6).round().min(999_999.0) as u32)
    };
    // Whether a value that is no time looks like one, with parts that are too large.
    let mut like_time = true;
    let parsed = match value {
        EvalValue::Time(us) => return stored(*us),
        EvalValue::DateTime(us) => return stored(us.rem_euclid(MICROS_PER_DAY)),
        EvalValue::Date(_) => return Ok(Value::Time(0)),
        EvalValue::Int(n) => number(*n, 0.0),
        EvalValue::UInt(n) => number(i128::from(*n), 0.0),
        EvalValue::Bool(b) => number(i128::from(*b), 0.0),
        EvalValue::Year(y) => number(i128::from(*y), 0.0),
        EvalValue::Decimal(d) => number(d.to_i128_truncated(), d.fraction()),
        EvalValue::Float(f) if f.is_finite() => number(f.trunc() as i128, f.fract()),
        EvalValue::Float32(f) if f.is_finite() => {
            let f = f64::from(*f);
            number(f.trunc() as i128, f.fract())
        }
        other => {
            let Some(text) = convert::text_next_to_temporal(other) else {
                return Err(incorrect("time", value, col, row));
            };
            // What goes on as the exponent of a number is zero, with nothing said.
            if text.trim().is_empty() || has_exponent(&text) {
                return Ok(Value::Time(0));
            }
            like_time = text
                .trim_start()
                .starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | ':'));
            match long_number(&text) {
                Some(LongNumber::Nothing) => return Ok(Value::Time(0)),
                Some(LongNumber::Time(parsed)) => parsed,
                Some(LongNumber::Moment) => {
                    like_time = false;
                    parse_time(&text).filter(|p| p.micros.abs() < MAX_TIME)
                }
                None => parse_time(&text),
            }
        }
    };
    match parsed {
        Some(p) if !p.truncated => return stored(p.micros),
        _ if strict => return Err(incorrect("time", value, col, row)),
        _ => {}
    }
    let too_large = parsed.map_or(like_time, |p| p.micros.abs() >= MAX_TIME);
    // A number beyond every time is the last one.
    let beyond = match value {
        EvalValue::Int(n) => (n.unsigned_abs() > 8_385_959).then_some(*n < 0),
        EvalValue::UInt(n) => (*n > 8_385_959).then_some(false),
        EvalValue::Decimal(d) => {
            let n = d.to_i128_truncated();
            (n.unsigned_abs() > 8_385_959).then_some(n < 0)
        }
        EvalValue::Float(f) => (f.abs() > 8_385_959.0).then_some(*f < 0.0),
        EvalValue::Float32(f) => (f.abs() > 8_385_959.0).then_some(*f < 0.0),
        _ => None,
    };
    let (code, what) = if too_large {
        (1264, "Out of range value")
    } else {
        (1265, "Data truncated")
    };
    stmt_env::warn(
        code,
        format!("{what} for column '{}' at row {row}", col.name),
    );
    stored(match (parsed, beyond) {
        (Some(p), _) => p.micros,
        (None, Some(true)) => -MAX_TIME,
        (None, Some(false)) => MAX_TIME,
        (None, None) => 0,
    })
}

/// What a `DATE`, `DATETIME` or `TIMESTAMP` column stores.
pub(super) fn moment(
    value: &EvalValue<'_>,
    col: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<Value, SqlError> {
    let date = col.col_type == ColumnType::Date;
    let us = match value {
        // A time is that time of today.
        EvalValue::Time(time) => {
            let now = stmt_env::get().now_us;
            Some(now - now.rem_euclid(MICROS_PER_DAY) + if date { 0 } else { *time })
        }
        value => convert::stored_moment(value),
    };
    let Some(us) = us else {
        let kind = if date { "date" } else { "datetime" };
        return Err(incorrect(kind, value, col, row));
    };
    // The fraction of the last second can round past the last day.
    let us = with_digits(us, col);
    if us >= END_OF_TIME_US {
        return Err(SqlError::datetime_overflow());
    }
    if date {
        return Ok(Value::Date(us.div_euclid(MICROS_PER_DAY) as i32));
    }
    if col.col_type == ColumnType::Timestamp
        && strict
        && !(1_000_000..=TIMESTAMP_MAX_US).contains(&us.saturating_sub(stmt_env::tz_offset_us()))
    {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            1292,
            "22007",
            format!(
                "Incorrect datetime value: '{}' for column '{}' at row {row}",
                format_datetime(us),
                col.name
            ),
            None,
        ));
    }
    Ok(Value::DateTime(us))
}

/// What a `YEAR` column stores.
pub(super) fn year(
    value: &EvalValue<'_>,
    col: &ColumnDef,
    row: usize,
    strict: bool,
) -> Result<Value, SqlError> {
    let of_date = |year: i32| (year == 0 || (1901..=2155).contains(&year)).then_some(year as u16);
    let of_number =
        |n: i128| parse_year_i64(i64::try_from(n).ok().filter(|&n| n >= 0).unwrap_or(-1)).ok();
    let year = match value {
        EvalValue::Year(y) => Some(*y),
        EvalValue::Text(text) => {
            let n = coerce_eval_to_i128_int(value, col, row)?;
            // Only the string of four digits is the year 0, a shorter zero is the year 2000.
            if n == 0 {
                Some(if text.trim().len() == 4 { 0 } else { 2000 })
            } else {
                of_number(n)
            }
        }
        EvalValue::Bytes(bytes) => bytes_to_u64_be(bytes).and_then(|n| of_number(n.into())),
        EvalValue::Date(days) => of_date(days_to_ymd(*days).0),
        EvalValue::DateTime(us) => of_date(datetime_to_ymdhms_us(*us).0),
        EvalValue::Time(_) => of_date(datetime_to_ymdhms_us(stmt_env::get().now_us).0),
        EvalValue::Int(_)
        | EvalValue::UInt(_)
        | EvalValue::Bool(_)
        | EvalValue::Decimal(_)
        | EvalValue::Float(_)
        | EvalValue::Float32(_) => of_number(coerce_eval_to_i128_int(value, col, row)?),
        _ => None,
    };
    match year {
        Some(year) => Ok(Value::Year(year)),
        None if !strict => Ok(Value::Year(0)),
        None => Err(SqlError::out_of_range(&col.name, row)),
    }
}
