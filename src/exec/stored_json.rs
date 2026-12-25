//! What a column for numbers or times stores of a JSON value. Columns for strings store the text of
//! the document, and `JSON` columns the document.

use std::borrow::Cow;

use super::EvalValue;
use super::cast_number;
use super::convert::{number_prefix, stored_moment};
use crate::ast::CastType;
use crate::catalog::ColumnDef;
use crate::error::{ErrorCategory, SqlError};
use crate::json::{JsonValue, parse_document};
use crate::temporal::parse_time;
use crate::types::{ColumnType, MICROS_PER_DAY};

/// A value that takes the place of a JSON value, and what is wrong with it. In strict mode that is an
/// error, else a warning.
pub(super) struct Converted {
    pub value: EvalValue<'static>,
    pub problem: Option<SqlError>,
}

impl From<EvalValue<'static>> for Converted {
    fn from(value: EvalValue<'static>) -> Self {
        Self {
            value,
            problem: None,
        }
    }
}

/// The value that `column` stores for the document `text`. `None` if it takes the document itself.
pub(super) fn for_column(text: &str, column: &ColumnDef, row: usize) -> Option<Converted> {
    let col_type = column.col_type;
    let kind = match col_type {
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time => {
            "DATE/TIME/DATETIME/TIMESTAMP"
        }
        ColumnType::Decimal { .. } => "DECIMAL",
        ColumnType::Double | ColumnType::Float => "DOUBLE",
        _ if col_type.is_integer() => "INTEGER",
        // They read the text of the document, with the quotes of a string.
        ColumnType::Year | ColumnType::Bit(_) => {
            return Some(EvalValue::Text(Cow::Owned(text.to_owned())).into());
        }
        _ => return None,
    };
    // MySQL names what gave the value. It is nearly always `->`, and the value does not tell.
    let source = format!("JSON value for CAST to {kind} from column json_extract at row {row}");
    let wrong = |value, errno, state, what| Converted {
        value,
        problem: Some(SqlError::new(
            ErrorCategory::TypeError,
            errno,
            state,
            format!("{what} {source}"),
            None,
        )),
    };
    let invalid = |value| wrong(value, 3156, "22018", "Invalid");
    let out_of_range = |value| wrong(value, 3155, "22003", "Out of range");
    let document = parse_document(text, None).unwrap_or(JsonValue::Null);
    if kind.starts_with("DATE") {
        let JsonValue::String(text) = document else {
            return Some(invalid(EvalValue::Null));
        };
        return Some(moment(&text, col_type).map_or_else(|| invalid(EvalValue::Null), Into::into));
    }
    Some(match document {
        JsonValue::Bool(b) => EvalValue::Int(b.into()).into(),
        JsonValue::Int(n) => EvalValue::Int(n.into()).into(),
        JsonValue::UInt(n) => EvalValue::UInt(n).into(),
        JsonValue::Decimal(d) => EvalValue::Decimal(d).into(),
        JsonValue::Double(f) if col_type.is_integer() && !is_i64(f) => {
            out_of_range(EvalValue::Float(f))
        }
        JsonValue::Double(f) => EvalValue::Float(f).into(),
        JsonValue::String(s) if col_type.is_integer() => {
            let digits = s.trim_start_matches([' ', '\t', '\n', '\r']);
            match digits.parse::<i128>() {
                Ok(n) if (i64::MIN.into()..=u64::MAX.into()).contains(&n) => {
                    EvalValue::Int(n).into()
                }
                Ok(n) => out_of_range(EvalValue::Int(n)),
                Err(_) => {
                    let text = EvalValue::Text(Cow::Owned(s));
                    invalid(cast_number::read(&text, CastType::Signed).0)
                }
            }
        }
        JsonValue::String(s) => {
            let number = number_prefix(&s);
            let is_double = kind == "DOUBLE";
            let is_whole = if is_double {
                // The end of the string has to be the end of the number. An empty one is 0.
                !number.rest && !s.ends_with([' ', '\t', '\n', '\r'])
            } else {
                !number.rest && !number.digits.is_empty()
            };
            let value = match number.digits {
                "" => EvalValue::Int(0),
                _ if is_double => EvalValue::Float(number.value),
                digits => EvalValue::Text(Cow::Owned(digits.to_owned())),
            };
            if !is_whole {
                invalid(value)
            } else if number.digits.parse::<f64>().is_ok_and(f64::is_infinite) {
                out_of_range(EvalValue::Float(number.value))
            } else {
                value.into()
            }
        }
        JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => invalid(EvalValue::Int(0)),
    })
}

/// The date or time that a string of a document is. A number is none, also in a string.
fn moment(text: &str, col_type: ColumnType) -> Option<EvalValue<'static>> {
    let us = stored_moment(&EvalValue::Text(Cow::Borrowed(text)));
    if col_type != ColumnType::Time {
        return us.map(EvalValue::DateTime);
    }
    match us {
        Some(us) if text.trim().len() > 10 => Some(EvalValue::Time(us.rem_euclid(MICROS_PER_DAY))),
        _ if text.contains(':') => parse_time(text)
            .filter(|time| !time.truncated)
            .map(|time| EvalValue::Time(time.micros)),
        _ => None,
    }
}

/// Whether a `BIGINT` holds the rounded number.
fn is_i64(f: f64) -> bool {
    const END: f64 = 9_223_372_036_854_775_808.0;
    (-END..END).contains(&f.round_ties_even())
}
