//! The types of the parameters of a prepared statement, and what a value that is sent becomes.
//!
//! As in MySQL, the place of a `?` gives it a type when the statement is prepared, which the client
//! is told (some clients choose by it how they send a value). In a comparison, `BETWEEN` or `IN`
//! (also of rows), in `CASE`, `IF`, `IFNULL`, `COALESCE`, `NULLIF`, `GREATEST`, `LEAST` and in a
//! function it is the type of the first operand that has one; parameters alone are text, and a
//! condition is an integer. Arithmetic has rules of its own.
//!
//! A value of another kind than the type makes MySQL prepare the statement again, with the types
//! of the values that are sent. A string or `NULL` does so only for a `DATE`:
//!
//! | type of the place        | prepared again for a value that is                      |
//! |--------------------------|---------------------------------------------------------|
//! | integer, `YEAR`          | `DECIMAL`, `DOUBLE`, date, datetime, time               |
//! | `DECIMAL`                | `DOUBLE`, date, datetime, time                          |
//! | `DOUBLE`                 | date, datetime, time                                    |
//! | `DATE`                   | datetime, time, a string or number with a time of day   |
//! | `DATETIME`, `TIMESTAMP`  | (nothing)                                               |
//! | `TIME`                   | date                                                    |
//! | text, binary             | integer, `DECIMAL`, `DOUBLE`, date, datetime, time      |
//!
//! Otherwise each value is converted to the type of its place:
//!
//! - To a number: a string is the number that it starts with, or 0.
//! - To a date: a number or a string is the date that it spells, or `NULL` if it spells none. For
//!   `<=>` such a value equals nothing. A day after the end of its month keeps its place in an
//!   order and equals no date. A `TIME` is the zero date (the comparison does that).
//! - To a time: a number or a string is the time that it spells, or `NULL`; a date and time is its
//!   time of day.
//! - To a `YEAR`: see [`year`].
//!
//! Prepared again, the values stay what they are and compare as such constants would, but: a date
//! and time next to a `DATE` keeps its time of day, a `TIME` next to a date is the zero date, a
//! date next to a number is the number of its digits, and a whole `DOUBLE` next to an integer
//! column is that integer. Where the other operands of a comparison are of different kinds (a
//! date and a number), the values are read as they are. A time bound does not prevent a date
//! target from typing the opposite bound. Results of `CASE`, `IF` and the like still read whole
//! dates as dates.
//! For a `BETWEEN` of dates see `compares_each_bound`.
//!
//! In a strict session a statement that stores rows fails for a string that is not wholly a value
//! of its type, where it reads it. Such a string stays as it is.
//!
//! Arithmetic takes the value as it is sent. A value that is stored is converted by its column.

use super::*;
use crate::ast::{LimitClause, LimitParam};

/// What a client is told about a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParamKind {
    Integer {
        unsigned: bool,
    },
    Decimal,
    Double,
    #[default]
    Text,
    LongText,
    Binary,
    LongBinary,
    DateTime,
    Date,
    Time,
    Year,
    Bit,
    Json,
}

impl From<ColumnType> for ParamKind {
    fn from(column: ColumnType) -> Self {
        match column {
            ColumnType::TinyInt
            | ColumnType::SmallInt
            | ColumnType::MediumInt
            | ColumnType::Int
            | ColumnType::BigInt => INTEGER,
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned => COUNT,
            ColumnType::Decimal { .. } => Self::Decimal,
            ColumnType::Float | ColumnType::Double => Self::Double,
            ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Enum | ColumnType::Set => {
                Self::Text
            }
            ColumnType::Text => Self::LongText,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) => Self::Binary,
            ColumnType::Blob => Self::LongBinary,
            ColumnType::DateTime | ColumnType::Timestamp => Self::DateTime,
            ColumnType::Date => Self::Date,
            ColumnType::Time => Self::Time,
            ColumnType::Year => Self::Year,
            ColumnType::Bit(_) => Self::Bit,
            ColumnType::Json => Self::Json,
        }
    }
}

const INTEGER: ParamKind = ParamKind::Integer { unsigned: false };
const COUNT: ParamKind = ParamKind::Integer { unsigned: true };

/// How the value that is sent for a parameter is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// As it is sent: a value that is stored, or read as text.
    Sent,
    /// The integer that a string starts with, or 0: `LIMIT`.
    Count,
    /// By arithmetic: a string that is a number is that number if the type is exact.
    Number,
    /// As a value of its type, in the result of `IF`, `CASE`, `COALESCE` and the like.
    Result,
    /// By `HOUR`, `TIME` and the like, which take a time or a date with one.
    Clock,
    /// CAST(? AS TIME) first reads a date supplied as a DATETIME parameter.
    CastTime,
    /// By `NULLIF`, which gives what it cannot read, and a date as a date.
    Nullif,
    /// As a value of its type, in a comparison.
    Compared(Place),
    /// A TIME item in a list compared as dates, not as individual times.
    DatedTimeItem,
    /// A parameter in a constant TIME list, not a singleton equality.
    ConstantTimeItem,
    /// A DATE range filter reads a bound clock's digits as YY:MM:DD.
    DateRange,
}

/// Where a parameter is in a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// `=` or `<>`.
    Equality,
    /// `<=>`.
    NullSafe,
    /// `<`, `<=`, `>` or `>=`, and what a `BETWEEN` compares.
    Order,
    /// A range predicate on a YEAR column in a WHERE clause.
    YearRange,
    /// The target and bounds of a `BETWEEN`.
    Target,
    Low,
    High,
    /// A list compares its left operand against each item separately.
    ListTarget,
    /// An item of an `IN` list.
    Item,
    /// All of an `IN` list, which is compared as with `=`.
    OnlyItem,
}

impl Place {
    /// Whether the parameter is all that the other operand is compared with.
    fn is_alone(self) -> bool {
        matches!(
            self,
            Self::Equality | Self::NullSafe | Self::Order | Self::OnlyItem
        )
    }
}

/// Any `YEAR` between the year 0 and the others.
const NO_YEAR: i64 = 100;

/// The number that a value is, if it is one or a string of one.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Text(text) => DecimalVal::parse_str(text)
            .map(|d| d.to_f64())
            .ok()
            .or_else(|| text.parse().ok())
            .filter(|n: &f64| n.is_finite()),
        value => {
            let value = value_to_eval(value);
            convert::is_plain_number(&value)
                .then(|| convert::double(&value))
                .flatten()
        }
    }
}

/// The last moment of the month, if `value` is a day after its end such as 2024-02-30. MySQL
/// compares it with dates by its digits, and it equals none.
fn end_of_month_before(value: &Value) -> Option<i64> {
    let (year, month, day) = match value {
        Value::Text(text) => {
            let date = crate::temporal::parse_datetime(text)?;
            (date.year, date.month, date.day)
        }
        value => {
            let mut digits = number(value).filter(|n| (1e4..1e14).contains(n))? as u64;
            if digits >= 100_000_000 {
                digits /= 1_000_000;
            }
            let year = match (digits / 10_000) as u32 {
                year @ 0..70 => year + 2000,
                year @ 70..100 => year + 1900,
                year => year,
            };
            (year, (digits / 100 % 100) as u32, (digits % 100) as u32)
        }
    };
    let days = |day: u32| ymd_to_days(year as i32, month as u8, day as u8);
    if !(29..=31).contains(&day) || days(day).is_some() {
        return None;
    }
    let last = (28..day).rev().find_map(days)?;
    Some((i64::from(last) + 1) * MICROS_PER_DAY - 1)
}

/// The date that a value spells, for a parameter of type `DATE` or `DATETIME` (`kind`). A date
/// with a zero month or day is the moment before its month.
fn date_of(kind: ParamKind, place: Option<Place>, value: &Value) -> Option<Value> {
    let micros = match value {
        Value::Date(days) => i64::from(*days) * MICROS_PER_DAY,
        Value::DateTime(micros) => *micros,
        _ => match end_of_month_before(value) {
            Some(end) => match place? {
                Place::Item => return None,
                Place::Equality | Place::NullSafe | Place::OnlyItem => i64::MIN,
                _ => end,
            },
            None => match value {
                Value::Text(text) if place.is_none() => convert::parse_moment(text)?.micros,
                Value::Text(text) => convert::compared_moment(text)?.micros,
                value => {
                    let n = number(value)?;
                    // A number of eight digits or less has no time.
                    let value = if n.abs() < 1e8 {
                        EvalValue::Int(n.trunc() as i128)
                    } else {
                        value_to_eval(value)
                    };
                    if place.is_none() {
                        convert::exact_moment(&value)?
                    } else if n.trunc() == 0.0 {
                        i64::MIN
                    } else {
                        convert::place_of_number(&value)?
                    }
                }
            },
        },
    };
    let is_day = micros != i64::MIN && micros.rem_euclid(MICROS_PER_DAY) == 0;
    Some(if kind == ParamKind::Date && is_day {
        Value::Date(micros.div_euclid(MICROS_PER_DAY) as i32)
    } else {
        Value::DateTime(micros)
    })
}

/// Beyond the range of `TIME`.
const NO_TIME: i64 = 1000 * 3_600_000_000;

/// The time that a value spells, for a parameter of type `TIME`.
fn time_of(value: &Value) -> Option<Value> {
    let time = match value {
        Value::Time(time) => *time,
        Value::DateTime(micros) => micros.rem_euclid(MICROS_PER_DAY),
        Value::Date(_) => 0,
        Value::Text(text) => {
            if !text.bytes().any(|b| b.is_ascii_digit()) || text.contains(['e', 'E']) {
                return None;
            }
            crate::temporal::parse_time(text)?.micros
        }
        value => {
            let number = number(value)?;
            let time = convert::time_of_number(number)?;
            // The fraction of a date and time written as a number.
            match number >= 1e10 {
                true => time + (number.fract() * 1e6).round() as i64,
                false => time,
            }
        }
    };
    Some(Value::Time(time))
}

/// What an integer or a string that is bound to a `YEAR` stands for. One and two digits are no
/// year, and only the number 0 is the year 0. Alone against a year, MySQL compares the value times
/// 13 in the 18 bits that its packed dates have for year and month, so large numbers wrap. In a
/// list what is no year matches nothing. A bound of `BETWEEN` is not wrapped, but a negative
/// integer is a very large one.
fn year(value: &Value, place: Place) -> Option<Value> {
    // A decimal outside the YEAR range compares by magnitude, even with scale zero.
    if matches!(value, Value::Decimal(_))
        && matches!(place, Place::Order | Place::YearRange)
        && number(value).is_some_and(|n| n > 2155.0)
    {
        return None;
    }
    // A fraction is cut off, but nothing below the year 1 or so becomes the year 0.
    if !matches!(value, Value::Text(_))
        && let Some(n) = number(value).filter(|n| n.fract() != 0.0)
    {
        let whole = n.trunc();
        let year = if n < 0.0 || whole > 2155.0 {
            return None;
        } else if whole >= 1901.0 {
            match place {
                Place::Low => n.ceil() as i64,
                Place::Item => -1,
                _ => whole as i64,
            }
        } else if whole == 0.0 && matches!(place, Place::Order | Place::YearRange) {
            0
        } else {
            NO_YEAR
        };
        return Some(Value::BigInt(year));
    }
    let n = match value {
        Value::Text(text) => convert::number_prefix(text).value as i64,
        value => number(value)? as i64,
    };
    let is_year = |n: i64| n == 0 || (1901..=2155).contains(&n);
    let year = match place {
        // BETWEEN compares its target directly, without packing a year.
        Place::Target => n,
        Place::Low | Place::High if n < 0 && !matches!(value, Value::Text(_)) => i64::MAX,
        Place::Low | Place::High if !(0..=2155).contains(&n) || is_year(n) => n,
        Place::Low | Place::High => NO_YEAR,
        Place::Item if is_year(n) => n,
        Place::Item => -1,
        _ => {
            let packed = (n.wrapping_mul(13) << 46) >> 46;
            let year = packed / 13;
            if packed < 0 {
                -1
            } else if packed % 13 != 0 && (1901..2155).contains(&year) {
                return Some(Value::Float(packed as f64 / 13.0));
            } else if year > 2155 || packed % 13 == 0 && is_year(year) {
                year
            } else {
                NO_YEAR
            }
        }
    };
    Some(Value::BigInt(year))
}

impl ParamKind {
    /// Whether a value makes MySQL prepare the statement again, see the table above.
    fn refuses(self, value: &Value) -> bool {
        if self == Self::Date && has_time_of_day(value) {
            return true;
        }
        let is_number = matches!(self, Self::Decimal | Self::Double);
        let is_integer = matches!(self, Self::Integer { .. } | Self::Year);
        let is_temporal = matches!(self, Self::Date | Self::DateTime | Self::Time);
        match value {
            Value::Null
            | Value::Text(_)
            | Value::Bytes(_)
            | Value::Json(_)
            | Value::Enum { .. }
            | Value::Set { .. } => false,
            Value::TinyInt(_)
            | Value::SmallInt(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::UInt(_)
            | Value::Year(_)
            | Value::Bit { .. } => !(is_integer || is_number || is_temporal),
            Value::Decimal(_) => {
                !(matches!(self, Self::Decimal | Self::Double | Self::Year) || is_temporal)
            }
            Value::Float(_) | Value::Float32(_) => {
                !(matches!(self, Self::Double | Self::Year) || is_temporal)
            }
            Value::Date(_) => !matches!(self, Self::Date | Self::DateTime),
            Value::DateTime(_) => !matches!(self, Self::DateTime | Self::Time),
            Value::Time(_) => !matches!(self, Self::DateTime | Self::Time),
        }
    }
}

/// Whether a string or a number is read as a date and time.
fn has_time_of_day(value: &Value) -> bool {
    match value {
        Value::Text(text) => convert::compared_moment(text).is_some_and(|m| m.has_time),
        // More digits than a date has.
        value => number(value)
            .is_some_and(|n| n >= 1e8 && convert::place_of_number(&value_to_eval(value)).is_some()),
    }
}

fn temporal_digits(value: &Value) -> Option<Value> {
    match convert::temporal_number(&value_to_eval(value)) {
        EvalValue::Int(n) => i64::try_from(n).ok().map(Value::BigInt),
        EvalValue::Decimal(number) => Some(Value::Decimal(number)),
        _ => None,
    }
}

/// The type of a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamType {
    pub kind: ParamKind,
    reads: Reads,
    /// The column that it is compared with.
    column: Option<ColumnType>,
}

impl ParamType {
    fn new(kind: ParamKind, reads: Reads) -> Self {
        Self {
            kind,
            reads,
            column: None,
        }
    }

    /// Whether the parameter is the one of a `LIMIT`.
    pub(crate) fn is_count(self) -> bool {
        self.reads == Reads::Count
    }

    /// Gives `value` what it stands for. `again`: the statement is prepared again. `strict`: a
    /// statement that fails for a value that cannot be read, which therefore stays.
    fn bind(self, value: &mut Value, again: bool, strict: bool) {
        let place = match self.reads {
            Reads::Sent => return,
            Reads::Count => {
                if let Value::Text(text) = value {
                    *value = Value::UInt(leading_count(text));
                }
                return;
            }
            Reads::Number => {
                if let Value::Text(text) = value
                    && let Ok(number) = DecimalVal::parse_str(text)
                {
                    *value = self.number(number);
                }
                return;
            }
            Reads::Result => None,
            Reads::CastTime => {
                // Invalid values must still reach the cast for strict error handling.
                if !matches!(value, Value::Time(_))
                    && let Some(moment) = date_of(ParamKind::DateTime, None, value)
                {
                    *value = moment;
                }
                return;
            }
            Reads::Clock => {
                let written_as_time = matches!(value, Value::Text(text)
                    if text.contains(':') && !text.contains('-'));
                if !written_as_time && matches!(value, Value::Text(_)) {
                    match date_of(ParamKind::DateTime, None, value) {
                        Some(moment) if moment != Value::Null => *value = moment,
                        _ if time_of(value).is_none() => *value = Value::Null,
                        _ => {}
                    }
                } else if !matches!(value, Value::Null) && time_of(value).is_none() {
                    *value = date_of(ParamKind::DateTime, None, value).unwrap_or(Value::Null);
                }
                return;
            }
            Reads::Compared(place) => Some(place),
            Reads::DateRange => {
                if let Value::Time(us) = value {
                    let clock = Value::Text(format_time(*us));
                    *value = date_of(self.kind, Some(Place::Order), &clock).unwrap_or(Value::Null);
                    return;
                }
                Some(Place::Order)
            }
            Reads::DatedTimeItem => Some(Place::Item),
            Reads::ConstantTimeItem => {
                // MySQL's constant list matches a TIME sent as TIME, not
                // a string or number converted to it. NULL stays unknown.
                if !again && !matches!(value, Value::Time(_) | Value::Null | Value::DateTime(_)) {
                    *value = Value::Time(NO_TIME);
                }
                return;
            }
            // NULLIF returns its first argument, not its comparison value.
            Reads::Nullif if matches!(value, Value::DateTime(_)) => return,
            Reads::Nullif if matches!(self.kind, ParamKind::Date | ParamKind::DateTime) => {
                if let Some(date) = date_of(ParamKind::Date, None, value) {
                    *value = date;
                }
                return;
            }
            Reads::Nullif => None,
        };
        if strict && self.cannot_read(value) {
            return;
        }
        if again
            && matches!(place, Some(Place::Low | Place::High))
            && matches!(self.kind, ParamKind::Date | ParamKind::DateTime)
            && self.column.is_some()
            && matches!(value, Value::Decimal(_))
            && number(value).is_some_and(|n| (100_000.0..1e8).contains(&n) && n.fract() != 0.0)
            && let Some(date) = date_of(self.kind, place, value)
        {
            *value = date;
            return;
        }
        // A list still reads a numeric calendar date after another parameter
        // changes type. A fractional day has no time-of-day component.
        if again
            && matches!(place, Some(Place::Item | Place::OnlyItem))
            && matches!(self.kind, ParamKind::Date | ParamKind::DateTime)
            && !matches!(value, Value::Text(_))
            && number(value).is_some_and(|n| (100_000.0..1e8).contains(&n))
            && let Some(date) = date_of(self.kind, place, value)
        {
            *value = date;
            return;
        }
        // Defer the error to evaluation: a predicate that is never reached
        // must not fail the statement. Like invalid text, keep the digits
        // available for the date conversion instead of binding SQL NULL.
        if strict
            && !again
            && self.reads != Reads::DatedTimeItem
            && matches!(
                self.kind,
                ParamKind::Date | ParamKind::DateTime | ParamKind::Time
            )
            && let Some(place) = place
            && !matches!(value, Value::Text(_))
            && let Some(n) = number(value)
        {
            let temporal = match self.kind {
                ParamKind::Time => time_of(value),
                _ => date_of(self.kind, Some(place), value),
            };
            *value = temporal.unwrap_or_else(|| Value::Text(n.to_string()));
            return;
        }
        if let Some(converted) = self.converted(place, value, again) {
            // A date with a zero part still has a place in GREATEST/LEAST.
            // Preserve the operand, not a synthetic instant or SQL NULL.
            if converted == Value::Null && place.is_none() {
                if matches!(self.kind, ParamKind::Date | ParamKind::DateTime)
                    && date_of(self.kind, Some(Place::Item), value).is_some()
                {
                    // Expand YYMMDD so 100000 sorts as 2010-00-00 rather
                    // than before 1970. A selected zero date cannot be stored.
                    let text = match value {
                        Value::Text(text) => text.trim().to_owned(),
                        _ => number(value).unwrap_or_default().trunc().to_string(),
                    };
                    if matches!(text.len(), 6 | 8)
                        && text.bytes().all(|b| b.is_ascii_digit())
                        && let Some(d) = crate::temporal::parse_datetime(&text)
                    {
                        let year = if text == "000000" { 0 } else { d.year };
                        *value = Value::Text(format!("{year:04}-{:02}-{:02}", d.month, d.day));
                    }
                    return;
                }
                if strict {
                    return;
                }
            }
            *value = converted;
        }
    }

    /// The value of a parameter that is compared (`place`) or a result, if it is not as sent.
    fn converted(self, place: Option<Place>, value: &Value, again: bool) -> Option<Value> {
        // Prepared again, comparisons take the values as they are.
        let as_sent = again && place.is_some();
        let null_safe = place == Some(Place::NullSafe);
        // What cannot be read is `NULL`. Prepared again it stays, and it does for `<=>`.
        let or_null = |read: Option<Value>| read.or((!again && !null_safe).then_some(Value::Null));
        match (self.kind, value) {
            (_, Value::Null) => None,
            // A `TIME` next to a date is for the comparison.
            (ParamKind::Date | ParamKind::DateTime, Value::Time(_)) => None,
            (ParamKind::Date | ParamKind::DateTime, Value::Date(_) | Value::DateTime(_))
                if again =>
            {
                None
            }
            // On reprepare a date-only string no longer supplies six
            // fractional digits to a datetime result such as IF(?, ?, ts).
            (ParamKind::DateTime, Value::Text(_))
                if again && self.reads == Reads::Result && !has_time_of_day(value) =>
            {
                date_of(ParamKind::Date, place, value)
            }
            (ParamKind::Date | ParamKind::DateTime, _) if !as_sent => {
                or_null(date_of(self.kind, place, value))
            }
            // In a list a column compares a date and time as such.
            (ParamKind::Time, Value::DateTime(_)) if place == Some(Place::Item) => None,
            // Prepared again, a number that writes a date and a time compares as one.
            (ParamKind::Time, _)
                if as_sent
                    && !matches!(value, Value::Text(_))
                    && number(value).is_some_and(|n| n >= 1e10) =>
            {
                date_of(ParamKind::DateTime, place, value)
            }
            // Prepared again, a result does not read it as a time either.
            (ParamKind::Time, _) if !again => match time_of(value) {
                // In a list it equals no time, and a string compares as one that is written.
                None if place == Some(Place::Item) => Some(Value::Time(NO_TIME)),
                Some(_) if place == Some(Place::Item) && matches!(value, Value::Text(_)) => None,
                read => or_null(read),
            },
            (ParamKind::Year, _) if !again => year(value, place?),
            (ParamKind::Year, _)
                if place == Some(Place::YearRange)
                    && matches!(
                        value,
                        Value::BigInt(_)
                            | Value::UInt(_)
                            | Value::Int(_)
                            | Value::SmallInt(_)
                            | Value::TinyInt(_)
                    )
                    && number(value).is_some_and(|n| (1.0..100.0).contains(&n)) =>
            {
                year(value, Place::YearRange)
            }
            // MySQL compares the numeric date against a YEAR range in a
            // filter, unlike the calendar comparison in a projection.
            (ParamKind::Year, Value::Date(_) | Value::DateTime(_))
                if place == Some(Place::YearRange) =>
            {
                temporal_digits(value)
            }
            (
                ParamKind::Integer { .. } | ParamKind::Decimal | ParamKind::Double,
                Value::DateTime(_),
            ) if place.is_some() && place != Some(Place::ListTarget) => temporal_digits(value),
            (ParamKind::Integer { .. } | ParamKind::Decimal | ParamKind::Double, _) => {
                if let Value::Float(f) = value
                    && f.fract() == 0.0
                    && place.is_some_and(Place::is_alone)
                    && self.column.is_some_and(ColumnType::is_integer)
                {
                    let whole = *f as i128;
                    return i64::try_from(whole)
                        .map(Value::BigInt)
                        .or_else(|_| u64::try_from(whole).map(Value::UInt))
                        .ok();
                }
                match value {
                    Value::Text(text) if !again => {
                        let prefix = convert::number_prefix(text);
                        // A comparison reads the start of a longer string by itself.
                        if place.is_some() && (prefix.rest || prefix.digits.is_empty()) {
                            return None;
                        }
                        if self.kind == ParamKind::Double {
                            Some(Value::Float(prefix.value))
                        } else {
                            let number = DecimalVal::parse_str(prefix.digits)
                                .unwrap_or_else(|_| DecimalVal::from_i128(0));
                            Some(self.number(number))
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether a string is not wholly a value of the type.
    fn cannot_read(self, value: &Value) -> bool {
        let Value::Text(text) = value else {
            return false;
        };
        match self.kind {
            ParamKind::Date | ParamKind::DateTime => {
                convert::compared_moment(text).is_none_or(|m| m.truncated)
            }
            ParamKind::Time => {
                time_of(value).is_none()
                    || crate::temporal::parse_time(text).is_none_or(|t| t.truncated)
            }
            ParamKind::Integer { .. }
            | ParamKind::Decimal
            | ParamKind::Double
            | ParamKind::Year => {
                let prefix = convert::number_prefix(text);
                prefix.rest || prefix.digits.is_empty()
            }
            _ => false,
        }
    }

    fn number(self, number: DecimalVal) -> Value {
        let integer = match self.kind {
            ParamKind::Integer { unsigned } => number.to_i128_exact().and_then(|n| {
                if unsigned {
                    u64::try_from(n).ok().map(Value::UInt)
                } else {
                    i64::try_from(n).ok().map(Value::BigInt)
                }
            }),
            _ => None,
        };
        integer.unwrap_or(Value::Decimal(number.with_wide_type()))
    }
}

/// Whether the value of a parameter does not compare with a column as a value of its type does,
/// so an index of the column cannot find the rows.
pub(super) fn has_no_bound(column: ColumnType, value: &EvalValue<'_>) -> bool {
    match (column, value) {
        (_, EvalValue::Null) => false,
        (ColumnType::Time, EvalValue::Time(time)) => *time == NO_TIME,
        // A year compares as YYYY-00-00, not as the year extracted from the parameter.
        (ColumnType::Year, EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Text(_)) => {
            true
        }
        (ColumnType::Date, _) if convert::has_time_of_day(value) => true,
        (ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp, _) => {
            matches!(value, EvalValue::Time(_)) || convert::is_nowhere_among_dates(value)
        }
        _ => false,
    }
}

/// The integer that `text` starts with, as `LIMIT` reads it: a negative one is a very large one.
fn leading_count(text: &str) -> u64 {
    let text = text.trim_start();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return 0;
    }
    match digits[..end].parse::<u64>() {
        Ok(n) if negative => n.wrapping_neg(),
        Ok(n) => n,
        Err(_) => u64::MAX,
    }
}

/// The types of a prepared statement's parameters.
#[derive(Debug, Clone, Default)]
pub struct ParamTypes {
    pub(crate) types: Vec<Option<ParamType>>,
    /// The version of the schema they were found with, or `None` to find them each time.
    pub(crate) schema: Option<u64>,
    /// Whether the statement stores rows.
    pub(crate) writes: bool,
}

/// Gives `params` the types that the statement was prepared with.
/// `strict`: the statement stores rows and the session is strict.
pub(crate) fn bind_param_types(types: &[Option<ParamType>], params: &mut [Value], strict: bool) {
    // MySQL gives an error for a value that `LIMIT` cannot take.
    let again = types.iter().zip(params.iter()).any(|(param_type, value)| {
        param_type.is_some_and(|t| !t.is_count() && t.kind.refuses(value))
    });
    // Numeric zero makes invalid strings nonmatches instead of NULL in
    // date lists throughout the statement. Strict writes still validate them.
    let date_item = |ty: ParamType| {
        matches!(ty.kind, ParamKind::Date | ParamKind::DateTime)
            && ty.reads == Reads::Compared(Place::Item)
    };
    let zero_date = !strict
        && types.iter().zip(params.iter()).any(|(ty, value)| {
            ty.is_some_and(date_item)
                && !matches!(value, Value::Text(_))
                && number(value) == Some(0.0)
        });
    // A decimal or double beside YEAR also retypes the other parameters,
    // but the YEAR comparison itself still packs the number as a year.
    let year_number = types.iter().zip(params.iter()).any(|(ty, value)| {
        ty.is_some_and(|t| t.kind == ParamKind::Year)
            && matches!(
                value,
                Value::Decimal(_) | Value::Float(_) | Value::Float32(_)
            )
    });
    for (param_type, value) in types.iter().zip(params) {
        if let Some(param_type) = param_type {
            if zero_date && date_item(*param_type) && param_type.cannot_read(value) {
                continue;
            }
            param_type.bind(
                value,
                again || year_number && param_type.kind != ParamKind::Year,
                strict,
            );
        }
    }
}

/// Notes the parameter of a `LIMIT`.
pub(crate) fn describe_count(functions: &SessionFunctions, count: LimitParam) {
    if let LimitParam::Placeholder(index, _) = count
        && functions.collects_param_types()
    {
        functions.set_param_type(index, ParamType::new(COUNT, Reads::Count), false);
    }
}

pub(super) fn check_limit(
    limit: Option<LimitClause>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    let Some(limit) = limit else {
        return Ok(());
    };
    describe_count(&ctx.config.functions, limit.count);
    describe_count(&ctx.config.functions, limit.offset);
    limit.check_bound(params.len())
}

/// A parameter that is the value of a column has the type of the column.
pub(crate) fn describe_value(functions: &SessionFunctions, column: &ColumnDef, value: &Expr<'_>) {
    if functions.collects_param_types() && is_open(value) {
        let param_type = ParamType::new(column.col_type.into(), Reads::Sent);
        give(functions, value, param_type, true);
    }
}

/// Like `describe_value` for the columns of the rows that `query` gives.
pub(crate) fn describe_query_values(
    functions: &SessionFunctions,
    columns: &[&ColumnDef],
    query: &QueryBody<'_>,
) {
    match query {
        QueryBody::Select(select) => {
            for (item, column) in select.projection.iter().zip(columns) {
                match item {
                    SelectProjectionItem::Expr { expr, .. } => {
                        describe_value(functions, column, expr);
                    }
                    // It stands for any number of columns.
                    _ => break,
                }
            }
        }
        QueryBody::Union(union) => {
            describe_query_values(functions, columns, &union.first);
            for branch in &union.branches {
                describe_query_values(functions, columns, &branch.body);
            }
        }
    }
}

fn give(functions: &SessionFunctions, expr: &Expr<'_>, param_type: ParamType, replace: bool) {
    match &expr.kind {
        ExprKind::Placeholder(index) => functions.set_param_type(*index, param_type, replace),
        ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => {
            give(functions, inner, param_type, replace);
        }
        ExprKind::Binary { left, right, .. } => {
            give(functions, left, param_type, replace);
            give(functions, right, param_type, replace);
        }
        ExprKind::FuncCall { name, args } => {
            for value in chosen(name, args) {
                give(functions, value, param_type, replace);
            }
        }
        _ => {}
    }
}

/// The arguments of which a function gives one.
fn chosen<'e, 'a>(name: &str, args: &'e [Expr<'a>]) -> &'e [Expr<'a>] {
    let is = |function: &str| name.eq_ignore_ascii_case(function);
    match args {
        [_, values @ ..] if is("IF") => values,
        values
            if ["COALESCE", "IFNULL", "GREATEST", "LEAST"]
                .into_iter()
                .any(is) =>
        {
            values
        }
        _ => &[],
    }
}

fn is_arithmetic(op: BinaryOp) -> bool {
    matches!(
        op,
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod
    )
}

/// Dates, times, numbers and other values each compare among themselves in their own way.
fn class(kind: ParamKind) -> u8 {
    match kind {
        ParamKind::Date | ParamKind::DateTime => 0,
        ParamKind::Time => 1,
        ParamKind::Integer { .. }
        | ParamKind::Decimal
        | ParamKind::Double
        | ParamKind::Year
        | ParamKind::Bit => 2,
        _ => 3,
    }
}

fn is_placeholder(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Placeholder(_) => true,
        ExprKind::UnaryPos(inner) => is_placeholder(inner),
        _ => false,
    }
}

/// The columns of a row.
fn row<'e, 'a>(expr: &'e Expr<'a>) -> Option<&'e [Expr<'a>]> {
    match &expr.kind {
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("ROW") => Some(args),
        _ => None,
    }
}

/// Whether the type of `expr` comes from what is around it: a parameter, or arithmetic with
/// nothing but parameters.
fn is_open(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Placeholder(_) => true,
        ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => is_open(inner),
        ExprKind::Binary { op, left, right } => {
            is_arithmetic(*op) && is_open(right) && is_open(left)
        }
        // A function takes the type of the place for all of them.
        ExprKind::FuncCall { name, args } => {
            let values = chosen(name, args);
            !values.is_empty() && values.iter().all(is_open)
        }
        _ => false,
    }
}

/// What is needed to infer the type of an expression.
#[derive(Clone, Copy)]
pub(super) struct Context<'c, 's> {
    pub(super) scope: Option<&'c QueryScope>,
    pub(super) aliases: Option<&'c AliasMap<'c>>,
    pub(super) store: Option<&'c QueryStore<'s>>,
    pub(super) outer: Option<&'c OuterScope<'c>>,
    pub(super) ctes: Option<&'c CteScope>,
    pub(super) ctx: EvalCtx<'c>,
    pub(super) params: &'c [Value],
    pub(super) depth: usize,
    /// The clause.
    pub(super) clause: &'c str,
}

impl Context<'_, '_> {
    fn kind_of(&self, expr: &Expr<'_>) -> Option<ParamKind> {
        let expr = choices::selected(expr, self.aliases);
        match &expr.kind {
            ExprKind::NullLit => return Some(ParamKind::Binary),
            ExprKind::FuncCall { name, args }
                if (name.eq_ignore_ascii_case("GREATEST")
                    || name.eq_ignore_ascii_case("LEAST"))
                    && args.iter().any(is_open) =>
            {
                let mut typed = args.iter().filter(|e| !is_open(e)).map(|e| self.kind_of(e));
                if let Some(Some(kind @ (ParamKind::Date | ParamKind::DateTime | ParamKind::Time))) =
                    typed.next()
                    && typed.all(|ty| ty == Some(kind))
                {
                    return Some(kind);
                }
            }
            _ if self.gives_nullif_of_datetime(expr)
                || choices::is_nullif(expr) && self.column_type(expr) == Some(ColumnType::Date) =>
            {
                return Some(ParamKind::Text);
            }
            ExprKind::FuncCall { name, args }
                if rounds(name) && args.first().is_some_and(is_open) =>
            {
                return Some(ParamKind::Decimal);
            }
            _ => {}
        }
        self.column_type(expr).map(ParamKind::from)
    }

    /// MySQL prepares again for a datetime next to the `NULLIF` of one, as next to text, also
    /// when another function or an interval sum gives the `NULLIF`.
    fn gives_nullif_of_datetime(&self, expr: &Expr<'_>) -> bool {
        let gives = |value: &Expr<'_>| self.gives_nullif_of_datetime(value);
        match &choices::selected(expr, self.aliases).kind {
            ExprKind::DateAddSub { base, .. } => gives(base),
            ExprKind::Case {
                when_clauses,
                else_expr,
                ..
            } => {
                when_clauses.iter().any(|(_, result)| gives(result))
                    || else_expr.as_deref().is_some_and(gives)
            }
            ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("NULLIF") => {
                args.first().is_some_and(|first| {
                    !is_open(first)
                        && (self.gives_nullif_of_datetime(first)
                            || self.column_type(first).map(ParamKind::from)
                                == Some(ParamKind::DateTime))
                })
            }
            ExprKind::FuncCall { name, args } => chosen(name, args).iter().any(gives),
            _ => false,
        }
    }

    fn column_type(&self, expr: &Expr<'_>) -> Option<ColumnType> {
        if let ExprKind::SelectRef(item) = expr.kind {
            return match self.aliases?.items[item].kind {
                ExpandedSelectKind::Expr(selected) => self.column_type(selected),
                ExpandedSelectKind::ColumnGlobal(global) => {
                    find_col_def_by_global(self.scope?, global).map(|(_, col)| col.col_type)
                }
                ExpandedSelectKind::Coalesced(_) => None,
            };
        }
        let inferred = infer_expr_type(
            expr,
            self.scope,
            self.store,
            self.outer,
            self.ctes,
            self.ctx,
            self.params,
            self.depth,
        );
        match inferred {
            Ok((column, ..)) => Some(column),
            // A function of an alias, which cannot be inferred.
            Err(_) => match &expr.kind {
                ExprKind::Cast { target, .. } => match target {
                    CastType::Date => Some(ColumnType::Date),
                    CastType::Time(_) => Some(ColumnType::Time),
                    CastType::DateTime(_) => Some(ColumnType::DateTime),
                    _ => None,
                },
                ExprKind::DateAddSub { base, unit, .. } => match self.column_type(base)? {
                    ColumnType::Date if !unit.has_time_field() => Some(ColumnType::Date),
                    ColumnType::Time if !unit.has_date_field() => Some(ColumnType::Time),
                    ty if scan::is_temporal_type(ty) => Some(ColumnType::DateTime),
                    _ => None,
                },
                ExprKind::FuncCall { name, args } => match &*name.to_ascii_uppercase() {
                    "DATE" => Some(ColumnType::Date),
                    "TIME" => Some(ColumnType::Time),
                    "TIMESTAMP" => Some(ColumnType::DateTime),
                    "COALESCE" | "IFNULL" | "GREATEST" | "LEAST" => {
                        args.iter().find_map(|arg| self.column_type(arg))
                    }
                    _ => None,
                },
                ExprKind::UnaryPos(operand) => self.column_type(operand),
                _ => None,
            },
        }
    }

    fn describe(&self, expr: &Expr<'_>, kind: ParamKind) {
        self.give(expr, ParamType::new(kind, Reads::Sent));
    }

    fn give(&self, expr: &Expr<'_>, mut param_type: ParamType) {
        if is_open(expr) {
            // Arithmetic takes its values as they are sent.
            if !is_placeholder(expr)
                && matches!(
                    param_type.reads,
                    Reads::Result
                        | Reads::Nullif
                        | Reads::Compared(_)
                        | Reads::DatedTimeItem
                        | Reads::ConstantTimeItem
                )
            {
                param_type.reads = match expr.kind {
                    ExprKind::FuncCall { .. }
                        if param_type.reads == Reads::Compared(Place::YearRange) =>
                    {
                        Reads::Compared(Place::YearRange)
                    }
                    ExprKind::FuncCall { .. } | ExprKind::Case { .. } => Reads::Result,
                    _ => Reads::Sent,
                };
            }
            give(&self.ctx.config.functions, expr, param_type, false);
        }
    }

    /// Notes the parameters among operands that are compared with each other.
    fn compare(&self, operands: &[(&Expr<'_>, Place)]) {
        // Rows compare their columns.
        if let Some(width) = operands
            .first()
            .and_then(|(first, _)| row(first).map(<[_]>::len))
            && (operands.iter()).all(|(e, _)| row(e).is_some_and(|row| row.len() == width))
        {
            for column in 0..width {
                let operands: Vec<_> = (operands.iter())
                    .filter_map(|&(e, place)| Some((&row(e)?[column], place)))
                    .collect();
                self.compare(&operands);
            }
            return;
        }
        if !operands.iter().any(|(e, _)| is_open(e)) {
            return;
        }
        let typed = operands.iter().map(|&(e, _)| e).find(|e| !is_open(e));
        let kind = match typed {
            Some(typed)
                if matches!(typed.kind, ExprKind::SelectRef(_))
                    && is_placeholder(choices::selected(typed, self.aliases)) =>
            {
                ParamKind::Text
            }
            Some(typed) => self.kind_of(typed).unwrap_or_default(),
            None => ParamKind::Text,
        };
        let column = typed
            .filter(|typed| matches!(typed.kind, ExprKind::Column { .. }))
            .and_then(|typed| self.column_type(typed));
        // A `BETWEEN` of operands of different kinds compares as numbers or strings, which read
        // the values as they are.
        let is_between = operands.iter().any(|&(_, place)| place == Place::Low);
        // A date string beside a stored date column gives the other bound
        // the column's type. Repreparing can still leave that bound numeric.
        let date_string = |e: &Expr<'_>| match &e.kind {
            ExprKind::StrLit(s) => convert::compared_moment(s).is_some_and(|m| !m.truncated),
            _ => false,
        };
        let is_mixed = is_between
            && !(matches!(
                column,
                Some(ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp)
            ) && operands.iter().skip(1).any(|(e, _)| date_string(e)))
            && operands.iter().any(|&(e, _)| {
                choices::is_nullif(choices::selected(e, self.aliases))
                    || !is_open(e)
                        && !matches!(e.kind, ExprKind::NullLit)
                        && class(self.kind_of(e).unwrap_or_default()) != class(kind)
                        && !(matches!(kind, ParamKind::Date | ParamKind::DateTime)
                            && self.kind_of(e) == Some(ParamKind::Time)
                            && (matches!(e.kind, ExprKind::Column { .. })
                                || constants::is_constant(e)))
            });
        let constant_time_list = kind == ParamKind::Time
            && operands.first().is_some_and(|(target, _)| {
                matches!(
                    choices::selected(target, self.aliases).kind,
                    ExprKind::Column { .. } | ExprKind::SelectRef(_)
                )
            })
            && operands.iter().skip(1).all(|(e, place)| {
                *place == Place::Item
                    && (matches!(e.kind, ExprKind::Placeholder(_) | ExprKind::NullLit)
                        || constants::is_constant(e) && self.kind_of(e) == Some(ParamKind::Time))
            });
        let dated_time_list = kind == ParamKind::Time
            && operands.iter().any(|&(e, place)| {
                place == Place::Item
                    && matches!(self.kind_of(e), Some(ParamKind::Date | ParamKind::DateTime))
            });
        for &(operand, place) in operands {
            let reads = match typed {
                Some(_) if constant_time_list && place == Place::Item => Reads::ConstantTimeItem,
                Some(_) if dated_time_list && place == Place::Item => Reads::DatedTimeItem,
                Some(_) if dated_time_list && place == Place::ListTarget => Reads::Sent,
                Some(_)
                    if place == Place::Order
                        && column == Some(ColumnType::Year)
                        && self.clause == "where clause" =>
                {
                    Reads::Compared(Place::YearRange)
                }
                Some(_)
                    if place == Place::Order
                        && column == Some(ColumnType::Date)
                        && self.clause == "where clause" =>
                {
                    Reads::DateRange
                }
                Some(_) if !is_mixed => Reads::Compared(place),
                _ => Reads::Sent,
            };
            let param_type = ParamType {
                kind,
                reads,
                column,
            };
            self.give(operand, param_type);
        }
    }

    /// Parameters take the type of the first operand that has one.
    fn share<'e>(
        &self,
        operands: impl Iterator<Item = &'e Expr<'e>> + Clone,
        reads: Reads,
        otherwise: ParamKind,
    ) {
        if !operands.clone().any(is_open) {
            return;
        }
        let typed = operands.clone().find(|e| !is_open(e));
        let kind = match typed {
            Some(typed) => self.kind_of(typed).unwrap_or_default(),
            None => otherwise,
        };
        let is_exact = matches!(kind, ParamKind::Integer { .. } | ParamKind::Decimal);
        let reads = match reads {
            Reads::Number if typed.is_none() || !is_exact => Reads::Sent,
            reads => reads,
        };
        for operand in operands {
            self.give(operand, ParamType::new(kind, reads));
        }
    }

    /// Notes the types that `expr` gives to parameters directly below it. Expressions come before
    /// what they consist of.
    pub(super) fn note(&self, expr: &Expr<'_>) {
        use ParamKind::{Binary, Date, DateTime, Decimal, Double, Json, Text, Time, Year};
        match &expr.kind {
            // Nothing around it has given it a type.
            ExprKind::Placeholder(_)
                if ["where clause", "having clause", "on clause"].contains(&self.clause) =>
            {
                self.describe(expr, INTEGER);
            }
            ExprKind::Placeholder(_) => self.describe(expr, Text),
            ExprKind::UnaryNeg(_) => self.describe(expr, Double),
            ExprKind::UnaryBinary(inner) => self.describe(inner, Binary),
            ExprKind::Not(inner) => self.describe(inner, INTEGER),
            ExprKind::Binary { op, left, right } => {
                let operands = [left.as_ref(), right.as_ref()].into_iter();
                let place = match op {
                    BinaryOp::Eq | BinaryOp::Neq => Place::Equality,
                    BinaryOp::NullSafeEq => Place::NullSafe,
                    BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => Place::Order,
                    BinaryOp::And | BinaryOp::Or => {
                        operands.for_each(|operand| self.describe(operand, INTEGER));
                        return;
                    }
                    _ if is_arithmetic(*op) => {
                        self.share(operands, Reads::Number, Double);
                        return;
                    }
                    _ => {
                        self.share(operands, Reads::Sent, Text);
                        return;
                    }
                };
                self.compare(&[(left, place), (right, place)]);
            }
            ExprKind::Between {
                expr, low, high, ..
            } => {
                self.compare(&[
                    (expr, Place::Target),
                    (low, Place::Low),
                    (high, Place::High),
                ]);
                // A datetime string chosen in a TIME branch still supplies
                // its date when the range is evaluated as calendar values.
                if matches!(self.kind_of(expr), Some(Date | DateTime)) {
                    for (bound, other) in [(low, high), (high, low)] {
                        // A numeric bound keeps a selected numeric IF parameter
                        // from acquiring the opposite branch's calendar type.
                        if matches!(&bound.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("IF"))
                            && matches!(other.kind, ExprKind::Cast { .. })
                            && self.column_type(other).is_some_and(ColumnType::is_integer)
                        {
                            for branch in choices::branches(bound) {
                                if matches!(branch.kind, ExprKind::Placeholder(_)) {
                                    self.describe(branch, Double);
                                }
                            }
                        }
                        if choices::is_choice(bound) && self.kind_of(bound) == Some(Time) {
                            for branch in choices::branches(bound) {
                                if matches!(branch.kind, ExprKind::Placeholder(_)) {
                                    give(
                                        &self.ctx.config.functions,
                                        branch,
                                        ParamType {
                                            kind: Time,
                                            reads: Reads::Clock,
                                            column: None,
                                        },
                                        true,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ExprKind::InList { expr, list, .. } => {
                let place = match list.len() {
                    1 => Place::OnlyItem,
                    _ => Place::Item,
                };
                let target = if list.len() > 1 {
                    Place::ListTarget
                } else {
                    Place::Equality
                };
                let operands: Vec<_> = std::iter::once((expr.as_ref(), target))
                    .chain(list.iter().map(|item| (item, place)))
                    .collect();
                self.compare(&operands);
            }
            ExprKind::Case {
                operand,
                when_clauses,
                else_expr,
            } => {
                let conditions = when_clauses.iter().map(|(condition, _)| condition);
                match operand {
                    Some(operand) => {
                        let operands: Vec<_> = std::iter::once(operand.as_ref())
                            .chain(conditions)
                            .map(|e| (e, Place::Equality))
                            .collect();
                        self.compare(&operands);
                    }
                    None => conditions.for_each(|c| self.describe(c, INTEGER)),
                }
                let results = when_clauses.iter().map(|(_, result)| result);
                self.share(results.chain(else_expr.as_deref()), Reads::Result, Text);
            }
            ExprKind::Cast { expr, target } => {
                let kind = match target {
                    CastType::Signed | CastType::Unsigned => INTEGER,
                    CastType::Decimal { .. } => Decimal,
                    CastType::Char(_) => Text,
                    CastType::Binary(_) => Binary,
                    CastType::Double | CastType::Float => Double,
                    CastType::Date => Date,
                    CastType::DateTime(_) | CastType::Time(_) => DateTime,
                    CastType::Json => Json,
                    CastType::Year => Year,
                };
                if matches!(target, CastType::Time(_))
                    && matches!(expr.kind, ExprKind::Placeholder(_))
                {
                    self.give(expr, ParamType::new(kind, Reads::CastTime));
                } else {
                    self.describe(expr, kind);
                }
            }
            ExprKind::DateAddSub {
                base, amount, unit, ..
            } => {
                self.describe(base, moved_kind(*unit));
                self.describe(amount, amount_kind(*unit));
            }
            ExprKind::Aggregate { func, args, .. }
            | ExprKind::Window {
                func: WindowFunc::Agg(func),
                args,
                ..
            } => {
                let kind = match func {
                    AggFunc::Sum | AggFunc::Avg => Double,
                    AggFunc::Stat(StatFunc::BitAnd | StatFunc::BitOr | StatFunc::BitXor) => Binary,
                    AggFunc::Stat(_) => Decimal,
                    _ => Text,
                };
                args.iter().for_each(|arg| self.describe(arg, kind));
            }
            ExprKind::Window { func, args, .. } => {
                match func {
                    WindowFunc::Sum | WindowFunc::Avg => self.describe(&args[0], Double),
                    WindowFunc::Ntile => self.describe(&args[0], INTEGER),
                    WindowFunc::NthValue | WindowFunc::Lag | WindowFunc::Lead => {
                        if let Some(offset) = args.get(1) {
                            self.describe(offset, INTEGER);
                        }
                        let values = args.iter().step_by(2);
                        self.share(values, Reads::Sent, Text);
                    }
                    _ => {}
                }
                args.iter().for_each(|arg| self.describe(arg, Text));
            }
            ExprKind::FuncCall { name, args } => {
                if name.eq_ignore_ascii_case("TIMESTAMPADD")
                    && let [unit, amount, base] = args.as_slice()
                    && let ExprKind::StrLit(unit) = &unit.kind
                    && let Some(unit) = IntervalUnit::from_name(unit)
                {
                    self.describe(amount, amount_kind(unit));
                    self.describe(base, moved_kind(unit));
                    return;
                }
                if let Some((first, reads, otherwise)) = shared_type(name) {
                    self.share(args.iter().skip(first), reads, otherwise);
                }
                for (index, arg) in args.iter().enumerate() {
                    if is_open(arg) {
                        let kind = argument_kind(name, index);
                        let reads = if ["HOUR", "MINUTE", "SECOND", "MICROSECOND", "TIME"]
                            .iter()
                            .any(|clock| name.eq_ignore_ascii_case(clock))
                        {
                            Reads::Clock
                        } else if rounds(name) {
                            Reads::Number
                        } else if matches!(
                            kind,
                            ParamKind::Date | ParamKind::DateTime | ParamKind::Time
                        ) {
                            Reads::Result
                        } else {
                            Reads::Sent
                        };
                        self.give(arg, ParamType::new(kind, reads));
                    }
                }
            }
            // All others read text.
            ExprKind::IsNull { expr, .. }
            | ExprKind::Collate { expr, .. }
            | ExprKind::ConvertUsing { expr, .. }
            | ExprKind::InSubquery { expr, .. }
            | ExprKind::QuantifiedSubquery { expr, .. }
            | ExprKind::AssignUserVar { value: expr, .. }
            | ExprKind::MatchAgainst { query: expr, .. } => self.describe(expr, Text),
            ExprKind::Like {
                expr,
                pattern,
                escape,
                ..
            } => {
                self.describe(expr, Text);
                self.describe(pattern, Text);
                if let Some(escape) = escape {
                    self.describe(escape, Text);
                }
            }
            ExprKind::Regexp { expr, pattern, .. } => {
                self.describe(expr, Text);
                self.describe(pattern, Text);
            }
            _ => {}
        }
    }
}

/// The type of a parameter that an interval is added to.
fn moved_kind(unit: IntervalUnit) -> ParamKind {
    match unit {
        IntervalUnit::Day
        | IntervalUnit::Week
        | IntervalUnit::Month
        | IntervalUnit::Quarter
        | IntervalUnit::Year
        | IntervalUnit::YearMonth => ParamKind::Date,
        _ => ParamKind::DateTime,
    }
}

/// The type of a parameter that is the amount of an interval.
fn amount_kind(unit: IntervalUnit) -> ParamKind {
    match unit {
        IntervalUnit::Second => ParamKind::Decimal,
        IntervalUnit::Microsecond
        | IntervalUnit::Minute
        | IntervalUnit::Hour
        | IntervalUnit::Day
        | IntervalUnit::Week
        | IntervalUnit::Month
        | IntervalUnit::Quarter
        | IntervalUnit::Year => INTEGER,
        _ => ParamKind::Text,
    }
}

fn rounds(name: &str) -> bool {
    name.eq_ignore_ascii_case("ROUND") || name.eq_ignore_ascii_case("TRUNCATE")
}

/// For a function whose arguments have one type: the first of them, how it reads values, and the
/// type if all are parameters.
fn shared_type(name: &str) -> Option<(usize, Reads, ParamKind)> {
    use ParamKind::{Binary, Double, Text};
    const SHARED: [(&str, usize, Reads, ParamKind); 17] = [
        ("IF", 1, Reads::Result, Text),
        ("COALESCE", 0, Reads::Result, Text),
        ("IFNULL", 0, Reads::Result, Text),
        ("GREATEST", 0, Reads::Result, Text),
        ("LEAST", 0, Reads::Result, Text),
        ("MOD", 0, Reads::Number, Double),
        ("DIV", 0, Reads::Number, INTEGER),
        ("NULLIF", 0, Reads::Nullif, Text),
        ("FIELD", 0, Reads::Sent, Text),
        ("STRCMP", 0, Reads::Sent, Text),
        ("TIMEDIFF", 0, Reads::Sent, Text),
        ("ROW KEY", 0, Reads::Sent, Text),
        ("&", 0, Reads::Sent, Binary),
        ("|", 0, Reads::Sent, Binary),
        ("^", 0, Reads::Sent, Binary),
        ("<<", 0, Reads::Sent, Binary),
        (">>", 0, Reads::Sent, Binary),
    ];
    SHARED
        .iter()
        .find(|(function, ..)| function.eq_ignore_ascii_case(name))
        .map(|&(_, first, reads, otherwise)| (first, reads, otherwise))
}

/// The types of the arguments of the functions that read more than text. The letters after `*`
/// are repeated: `S`tring, `B`inary, `I`nteger, `D`ouble, `N`umeric, date`T`ime, `d`ate, `t`ime,
/// `J`SON.
#[rustfmt::skip]
const SIGNATURES: &[(&str, &[&str])] = &[
    ("*D", &[
        "ABS", "ACOS", "ASIN", "ATAN", "ATAN2", "CEIL", "CEILING", "COS", "COT", "DEGREES", "EXP",
        "FLOOR", "FORMAT_BYTES", "FORMAT_PICO_TIME", "LN", "LOG", "LOG10", "LOG2", "POW", "POWER",
        "RADIANS", "RAND", "SIGN", "SIN", "SLEEP", "SQRT", "TAN",
    ]),
    ("*I", &[
        "BIN", "CHAR", "CONV", "FROM_DAYS", "INET_NTOA", "INTERVAL", "LAST_INSERT_ID", "MAKEDATE",
        "OCT", "PERIOD_ADD", "PERIOD_DIFF", "RANDOM_BYTES", "SPACE", "XOR", "IS TRUE", "IS FALSE",
    ]),
    ("I*S", &["BENCHMARK", "ELT", "IF", "MAKE_SET"]),
    ("ISSS*I", &["EXPORT_SET"]),
    ("S*I", &[
        "BIN_TO_UUID", "GET_LOCK", "LEFT", "MID", "REPEAT", "RIGHT", "SHA2", "SUBSTR", "SUBSTRING",
        "UUID_TO_BIN",
    ]),
    ("SI*S", &["LPAD", "RPAD"]),
    ("SII*S", &["INSERT"]),
    ("SS*I", &["LOCATE", "SUBSTRING_INDEX"]),
    ("SSII*S", &["REGEXP_INSTR", "REGEXP_SUBSTR"]),
    ("SSSII*S", &["REGEXP_REPLACE"]),
    ("*B", &["BIT_COUNT", "~"]),
    ("*T", &[
        "DATEDIFF", "DAY", "DAYNAME", "DAYOFMONTH", "DAYOFWEEK", "DAYOFYEAR", "HOUR", "LAST_DAY",
        "MICROSECOND", "MINUTE", "MONTH", "MONTHNAME", "QUARTER", "SECOND", "TIME", "TO_DAYS",
        "TO_SECONDS", "UNIX_TIMESTAMP", "WEEKDAY", "WEEKOFYEAR", "YEAR",
    ]),
    ("T*S", &["CONVERT_TZ", "DATE_FORMAT", "TIME_FORMAT"]),
    ("T*I", &["WEEK", "YEARWEEK"]),
    ("T*t", &["TIMESTAMP"]),
    ("S*T", &["EXTRACT", "TIMESTAMPDIFF"]),
    ("*d", &["DATE"]),
    ("*t", &["ADDTIME", "SUBTIME", "TIME_TO_SEC"]),
    ("*N", &["SEC_TO_TIME"]),
    ("N*I", &["ROUND", "TRUNCATE"]),
    ("N*S", &["FROM_UNIXTIME"]),
    ("NI*S", &["FORMAT"]),
    ("II*N", &["MAKETIME"]),
    ("*J", &[
        "JSON_DEPTH", "JSON_MERGE", "JSON_MERGE_PATCH", "JSON_MERGE_PRESERVE", "JSON_PRETTY",
        "JSON_STORAGE_FREE", "JSON_STORAGE_SIZE", "JSON_TYPE", "JSON_VALID",
    ]),
    ("J*S", &[
        "JSON_CONTAINS", "JSON_CONTAINS_PATH", "JSON_EXTRACT", "JSON_KEYS", "JSON_LENGTH",
        "JSON_REMOVE", "JSON_SEARCH",
    ]),
    ("J*SJ", &[
        "JSON_ARRAY_APPEND", "JSON_ARRAY_INSERT", "JSON_INSERT", "JSON_REPLACE", "JSON_SET",
    ]),
];

fn argument_kind(function: &str, index: usize) -> ParamKind {
    let has_name = |name: &&str| name.eq_ignore_ascii_case(function);
    let Some((signature, _)) = SIGNATURES
        .iter()
        .find(|(_, names)| names.iter().any(has_name))
    else {
        return ParamKind::Text;
    };
    let (first, repeated) = signature.split_once('*').expect("a signature has a *");
    let letter = match first.as_bytes().get(index) {
        Some(letter) => *letter,
        None => repeated.as_bytes()[(index - first.len()) % repeated.len()],
    };
    match letter {
        b'B' => ParamKind::Binary,
        b'I' => INTEGER,
        b'D' => ParamKind::Double,
        b'N' => ParamKind::Decimal,
        b'T' => ParamKind::DateTime,
        b'd' => ParamKind::Date,
        b't' => ParamKind::Time,
        b'J' => ParamKind::Json,
        _ => ParamKind::Text,
    }
}
