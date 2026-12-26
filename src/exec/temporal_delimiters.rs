//! How MySQL 8.4 reads the text of a moment or a time that a column stores: what it warns about
//! the delimiters between the parts, and the exponent that makes a `TIME` zero.

use super::{EvalValue, convert};
use crate::catalog::ColumnDef;
use crate::error::SqlError;
use crate::stmt_env;
use crate::temporal::{ParsedTime, parse_datetime, parse_time, time_from_number};
use crate::types::{ColumnType, MICROS_PER_DAY};

/// Whether a time is written as a number with an exponent, such as `12e5`.
pub(super) fn has_exponent(text: &str) -> bool {
    let rest = text
        .trim()
        .trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | ':' | '.'));
    let Some(exponent) = rest.strip_prefix(['e', 'E']) else {
        return false;
    };
    let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
    exponent.starts_with(|c: char| c.is_ascii_digit())
}

/// A time of ten digits or more without delimiters.
pub(super) enum LongNumber {
    /// Beyond 32 bits, and too short for a date: zero, with nothing said.
    Nothing,
    /// `HHHHHHMMSS`, which is more than any time.
    Time(Option<ParsedTime>),
    /// Twelve digits and more are a date with a time.
    Moment,
}

pub(super) fn long_number(text: &str) -> Option<LongNumber> {
    let text = text.trim();
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let digits = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    let rest = &unsigned[digits..];
    if digits < 10 || !(rest.is_empty() || rest.starts_with('.')) {
        return None;
    }
    if digits >= 12 {
        return Some(LongNumber::Moment);
    }
    let Ok(number) = unsigned[..digits].parse::<u32>() else {
        return Some(LongNumber::Nothing);
    };
    let sign = if text.starts_with('-') { -1 } else { 1 };
    Some(LongNumber::Time(time_from_number(
        sign * i128::from(number),
        0,
    )))
}

/// A delimiter that MySQL deprecates.
enum Flaw {
    /// Another character than the standard one, which is given.
    Other(usize, u8),
    /// A character too many.
    Superfluous(usize),
}

/// The delimiters of a date with a time: `-` in the date, a space or `T` before the time, `:` in it.
fn in_moment(text: &[u8]) -> Option<Flaw> {
    let mut at = text.iter().take_while(|b| b.is_ascii_whitespace()).count();
    if at > 0 {
        return Some(Flaw::Superfluous(0));
    }
    let digits = |at: usize| text[at..].iter().take_while(|b| b.is_ascii_digit()).count();
    // Digits without delimiters are not looked at.
    if !(1..=4).contains(&digits(at)) {
        return None;
    }
    for part in 0..6 {
        at += digits(at);
        let run = text[at..]
            .iter()
            .take_while(|b| b.is_ascii_punctuation() || b.is_ascii_whitespace() || **b == b'T')
            .count();
        let Some(&first) = text.get(at) else {
            return None;
        };
        // Spaces that end the text.
        if text[at..].iter().all(u8::is_ascii_whitespace) {
            return Some(Flaw::Superfluous(at));
        }
        // After the seconds comes the fraction.
        if part == 5 || run == 0 {
            break;
        }
        let standard = match part {
            0 | 1 => b'-',
            2 => b' ',
            _ => b':',
        };
        if first != standard && !(part == 2 && first == b'T') {
            return Some(Flaw::Other(at, standard));
        }
        if run > 1 {
            return Some(Flaw::Superfluous(at + 1));
        }
        at += run;
    }
    // The fraction, and then only spaces.
    if text.get(at) == Some(&b'.') {
        at += 1;
        at += digits(at);
        let spaces = text.len() > at && text[at..].iter().all(u8::is_ascii_whitespace);
        return spaces.then_some(Flaw::Superfluous(at));
    }
    None
}

/// The spaces around a time and between its days and hours.
fn in_time(text: &[u8]) -> Option<Flaw> {
    let start = text.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let end = text.len()
        - text
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
    let number = |b: &u8| b.is_ascii_digit() || matches!(b, b'-' | b':');
    if start >= end || !number(&text[start]) {
        return None;
    }
    if start > 0 {
        return Some(Flaw::Superfluous(0));
    }
    if end < text.len() {
        return Some(Flaw::Superfluous(end));
    }
    let days = text.iter().take_while(|b| b.is_ascii_digit()).count();
    let two = text[days..].starts_with(b"  ");
    two.then_some(Flaw::Superfluous(days + 1))
}

/// `convert::for_time_column`, with what is read from the text before it is converted.
pub(super) fn for_column<'a>(
    value: EvalValue<'a>,
    col: &ColumnDef,
    row: usize,
    strict: bool,
) -> EvalValue<'a> {
    use ColumnType as T;
    let text = match &value {
        EvalValue::Text(text)
            if matches!(col.col_type, T::Date | T::DateTime | T::Timestamp | T::Time) =>
        {
            text.clone()
        }
        _ => return convert::for_time_column(value, col, row, strict),
    };
    warn_delimiter(&text, col, row);
    match convert::for_time_column(value, col, row, strict) {
        // The fraction of the last second of a day rounds to `24:00:00`, not to midnight.
        EvalValue::Time(0) if parse_time(&text).is_some_and(|p| p.micros == MICROS_PER_DAY) => {
            EvalValue::Time(MICROS_PER_DAY)
        }
        // A date of at most ten characters is not converted, but can have a time.
        EvalValue::Text(text) if col.col_type == T::Date => {
            let timed = parse_datetime(&text)
                .is_some_and(|p| !p.truncated && (p.hour, p.minute, p.second) != (0, 0, 0));
            if timed {
                let (code, message) = if strict {
                    let message = format!(
                        "Incorrect date value: '{text}' for column '{}' at row {row}",
                        col.name
                    );
                    (1292, message)
                } else {
                    let note = SqlError::data_truncated(&col.name, row);
                    (note.errno, note.message)
                };
                stmt_env::note(code, message);
            }
            EvalValue::Text(text)
        }
        value => value,
    }
}

/// Warns about the first delimiter of `text` that MySQL deprecates.
fn warn_delimiter(text: &str, col: &ColumnDef, row: usize) {
    if stmt_env::get().stored_expression {
        return;
    }
    let bytes = text.as_bytes();
    let time = col.col_type == ColumnType::Time;
    // A `TIME` column also takes a date with a time.
    let trimmed = text.trim();
    let dated = trimmed.len() > 10
        && trimmed.bytes().take_while(u8::is_ascii_digit).count() == 4
        && trimmed.contains(|c: char| c.is_ascii_whitespace());
    let flaw = if time && !dated {
        in_time(bytes)
    } else {
        in_moment(bytes)
    };
    let Some(flaw) = flaw else {
        return;
    };
    let (at, code, what) = match flaw {
        Flaw::Other(at, standard) => (
            at,
            4095,
            format!("is deprecated. Prefer the standard '{}'.", standard as char),
        ),
        Flaw::Superfluous(at) => (
            at,
            4096,
            "is superfluous and is deprecated. Please remove.".to_owned(),
        ),
    };
    let delimiter = bytes[at] as char;
    stmt_env::warn(
        code,
        format!(
            "Delimiter '{delimiter}' in position {at} in datetime value '{text}' at row {row} {what}"
        ),
    );
}
