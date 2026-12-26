//! Which columns a foreign key can have at its two ends, and when their values are the same.
//! InnoDB looks at how the values are stored and not at the types of the columns, so the two can
//! differ as much as `DECIMAL(10,2)` and `DATETIME`. A child finds its parent only if both have the
//! same bytes.

use std::borrow::Cow;

use super::{FkTupleKey, extract_fk_tuple};

use crate::catalog::ColumnDef;
use crate::collation::Collation;
use crate::types::{
    ColumnType, DecimalVal, Value, bit_to_be_bytes, days_to_ymd, ymd_to_days, ymdhms_us_to_datetime,
};

/// How InnoDB compares the values of a column.
#[derive(PartialEq)]
enum Kind {
    /// A number in so many bytes. `YEAR`, `DATE`, `ENUM` and `SET` are such numbers too.
    Int {
        bytes: u8,
        unsigned: bool,
    },
    Float,
    Double,
    /// Strings of bytes: binary strings, `DECIMAL`, `BIT` and times.
    Bytes,
    Text(Collation, Option<&'static str>),
    /// What no key holds without a prefix.
    Other(ColumnType),
}

fn kind(column: &ColumnDef) -> Kind {
    use ColumnType as T;
    let int = |bytes, unsigned| Kind::Int { bytes, unsigned };
    let members = column.enum_values.len();
    match column.col_type {
        T::TinyInt => int(1, false),
        T::TinyIntUnsigned | T::Year => int(1, true),
        T::SmallInt => int(2, false),
        T::SmallIntUnsigned => int(2, true),
        T::MediumInt | T::Date => int(3, false),
        T::MediumIntUnsigned => int(3, true),
        T::Int => int(4, false),
        T::IntUnsigned => int(4, true),
        T::BigInt => int(8, false),
        T::BigIntUnsigned => int(8, true),
        T::Enum => int(if members <= 255 { 1 } else { 2 }, true),
        T::Set => int(
            match members.div_ceil(8) {
                bytes @ 0..=4 => bytes as u8,
                _ => 8,
            },
            true,
        ),
        T::Float => Kind::Float,
        T::Double => Kind::Double,
        T::Decimal { .. }
        | T::Bit(_)
        | T::Binary(_)
        | T::VarBinary(_)
        | T::DateTime
        | T::Timestamp
        | T::Time => Kind::Bytes,
        T::Char(_) | T::Varchar(_) => Kind::Text(
            column.collation,
            column.extra.as_ref().and_then(|e| e.legacy_collation),
        ),
        other => Kind::Other(other),
    }
}

/// Whether a foreign key can have these two columns at its ends.
pub(crate) fn compatible(child: &ColumnDef, parent: &ColumnDef) -> bool {
    kind(child) == kind(parent)
}

/// Whether the two columns hold strings of characters, whatever their collations.
pub(super) fn are_strings(a: &ColumnDef, b: &ColumnDef) -> bool {
    matches!((kind(a), kind(b)), (Kind::Text(..), Kind::Text(..)))
}

/// The bytes of so many digits of a `DECIMAL`.
fn decimal_bytes(digits: usize) -> usize {
    const LEFTOVER: [usize; 9] = [0, 1, 1, 2, 2, 3, 3, 4, 4];
    digits / 9 * 4 + LEFTOVER[digits % 9]
}

/// Whether equal values of the two compatible columns are stored alike, and only those.
pub(crate) fn same_format(a: &ColumnDef, b: &ColumnDef) -> bool {
    use ColumnType as T;
    let fraction = |column: &ColumnDef| column.temporal_fsp.div_ceil(2);
    match (a.col_type, b.col_type) {
        (
            T::Decimal {
                precision: p,
                scale: s,
            },
            T::Decimal {
                precision: q,
                scale: t,
            },
        ) => s == t && decimal_bytes(usize::from(p - s)) == decimal_bytes(usize::from(q - t)),
        (T::DateTime, T::DateTime) | (T::Timestamp, T::Timestamp) | (T::Time, T::Time) => {
            fraction(a) == fraction(b)
        }
        (T::Binary(_) | T::VarBinary(_), T::Binary(_) | T::VarBinary(_))
        | (T::Char(_) | T::Varchar(_), T::Char(_) | T::Varchar(_)) => true,
        (a, b) => a == b,
    }
}

/// The digits of a number in the bytes of a `DECIMAL(precision, scale)` column.
fn decimal_image(text: &str, precision: u8, scale: u8) -> Option<Vec<u8>> {
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (integer, fraction) = text.split_once('.').unwrap_or((text, ""));
    let integer = integer.trim_start_matches('0');
    let (digits, decimals) = (usize::from(precision - scale), usize::from(scale));
    if integer.len() > digits || fraction.trim_end_matches('0').len() > decimals {
        return None;
    }
    let integer = format!("{integer:0>digits$}");
    let fraction = format!("{:0<decimals$}", &fraction[..fraction.len().min(decimals)]);
    let mut image = Vec::new();
    let mut put = |group: &str| {
        let number: u32 = group.parse().unwrap_or(0);
        image.extend_from_slice(&number.to_be_bytes()[4 - decimal_bytes(group.len())..]);
    };
    // The digits that fill no group of nine come first before the point and last after it.
    let (leftover, full) = integer.split_at(digits % 9);
    if !leftover.is_empty() {
        put(leftover);
    }
    for at in (0..full.len()).step_by(9) {
        put(&full[at..at + 9]);
    }
    for at in (0..decimals).step_by(9) {
        put(&fraction[at..decimals.min(at + 9)]);
    }
    if negative && image.iter().any(|&byte| byte != 0) {
        image.iter_mut().for_each(|byte| *byte = !*byte);
        image[0] ^= 0x80;
    } else if let Some(first) = image.first_mut() {
        *first ^= 0x80;
    }
    Some(image)
}

/// The stored bytes of a value of `column`, or the stored number for the kinds that are numbers.
fn image(column: &ColumnDef, value: &Value) -> Option<Vec<u8>> {
    let number = |n: i128| Some(n.to_be_bytes().to_vec());
    let fsp = usize::from(column.temporal_fsp.div_ceil(2));
    let fraction = |out: &mut Vec<u8>, us: i64| {
        let part = (us.rem_euclid(1_000_000) / 100_i64.pow(3 - fsp as u32)) as u32;
        out.extend_from_slice(&part.to_be_bytes()[4 - fsp..]);
    };
    match value {
        Value::TinyInt(n) => number(i128::from(*n)),
        Value::SmallInt(n) => number(i128::from(*n)),
        Value::Int(n) => number(i128::from(*n)),
        Value::BigInt(n) => number(i128::from(*n)),
        Value::UInt(n) => number(i128::from(*n)),
        Value::Year(year) => number(i128::from(year.saturating_sub(1900))),
        Value::Date(days) => {
            let (year, month, day) = days_to_ymd(*days);
            number(i128::from(
                year * 512 + i32::from(month) * 32 + i32::from(day),
            ))
        }
        Value::Enum { idx, .. } => number(i128::from(*idx)),
        Value::Set { bits, .. } => number(i128::from(*bits)),
        Value::Float32(n) => Some(n.to_be_bytes().to_vec()),
        Value::Float(n) => Some(n.to_be_bytes().to_vec()),
        Value::Text(text) => Some(text.clone().into_bytes()),
        Value::Bytes(bytes) => Some(bytes.to_vec()),
        Value::Bit { value, width } => Some(bit_to_be_bytes(*value, *width)),
        Value::Decimal(decimal) => match column.col_type {
            ColumnType::Decimal { precision, scale } => {
                decimal_image(&decimal.to_string(), precision, scale)
            }
            _ => None,
        },
        Value::DateTime(us) if column.col_type == ColumnType::Timestamp => {
            let utc = us.saturating_sub(crate::stmt_env::tz_offset_us());
            let mut out = (utc.div_euclid(1_000_000) as u32).to_be_bytes().to_vec();
            fraction(&mut out, utc);
            Some(out)
        }
        Value::DateTime(us) => {
            let (seconds, days) = (
                us.div_euclid(1_000_000).rem_euclid(86_400),
                us.div_euclid(86_400_000_000),
            );
            let (year, month, day) = days_to_ymd(i32::try_from(days).ok()?);
            let date = (i64::from(year) * 13 + i64::from(month)) << 5 | i64::from(day);
            let time = ((seconds / 3600) << 12) | ((seconds / 60 % 60) << 6) | (seconds % 60);
            let mut out = ((date << 17 | time) + 0x80_0000_0000).to_be_bytes()[3..].to_vec();
            fraction(&mut out, *us);
            Some(out)
        }
        Value::Time(us) => {
            let seconds = us.abs() / 1_000_000;
            let time = ((seconds / 3600) << 12) | ((seconds / 60 % 60) << 6) | (seconds % 60);
            let time = 0x80_0000 + if *us < 0 { -time } else { time };
            let mut out = time.to_be_bytes()[5..].to_vec();
            fraction(&mut out, us.abs());
            Some(out)
        }
        Value::Null | Value::Json(_) => None,
    }
}

/// The number in the bytes of a `DECIMAL(precision, scale)` column.
fn decimal_of(image: &[u8], precision: u8, scale: u8) -> Option<DecimalVal> {
    let (digits, decimals) = (usize::from(precision - scale), usize::from(scale));
    let mut bytes = image.to_vec();
    let negative = *bytes.first()? & 0x80 == 0;
    bytes[0] ^= 0x80;
    if negative {
        bytes.iter_mut().for_each(|byte| *byte = !*byte);
    }
    let mut text = String::from(if negative { "-0" } else { "0" });
    let mut at = 0;
    let mut take = |digits: usize| {
        let group = bytes.get(at..at + decimal_bytes(digits))?;
        at += group.len();
        let number = group
            .iter()
            .fold(0_u32, |all, &byte| all << 8 | u32::from(byte));
        Some(format!("{number:0>digits$}"))
    };
    if digits % 9 != 0 {
        text.push_str(&take(digits % 9)?);
    }
    for _ in 0..digits / 9 {
        text.push_str(&take(9)?);
    }
    if decimals > 0 {
        text.push('.');
    }
    for start in (0..decimals).step_by(9) {
        text.push_str(&take((decimals - start).min(9))?);
    }
    DecimalVal::parse_str(&text)
        .ok()?
        .rescale(precision, scale)
        .ok()
}

/// The value of a `DECIMAL` or a time column that has these bytes.
fn decoded(column: &ColumnDef, image: &[u8]) -> Option<Value> {
    use ColumnType as T;
    let fsp = usize::from(column.temporal_fsp.div_ceil(2));
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0_i64, |all, &byte| all << 8 | i64::from(byte))
    };
    let split = |length: usize| {
        (image.len() == length + fsp).then(|| {
            let (whole, fraction) = image.split_at(length);
            (
                number(whole),
                number(fraction) * 100_i64.pow(3 - fsp as u32),
            )
        })
    };
    let clock = |time: i64| (time >> 12, time >> 6 & 63, time & 63);
    match column.col_type {
        T::Decimal { precision, scale } => decimal_of(image, precision, scale).map(Value::Decimal),
        T::Timestamp => {
            let (seconds, micros) = split(4)?;
            let utc = seconds * 1_000_000 + micros;
            Some(Value::DateTime(utc + crate::stmt_env::tz_offset_us()))
        }
        T::DateTime => {
            let (packed, micros) = split(5)?;
            let packed = packed.checked_sub(0x80_0000_0000)?;
            let (date, (hour, minute, second)) = (packed >> 17, clock(packed & 0x1_ffff));
            let (month, day) = ((date >> 5) % 13, date & 31);
            let year = i32::try_from((date >> 5) / 13).ok()?;
            ymdhms_us_to_datetime(
                year,
                month as u8,
                day as u8,
                u8::try_from(hour).ok()?,
                minute as u8,
                second as u8,
                u32::try_from(micros).ok()?,
            )
            .map(Value::DateTime)
        }
        T::Time => {
            let (packed, micros) = split(3)?;
            let time = packed - 0x80_0000;
            let (hours, minutes, seconds) = clock(time.abs());
            let us = (hours * 3600 + minutes * 60 + seconds) * 1_000_000 + micros;
            Some(Value::Time(if time < 0 { -us } else { us }))
        }
        _ => None,
    }
}

/// The value that `to` stores like `from` stores `value`, if there is one.
fn reread(value: &Value, from: &ColumnDef, to: &ColumnDef) -> Option<Value> {
    use ColumnType as T;
    if same_format(from, to) {
        return Some(value.clone());
    }
    let bytes = image(from, value)?;
    let number = || <[u8; 16]>::try_from(bytes.as_slice()).map(i128::from_be_bytes);
    let found = match to.col_type {
        T::TinyInt => Value::TinyInt(number().ok()?.try_into().ok()?),
        T::SmallInt => Value::SmallInt(number().ok()?.try_into().ok()?),
        T::MediumInt | T::Int => Value::Int(number().ok()?.try_into().ok()?),
        T::BigInt => Value::BigInt(number().ok()?.try_into().ok()?),
        T::TinyIntUnsigned
        | T::SmallIntUnsigned
        | T::MediumIntUnsigned
        | T::IntUnsigned
        | T::BigIntUnsigned => Value::UInt(number().ok()?.try_into().ok()?),
        T::Year => match number().ok()? {
            0 => Value::Year(0),
            year => Value::Year(u16::try_from(year + 1900).ok()?),
        },
        T::Date => {
            let date = i32::try_from(number().ok()?).ok()?;
            let (month, day) = (date / 32 % 16, date % 32);
            Value::Date(ymd_to_days(date / 512, month as u8, day as u8)?)
        }
        T::Enum => {
            let idx = u16::try_from(number().ok()?).ok()?;
            let label = match idx {
                0 => "",
                _ => to.enum_values.get(usize::from(idx) - 1)?,
            };
            Value::Enum {
                idx,
                label: label.into(),
            }
        }
        T::Set => {
            let bits = u64::try_from(number().ok()?).ok()?;
            let members = to.enum_values.iter().enumerate();
            let held: Vec<&str> = members
                .filter(|(at, _)| bits >> at & 1 == 1)
                .map(|(_, member)| member.as_str())
                .collect();
            Value::Set {
                bits,
                label: held.join(",").into(),
            }
        }
        T::Binary(_) | T::VarBinary(_) => Value::Bytes(bytes.clone().into()),
        T::Bit(width) => {
            let mut all = [0; 8];
            all.get_mut(8usize.checked_sub(bytes.len())?..)?
                .copy_from_slice(&bytes);
            Value::Bit {
                value: u64::from_be_bytes(all),
                width,
            }
        }
        _ => decoded(to, &bytes)?,
    };
    (image(to, &found)? == bytes).then_some(found)
}

/// The values that the parent columns `theirs` hold if their bytes are those of `tuple`, the
/// values of the child columns `own`. `None` if no parent can hold them.
pub(crate) fn parent_terms<'t>(
    tuple: &'t [Value],
    (columns, own): (&[ColumnDef], &[usize]),
    (parents, theirs): (&[ColumnDef], &[usize]),
) -> Option<Cow<'t, [Value]>> {
    let pairs = || own.iter().zip(theirs);
    if pairs().all(|(&own, &other)| same_format(&columns[own], &parents[other])) {
        return Some(Cow::Borrowed(tuple));
    }
    let read = |(value, (&own, &other))| reread(value, &columns[own], &parents[other]);
    tuple.iter().zip(pairs()).map(read).collect()
}

/// Whether an older version allowed a foreign key on these columns, and took equal values for the
/// same ones.
fn was_compared_by_value(a: &ColumnDef, b: &ColumnDef) -> bool {
    use ColumnType as T;
    match (a.col_type, b.col_type) {
        (T::Decimal { scale: a, .. }, T::Decimal { scale: b, .. }) => a == b,
        (a, b) => a == b && matches!(a, T::DateTime | T::Timestamp | T::Time | T::Enum | T::Set),
    }
}

/// The key of a child row as its parent has it, to find the one among the other the way the
/// rows of one statement are found.
pub(super) fn child_key(
    row: &[Value],
    (columns, own): (&[ColumnDef], &[usize]),
    (parents, theirs): (&[ColumnDef], &[usize]),
) -> Option<Vec<FkTupleKey>> {
    let tuple = extract_fk_tuple(row, own)?;
    let terms = parent_terms(&tuple, (columns, own), (parents, theirs))?;
    Some(key_of(&terms, (parents, theirs)))
}

/// The values of `tuple` as a key, strings compared as the parent columns `theirs` compare them.
pub(super) fn key_of(
    tuple: &[Value],
    (parents, theirs): (&[ColumnDef], &[usize]),
) -> Vec<FkTupleKey> {
    let part = |(value, &column): (&Value, &usize)| match value {
        Value::Text(text) => {
            FkTupleKey::Text(parents[column].collation.sort_key(text).into_owned())
        }
        other => FkTupleKey::Val(other.clone()),
    };
    tuple.iter().zip(theirs).map(part).collect()
}

/// The values that the child columns `own` hold if they refer to `tuple`, the values of the parent
/// columns `theirs`, and `NULL` where no child can hold the same bytes. Where an older version
/// compared values, one that has other bytes stays as it is, so that the children that it let in
/// still count.
pub(super) fn child_terms(
    mut tuple: Vec<Value>,
    (parents, theirs): (&[ColumnDef], &[usize]),
    (columns, own): (&[ColumnDef], &[usize]),
) -> Vec<Value> {
    for (value, (&other, &own)) in tuple.iter_mut().zip(theirs.iter().zip(own)) {
        let (parent, child) = (&parents[other], &columns[own]);
        match reread(value, parent, child) {
            Some(found) => *value = found,
            None if was_compared_by_value(parent, child) => {}
            None => *value = Value::Null,
        }
    }
    tuple
}

/// The values of the columns that a parent row referred to and refers to now, as `child_terms`
/// gives them.
pub(super) fn child_change(
    (old, new): (Vec<Value>, Vec<Value>),
    parent: (&[ColumnDef], &[usize]),
    child: (&[ColumnDef], &[usize]),
) -> (Vec<Value>, Vec<Value>) {
    (
        child_terms(old, parent, child),
        child_terms(new, parent, child),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_are_stored_as_innodb_stores_them() {
        // The example of the server's `decimal.c`.
        let image = decimal_image("1234567890.1234", 14, 4).unwrap();
        assert_eq!(image, [0x81, 0x0D, 0xFB, 0x38, 0xD2, 0x04, 0xD2]);
        let negative = decimal_image("-1234567890.1234", 14, 4).unwrap();
        assert_eq!(negative, [0x7E, 0xF2, 0x04, 0xC7, 0x2D, 0xFB, 0x2D]);
        let read = decimal_of(&negative, 14, 4).unwrap();
        assert_eq!(read.to_string(), "-1234567890.1234");
    }
}
