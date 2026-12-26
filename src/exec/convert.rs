//! Comparison and conversion of values of different types, as in MySQL 8.4 ("Type Conversion in
//! Expression Evaluation"): a string next to a number is read as a number, a string or a number
//! next to a date or time is read as one, and `ENUM` and `SET` members are their index next to a
//! number and their label next to a string.

use std::borrow::Cow;
use std::cmp::Ordering;

use crate::ast::{BinaryOp, Expr, ExprKind, QueryBody, SelectProjectionItem};
use crate::catalog::ColumnDef;
use crate::collation::Collation;
use crate::error::{ErrorCategory, Span, SqlError};
use crate::types::{
    ColumnType, DecimalVal, days_to_ymd, format_date, format_datetime, format_time,
    format_time_fsp, normalize_f64, parse_time_str, ymd_to_days, ymdhms_us_to_datetime,
};

use super::{EvalCtx, EvalValue, TriBool, compare_eval_values_collated, compare_u64_f64};

const MICROS_PER_DAY: i64 = 86_400_000_000;

/// Reports a value that could only be read in part. A statement that writes rows in strict mode
/// fails instead, so that it cannot change rows that a lenient reading would select.
pub(super) fn truncated(ctx: EvalCtx<'_>, message: String, span: Span) -> Result<(), SqlError> {
    if ctx.config.functions.repeats_constant(span, &message) {
        return Ok(());
    }
    ctx.config.functions.warn(1292, message);
    ctx.config.functions.check_failure(span)
}

/// The number at the start of a string.
pub(super) struct NumberPrefix<'s> {
    /// The characters that are the number, empty if there is none.
    pub digits: &'s str,
    pub value: f64,
    /// Whether something other than spaces follows the number.
    pub rest: bool,
}

impl NumberPrefix<'_> {
    /// The number if it is whole, exactly.
    pub(super) fn integer(&self) -> Option<i128> {
        if let Ok(n) = self.digits.parse::<i128>() {
            return Some(n);
        }
        DecimalVal::parse_str(self.digits).ok()?.to_i128_exact()
    }

    fn decimal(&self) -> Option<DecimalVal> {
        if self.digits.is_empty() {
            return Some(DecimalVal::from_i128(0));
        }
        DecimalVal::parse_str(self.digits).ok()
    }
}

/// Reads the number that MySQL reads from a string: leading white space, a sign, digits with an
/// optional fraction and exponent.
pub(super) fn number_prefix(text: &str) -> NumberPrefix<'_> {
    let text = text.trim_start_matches([' ', '\t', '\n', '\r']);
    let bytes = text.as_bytes();
    let count = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let mut end = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let whole = count(end);
    end += whole;
    let mut fraction = 0;
    if bytes.get(end) == Some(&b'.') {
        fraction = count(end + 1);
        if whole + fraction > 0 {
            end += 1 + fraction;
        }
    }
    if whole + fraction == 0 {
        end = 0;
    } else if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
        let exponent = count((end + 1 + sign).min(bytes.len()));
        if exponent > 0 {
            end += 1 + sign + exponent;
        }
    }
    let digits = &text[..end];
    let value = match digits.parse::<f64>() {
        Ok(v) if v.is_finite() => v,
        Ok(v) => f64::MAX.copysign(v),
        Err(_) => 0.0,
    };
    NumberPrefix {
        digits,
        value,
        rest: !text[end..]
            .trim_end_matches([' ', '\t', '\n', '\r'])
            .is_empty(),
    }
}

/// The string of a value that is read as text in numeric context.
pub(super) fn string_of<'v>(value: &'v EvalValue<'_>) -> Option<Cow<'v, str>> {
    match value {
        EvalValue::Text(s) => Some(Cow::Borrowed(s.as_ref())),
        EvalValue::Json(s) => Some(Cow::Borrowed(match s.as_ref() {
            "true" => "1",
            "false" => "0",
            s => s
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(s),
        })),
        EvalValue::RawStringBytes(b) => Some(String::from_utf8_lossy(b)),
        _ => None,
    }
}

/// The string that a value is in numeric context, a binary string included. A hexadecimal literal
/// is a number there, see [`literal_number`].
pub(super) fn numeric_text<'v>(value: &'v EvalValue<'_>) -> Option<Cow<'v, str>> {
    match value {
        EvalValue::Bytes(b) => Some(String::from_utf8_lossy(b)),
        other => string_of(other),
    }
}

/// Whether an operand is `0x35` or `b'1'`, or `(SELECT 0x35)`, which MySQL replaces with it.
pub(super) fn is_hex_literal(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::HexLit(_) | ExprKind::BitLit(_) => true,
        ExprKind::UnaryPos(operand) => is_hex_literal(operand),
        ExprKind::ScalarSubquery(query) => hex_literal_of(query).is_some(),
        _ => false,
    }
}

/// Whether a literal, see [`is_hex_literal`], is `b'1'`.
pub(super) fn is_bit_literal(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::BitLit(_) => true,
        ExprKind::UnaryPos(operand) => is_bit_literal(operand),
        ExprKind::ScalarSubquery(query) => hex_literal_of(query).is_some_and(is_bit_literal),
        _ => false,
    }
}

/// The literal of `SELECT 0x35`.
pub(super) fn hex_literal_of<'q, 'e>(query: &'q QueryBody<'e>) -> Option<&'q Expr<'e>> {
    let QueryBody::Select(stmt) = query else {
        return None;
    };
    match stmt.projection.as_slice() {
        [SelectProjectionItem::Expr { expr, .. }]
            if stmt.from.is_none()
                && stmt.where_clause.is_none()
                && stmt.having.is_none()
                && stmt.limit.is_none() =>
        {
            super::functions::is_number_literal(expr).then_some(expr)
        }
        _ => None,
    }
}

/// Whether a value is a string or the label of an `ENUM` or `SET`.
pub(super) fn is_string(value: &EvalValue<'_>) -> bool {
    matches!(
        value,
        EvalValue::Text(_)
            | EvalValue::Enum { .. }
            | EvalValue::Set { .. }
            | EvalValue::Bytes(_)
            | EvalValue::RawStringBytes(_)
    )
}

/// Whether a value is an integer, a `DECIMAL`, a `DOUBLE` or the like.
pub(super) fn is_plain_number(value: &EvalValue<'_>) -> bool {
    let mut kinds = Kinds::default();
    kinds.add(value);
    kinds.number
}

/// `0x35` where a number is expected is 53, unlike a stored binary string, which is the number
/// that its characters spell. A literal of more than 8 bytes is 0.
#[inline]
pub(super) fn literal_number<'a>(expr: &Expr<'_>, value: EvalValue<'a>) -> EvalValue<'a> {
    match value {
        EvalValue::Bytes(bytes) if is_hex_literal(expr) => {
            let number = super::bytes_to_u64_be(&bytes).unwrap_or(0);
            // `b'1'` is signed.
            match i64::try_from(number) {
                Ok(n) if is_bit_literal(expr) => EvalValue::Int(n.into()),
                _ => EvalValue::UInt(number),
            }
        }
        other => other,
    }
}

/// Whether MySQL reads what an expression gives as a number without a warning, also if it is a
/// string that only starts with one.
pub(super) fn is_read_quietly(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate {
            func: crate::ast::AggFunc::Min | crate::ast::AggFunc::Max,
            ..
        } => true,
        ExprKind::FuncCall { name, .. } => ["COALESCE", "IFNULL", "GREATEST", "LEAST", "ANY_VALUE"]
            .iter()
            .any(|quiet| name.eq_ignore_ascii_case(quiet)),
        ExprKind::ScalarSubquery(query) => match &**query {
            // Without a table MySQL puts what is selected in place of the subquery.
            QueryBody::Select(stmt) if stmt.from.is_none() => matches!(
                stmt.projection.as_slice(),
                [SelectProjectionItem::Expr { expr, .. }] if is_read_quietly(expr)
            ),
            _ => true,
        },
        _ => false,
    }
}

/// The value of an operand where a number is expected: see [`literal_number`], and a string that
/// is read without a warning.
pub(super) fn operand_number<'a>(expr: &Expr<'_>, value: EvalValue<'a>) -> EvalValue<'a> {
    match value {
        EvalValue::Text(text) if is_computed_time(expr) => number_of_time(&text),
        EvalValue::Text(text) if is_read_quietly(expr) => {
            EvalValue::Float(number_prefix(&text).value)
        }
        other => literal_number(expr, other),
    }
}

/// [`operand_number`] of the strings that it has a rule for.
pub(super) fn own_number<'a>(expr: &Expr<'_>, value: EvalValue<'a>) -> EvalValue<'a> {
    match value {
        EvalValue::Text(_) if is_own_number(expr) => operand_number(expr, value),
        value => value,
    }
}

/// Whether a string that an expression gives is a number to [`operand_number`], and not to
/// [`truncated`], which would report it.
pub(super) fn is_own_number(expr: &Expr<'_>) -> bool {
    is_read_quietly(expr) || is_computed_time(expr)
}

/// Whether an expression adds to a date or time. Of a string it gives a string, which as a number
/// is still the date or time.
fn is_computed_time(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::DateAddSub { .. } => true,
        ExprKind::FuncCall { name, .. } => ["ADDTIME", "SUBTIME"]
            .iter()
            .any(|time| name.eq_ignore_ascii_case(time)),
        ExprKind::ScalarSubquery(query) => match &**query {
            QueryBody::Select(stmt) => matches!(
                stmt.projection.as_slice(),
                [SelectProjectionItem::Expr { expr, .. }] if is_computed_time(expr)
            ),
            QueryBody::Union(_) => false,
        },
        _ => false,
    }
}

/// The number that the digits of a date or time spell, as the `DOUBLE` that a string becomes.
fn number_of_time(text: &str) -> EvalValue<'static> {
    let time = match parse_time_str(text) {
        Ok(time) if !text.contains('-') || text.starts_with('-') => EvalValue::Time(time),
        _ => match parse_moment(text) {
            Some(moment) if text.contains(':') => EvalValue::DateTime(moment.micros),
            Some(moment) => EvalValue::Date(moment.micros.div_euclid(MICROS_PER_DAY) as i32),
            None => return EvalValue::Float(number_prefix(text).value),
        },
    };
    double(&temporal_number(&time)).map_or(EvalValue::Null, EvalValue::Float)
}

/// A number that a string expression gives where a number is expected.
pub(super) fn number_of_string(value: EvalValue<'_>) -> EvalValue<'_> {
    let number = match &value {
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            double(&temporal_number(&value))
        }
        value => double(value),
    };
    number.map_or(value, EvalValue::Float)
}

/// The value of a chosen branch next to a date. Unlike a column or a function, `IF` and `CASE` are
/// `NULL` there if the value is no date.
pub(super) fn moment_or_null<'a>(
    value: EvalValue<'a>,
    is_date: bool,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<EvalValue<'a>, SqlError> {
    if is_no_moment(&value) {
        return Ok(EvalValue::Null);
    }
    if let Some(text) = text_next_to_temporal(&value)
        && compared_moment(&text).is_none()
    {
        let kind = if is_date { "date" } else { "datetime" };
        truncated(ctx, format!("Incorrect {kind} value: '{text}'"), span)?;
        return Ok(EvalValue::Null);
    }
    Ok(value)
}

/// [`operand_number`] if the operand is compared with a number.
pub(super) fn read_quietly(expr: &Expr<'_>, value: &mut EvalValue<'_>, other: &EvalValue<'_>) {
    if is_plain_number(other) {
        *value = own_number(expr, std::mem::replace(value, EvalValue::Null));
    }
}

/// A string read as `DOUBLE`, with MySQL's warning.
pub(super) fn double_of_text(text: &str, ctx: EvalCtx<'_>, span: Span) -> Result<f64, SqlError> {
    let prefix = number_prefix(text);
    if prefix.rest {
        truncated(
            ctx,
            format!("Truncated incorrect DOUBLE value: '{text}'"),
            span,
        )?;
    }
    Ok(prefix.value)
}

// ---------------------------------------------------------------------------
// Dates and times
// ---------------------------------------------------------------------------

/// A date and time read from a string or a number.
pub(super) struct Moment {
    pub micros: i64,
    /// Whether characters were left over.
    pub truncated: bool,
    /// Whether a time of day is written.
    pub has_time: bool,
}

/// What a date is read for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Its value.
    Value,
    /// Its place among other dates, which one with a zero month or day also has.
    Place,
}

fn moment(parts: [u32; 6], year_digits: usize, micros: u32, reading: Reading) -> Option<i64> {
    let [mut year, month, day, hour, minute, second] = parts;
    if year_digits == 2 && (year != 0 || month != 0 || day != 0) {
        year += if year < 70 { 2000 } else { 1900 };
    }
    if year > 9999 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if reading == Reading::Place && month <= 12 && day <= 31 {
        if year == 0 {
            return Some(i64::MIN);
        }
        if month == 0 || day == 0 {
            // Just before the first day of the month, or of the year.
            let first = ymd_to_days(year as i32, month.max(1) as u8, 1)?;
            return Some(i64::from(first) * MICROS_PER_DAY - 1);
        }
    }
    ymd_to_days(year as i32, month as u8, day as u8)?;
    let base = ymdhms_us_to_datetime(
        year as i32,
        month as u8,
        day as u8,
        hour as u8,
        minute as u8,
        second as u8,
        0,
    )?;
    base.checked_add(i64::from(micros))
}

/// Microseconds of the digits after the point, rounded.
fn fraction_micros(digits: &[u8]) -> u32 {
    let mut micros = 0;
    for i in 0..6 {
        micros = micros * 10 + digits.get(i).map_or(0, |d| u32::from(d - b'0'));
    }
    micros + u32::from(digits.get(6).is_some_and(|&d| d >= b'5'))
}

fn digits_at(bytes: &[u8], at: usize) -> usize {
    bytes.get(at..).map_or(0, |rest| {
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    })
}

fn number_at(bytes: &[u8], at: usize, len: usize) -> u32 {
    bytes[at..at + len]
        .iter()
        .fold(0u32, |n, d| n.saturating_mul(10) + u32::from(d - b'0'))
}

/// Reads a date, or a date and time, in MySQL's relaxed formats: any punctuation between the
/// parts, or none, and a two-digit year.
pub(super) fn parse_moment(raw: &str) -> Option<Moment> {
    read_moment(raw, Reading::Value)
}

/// [`parse_moment`] for a string that is compared with a date.
pub(super) fn compared_moment(raw: &str) -> Option<Moment> {
    read_moment(raw, Reading::Place)
}

fn read_moment(raw: &str, reading: Reading) -> Option<Moment> {
    let text = raw.trim_start().trim_end_matches(' ');
    let b = text.as_bytes();
    let mut parts = [0u32; 6];
    let mut at = digits_at(b, 0);
    let year_digits;
    let mut has_time = false;
    let mut micros = 0;
    if matches!(at, 5 | 6 | 8 | 12 | 14) && matches!(b.get(at), None | Some(b'.')) {
        // YYMMDD, YYYYMMDD, and either followed by hhmmss.
        year_digits = if at.is_multiple_of(8) || at == 14 {
            4
        } else {
            2
        };
        parts[0] = number_at(b, 0, year_digits);
        let mut from = year_digits;
        for part in parts.iter_mut().skip(1) {
            // `70101` is the first of October.
            let len = if at == 5 && from == 4 { 1 } else { 2 };
            if from + len > at {
                break;
            }
            *part = number_at(b, from, len);
            from += len;
        }
        has_time = at >= 12;
        if b.get(at) == Some(&b'.') && has_time {
            let len = digits_at(b, at + 1);
            micros = fraction_micros(&b[at + 1..at + 1 + len]);
            at += 1 + len;
        }
    } else {
        year_digits = at;
        if at == 0 || at > 4 {
            return None;
        }
        parts[0] = number_at(b, 0, at);
        for part in parts.iter_mut().take(3).skip(1) {
            if !b.get(at).is_some_and(u8::is_ascii_punctuation) {
                return None;
            }
            at += 1;
            let len = digits_at(b, at);
            if len == 0 || len > 2 {
                return None;
            }
            *part = number_at(b, at, len);
            at += len;
        }
        // The time follows a `T`, spaces or punctuation.
        let mut from = at;
        if matches!(b.get(from), Some(b'T')) {
            from += 1;
        } else {
            while b
                .get(from)
                .is_some_and(|c| c.is_ascii_whitespace() || c.is_ascii_punctuation())
            {
                from += 1;
            }
        }
        if from > at && digits_at(b, from) > 0 {
            for (i, part) in parts.iter_mut().skip(3).enumerate() {
                if i > 0 {
                    if !(b.get(from).is_some_and(u8::is_ascii_punctuation)
                        && digits_at(b, from + 1) > 0)
                    {
                        break;
                    }
                    from += 1;
                }
                let len = digits_at(b, from).min(2);
                *part = number_at(b, from, len);
                from += len;
                has_time = true;
                at = from;
                if i == 2 && b.get(at) == Some(&b'.') {
                    let len = digits_at(b, at + 1);
                    micros = fraction_micros(&b[at + 1..at + 1 + len]);
                    at += 1 + len;
                }
            }
        }
    }
    let mut value = moment(parts, year_digits, micros, reading)?;
    let mut rest = &b[at..];
    // A time zone, `+hh:mm`, gives the time in UTC, which is read on the session's clock.
    if has_time
        && rest.len() == 6
        && matches!(rest[0], b'+' | b'-')
        && rest[3] == b':'
        && digits_at(rest, 1) == 2
        && digits_at(rest, 4) == 2
    {
        let minutes = i64::from(number_at(rest, 1, 2) * 60 + number_at(rest, 4, 2));
        let offset = minutes * 60_000_000;
        value = value
            .checked_add(if rest[0] == b'+' { -offset } else { offset })?
            .checked_add(crate::stmt_env::tz_offset_us())?;
        rest = &[];
    }
    // A single trailing delimiter is accepted.
    let truncated =
        !(rest.is_empty() || !has_time && rest.len() == 1 && rest[0].is_ascii_punctuation());
    Some(Moment {
        micros: value,
        truncated,
        has_time,
    })
}

/// A number as a date (`YYYYMMDD`, `YYMMDD`) or a date and time (`YYYYMMDDhhmmss`). `None` if it
/// is neither.
pub(super) fn moment_of_number(n: i128, micros: u32) -> Option<i64> {
    read_moment_number(n, micros, Reading::Value)
}

fn read_moment_number(n: i128, micros: u32, reading: Reading) -> Option<i64> {
    let n = u64::try_from(n).ok()?;
    let (date, time, long) = match n {
        101..=991_231 => (n, 0, false),
        10_000_101..=99_991_231 => (n, 0, true),
        101_000_000..=991_231_235_959 => (n / 1_000_000, n % 1_000_000, false),
        10_000_101_000_000..=99_991_231_235_959 => (n / 1_000_000, n % 1_000_000, true),
        _ => return None,
    };
    let parts = [
        date / 10_000,
        date / 100 % 100,
        date % 100,
        time / 10_000,
        time / 100 % 100,
        time % 100,
    ]
    .map(|v| v as u32);
    moment(parts, if long { 4 } else { 2 }, micros, reading)
}

/// A number as a `TIME`: `hhmmss`, or the time of a date and time.
pub(super) fn time_of_number(value: f64) -> Option<i64> {
    let magnitude = value.abs();
    if magnitude >= 1e10 {
        let micros = moment_of_number(magnitude as i128, 0)?;
        return Some(micros.rem_euclid(MICROS_PER_DAY));
    }
    let whole = magnitude.trunc() as i64;
    let (hours, minutes, seconds) = (whole / 10_000, whole / 100 % 100, whole % 100);
    if hours > 838 || minutes > 59 || seconds > 59 {
        return None;
    }
    let micros = (hours * 3600 + minutes * 60 + seconds) * 1_000_000
        + ((magnitude.fract() * 1e6).round() as i64);
    Some(if value < 0.0 { -micros } else { micros })
}

/// The start of this day. A `TIME` next to a date is that time of today.
pub(super) fn today(ctx: EvalCtx<'_>) -> i64 {
    ctx.now_utc_us - ctx.now_utc_us.rem_euclid(MICROS_PER_DAY)
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

/// The value as an integer, if its type is one.
fn exact_integer(value: &EvalValue<'_>) -> Option<i128> {
    Some(match value {
        EvalValue::Int(n) => *n,
        EvalValue::UInt(u) => i128::from(*u),
        EvalValue::Bool(b) => i128::from(*b),
        EvalValue::Year(y) => i128::from(*y),
        EvalValue::Bit { value, .. } => i128::from(*value),
        EvalValue::Enum { idx, .. } => i128::from(*idx),
        EvalValue::Set { bits, .. } => i128::from(*bits),
        _ => return None,
    })
}

pub(super) fn double(value: &EvalValue<'_>) -> Option<f64> {
    Some(match value {
        EvalValue::Float(f) => *f,
        EvalValue::Float32(f) => f64::from(*f),
        EvalValue::Decimal(d) => d.to_f64(),
        other => exact_integer(other)? as f64,
    })
}

fn total(a: f64, b: f64) -> Ordering {
    normalize_f64(a).total_cmp(&normalize_f64(b))
}

/// Two numbers of any types.
pub(super) fn numbers(a: &EvalValue<'_>, b: &EvalValue<'_>) -> Option<Ordering> {
    match (exact_integer(a), exact_integer(b)) {
        (Some(x), Some(y)) => return Some(x.cmp(&y)),
        (Some(x), None) => {
            if let EvalValue::Decimal(d) = b {
                return Some(DecimalVal::from_i128(x).cmp_numeric(*d));
            }
            if let EvalValue::Float(f) = b
                && let Ok(u) = u64::try_from(x)
            {
                return Some(compare_u64_f64(u, *f));
            }
        }
        (None, Some(_)) => return numbers(b, a).map(Ordering::reverse),
        (None, None) => {
            if let (EvalValue::Decimal(x), EvalValue::Decimal(y)) = (a, b) {
                return Some(x.cmp_numeric(*y));
            }
        }
    }
    Some(total(double(a)?, double(b)?))
}

/// A number against a string. Whole and exact values are compared without rounding, as MySQL
/// compares a column with a constant; everything else as `DOUBLE`.
fn number_text(
    number: &EvalValue<'_>,
    text: &str,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<Ordering>, SqlError> {
    let prefix = number_prefix(text);
    let decimal = matches!(number, EvalValue::Decimal(_));
    if prefix.rest || decimal && prefix.digits.is_empty() {
        let kind = if decimal { "DECIMAL" } else { "DOUBLE" };
        truncated(
            ctx,
            format!("Truncated incorrect {kind} value: '{text}'"),
            span,
        )?;
    }
    if let EvalValue::Decimal(d) = number {
        if let Some(other) = prefix.decimal() {
            return Ok(Some(d.cmp_numeric(other)));
        }
    } else if let Some(n) = exact_integer(number)
        && let Some(other) = prefix.integer()
    {
        return Ok(Some(n.cmp(&other)));
    }
    Ok(double(number).map(|n| total(n, prefix.value)))
}

/// A `YEAR` against a number: a one or two digit number stands for a year of this or the last
/// century.
/// The year that a constant stands for: two digits name a year of 1970 to 2069.
fn full_year(n: f64) -> f64 {
    let n = n.round();
    if (1.0..70.0).contains(&n) {
        n + 2000.0
    } else if (70.0..100.0).contains(&n) {
        n + 1900.0
    } else {
        n
    }
}

/// The string a value is next to a date or time.
pub(super) fn text_next_to_temporal<'v>(value: &'v EvalValue<'_>) -> Option<Cow<'v, str>> {
    match value {
        EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => {
            Some(Cow::Borrowed(label.as_ref()))
        }
        EvalValue::Bytes(b) => Some(String::from_utf8_lossy(b)),
        other => string_of(other),
    }
}

/// The place among dates of what a number stands for.
fn moment_at(number: &EvalValue<'_>) -> Option<i64> {
    moment_from(number, Reading::Place)
}

/// The date that a number stands for.
/// The place among dates of a number that is a date, also with a zero month or day.
pub(super) fn place_of_number(number: &EvalValue<'_>) -> Option<i64> {
    moment_at(number)
}

pub(super) fn exact_moment(number: &EvalValue<'_>) -> Option<i64> {
    moment_from(number, Reading::Value)
}

fn moment_from(number: &EvalValue<'_>, reading: Reading) -> Option<i64> {
    let n = double(number)?;
    let whole = match number {
        EvalValue::Decimal(d) => d.to_i128_truncated(),
        EvalValue::Float(_) | EvalValue::Float32(_) => n.trunc() as i128,
        v => exact_integer(v).unwrap_or(0),
    };
    let fraction = match number {
        // Next to fourteen digits a `DOUBLE` has room for two or three more.
        EvalValue::Decimal(d) if n > 0.0 => d
            .to_string()
            .split_once('.')
            .map_or(0, |(_, digits)| fraction_micros(digits.as_bytes())),
        _ if n > 0.0 => (n.fract() * 1e6).round() as u32,
        _ => 0,
    };
    read_moment_number(whole, fraction.min(999_999), reading)
}

/// Whether a value next to a date or time column can have more digits after the point than the
/// column.
pub(super) fn has_digits_to_round(column: ColumnType, value: &EvalValue<'_>) -> bool {
    let is_time = column == ColumnType::Time;
    let is_date = matches!(
        column,
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
    );
    match value {
        EvalValue::Text(text) => is_time && text.contains('.'),
        // Next to a `TIME` column a constant date is its time of day.
        EvalValue::Date(_) | EvalValue::DateTime(_) => is_time,
        EvalValue::Decimal(_) | EvalValue::Float(_) | EvalValue::Float32(_) => {
            (is_time || is_date) && double(value).is_some_and(|n| n.fract() != 0.0)
        }
        _ => false,
    }
}

/// The value of a date or time column with `fsp` digits after the point that a number or string
/// stands for. `None` if that is none.
pub(super) fn rounded(
    column: ColumnType,
    fsp: u8,
    value: &EvalValue<'_>,
) -> Option<EvalValue<'static>> {
    use super::functions::datetime::round_to;
    if column == ColumnType::Time {
        let micros = match value {
            EvalValue::Date(_) => 0,
            EvalValue::DateTime(micros) => micros.rem_euclid(MICROS_PER_DAY),
            value => match string_of(value) {
                Some(text) => time_of_text(&text)?,
                None => time_of_number(double(value)?)?,
            },
        };
        return Some(EvalValue::Time(round_to(micros, fsp)));
    }
    let number = double(value)?;
    // Eight digits or less are a date without a time. Next to a `TIMESTAMP` they stay a number, which
    // is before all dates.
    if number < 1e8 {
        if column == ColumnType::Timestamp {
            return Some(EvalValue::Int(0));
        }
        return exact_moment(&EvalValue::Int(number as i128)).map(EvalValue::DateTime);
    }
    let micros = exact_moment(value)?;
    Some(EvalValue::DateTime(match column {
        ColumnType::Date => {
            let micros = round_to(micros, 0);
            micros - micros.rem_euclid(MICROS_PER_DAY)
        }
        _ => round_to(micros, fsp),
    }))
}

/// Whether a value is a number that is no date. `0` is the zero date, which is before every date.
pub(super) fn is_no_moment(value: &EvalValue<'_>) -> bool {
    is_plain_number(value) && double(value) != Some(0.0) && moment_at(value).is_none()
}

/// Whether a statement that writes rows in strict mode refuses a number that is compared with a
/// date column: it is no date, or a date with a fraction. A `TIMESTAMP` also refuses a zero month
/// or day.
pub(super) fn is_wrong_for_column(value: &EvalValue<'_>, is_timestamp: bool) -> bool {
    let Some(number) = double(value).filter(|n| is_plain_number(value) && *n != 0.0) else {
        return false;
    };
    let reading = match is_timestamp {
        true => Reading::Value,
        false => Reading::Place,
    };
    moment_from(value, reading).is_none() || number < 101_000_000.0 && number.fract() != 0.0
}

/// The whole part of a number that is a date without a time of day and has a fraction, which is
/// no date.
pub(super) fn whole_of_date_with_fraction(value: &EvalValue<'_>) -> Option<EvalValue<'static>> {
    let number = double(value).filter(|_| is_plain_number(value))?;
    ((101.0..101_000_000.0).contains(&number) && number.fract() != 0.0)
        .then(|| EvalValue::Int(number.trunc() as i128))
}

/// Whether a number has more digits than a date without a time of day.
pub(super) fn has_time_of_day(value: &EvalValue<'_>) -> bool {
    is_plain_number(value) && double(value).is_some_and(|number| number >= 1e8)
}

/// Whether a value that is no date, not even one with a zero month or day, has no place among
/// dates. A 0 is before all of them.
pub(super) fn is_nowhere_among_dates(value: &EvalValue<'_>) -> bool {
    if stored_moment(value).is_some() || is_plain_number(value) && double(value) == Some(0.0) {
        return false;
    }
    match text_next_to_temporal(value) {
        Some(text) => compared_moment(&text).is_none(),
        None => moment_at(value).is_none(),
    }
}

/// Next to an integer column MySQL reads a whole `DOUBLE` that is written in the statement as an
/// integer, so that it equals only one, also beyond 2^53. Parameters have been read already.
pub(super) fn whole_beside_integer(
    expr: &Expr<'_>,
    constant: &mut EvalValue<'_>,
    column: &EvalValue<'_>,
) {
    if let EvalValue::Float(f) = constant
        && f.fract() == 0.0
        && matches!(column, EvalValue::Int(_) | EvalValue::UInt(_))
        && !matches!(expr.kind, ExprKind::Placeholder(_))
    {
        *constant = EvalValue::Int(*f as i128);
    }
}

/// The place of what is no date, before all dates.
pub(super) const NO_MOMENT: i64 = i64::MIN;

/// Whether a place among dates is that of a date itself, and not that of one with a zero month or
/// day.
pub(super) fn is_moment(place: i64) -> bool {
    place != NO_MOMENT && place.rem_euclid(MICROS_PER_DAY) != MICROS_PER_DAY - 1
}

/// Where a value stands among dates that it is compared with, in microseconds. A `DATE` has no
/// time.
pub(super) fn place_among_dates(
    value: &EvalValue<'_>,
    is_date: bool,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<i64, SqlError> {
    let (place, is_whole) = match value {
        EvalValue::Date(days) => return Ok(i64::from(*days) * MICROS_PER_DAY),
        EvalValue::DateTime(micros) => (Some(*micros), true),
        EvalValue::Time(time) => (Some(today(ctx) + time), true),
        value => match text_next_to_temporal(value) {
            Some(text) => match compared_moment(&text) {
                Some(moment) => (Some(moment.micros), !moment.truncated),
                None => (None, false),
            },
            None if double(value) == Some(0.0) => (None, true),
            None => {
                let place = moment_at(value);
                (place, place.is_some())
            }
        },
    };
    if !is_whole {
        let kind = if is_date { "date" } else { "datetime" };
        let text = super::eval_value_to_string(value);
        truncated(ctx, format!("Incorrect {kind} value: '{text}'"), span)?;
    }
    Ok(match place {
        Some(place) if is_date && is_moment(place) => {
            place.div_euclid(MICROS_PER_DAY) * MICROS_PER_DAY
        }
        place => place.unwrap_or(NO_MOMENT),
    })
}

/// A string that is compared with a `DATE` becomes a date without a time.
pub(super) fn cut_time(
    value: &mut EvalValue<'_>,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<(), SqlError> {
    let place = match &*value {
        EvalValue::DateTime(micros) => *micros,
        value => match text_next_to_temporal(value) {
            Some(text) if compared_moment(&text).is_some() => {
                place_among_dates(value, true, ctx, span)?
            }
            _ => return Ok(()),
        },
    };
    if is_moment(place) {
        *value = EvalValue::Date(place.div_euclid(MICROS_PER_DAY) as i32);
    }
    Ok(())
}

/// A date or date and time against a string or a number. What is no date sorts before all dates.
fn moment_other(
    micros: i64,
    date: bool,
    other: &EvalValue<'_>,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<Ordering>, SqlError> {
    let kind = if date { "date" } else { "datetime" };
    if let Some(text) = text_next_to_temporal(other) {
        let parsed = compared_moment(&text);
        if parsed.as_ref().is_none_or(|m| m.truncated) {
            truncated(ctx, format!("Incorrect {kind} value: '{text}'"), span)?;
        }
        return Ok(Some(
            parsed.map_or(Ordering::Greater, |m| micros.cmp(&m.micros)),
        ));
    }
    if let EvalValue::Time(time) = other {
        return Ok(Some(micros.cmp(&(today(ctx) + *time))));
    }
    if double(other).is_none() {
        return Ok(None);
    }
    // A number that is no date is only reported where it is a constant.
    Ok(Some(match moment_at(other) {
        Some(moment) => micros.cmp(&moment),
        None => Ordering::Greater,
    }))
}

fn time_other(
    time: i64,
    other: &EvalValue<'_>,
    collation: Collation,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<Ordering>, SqlError> {
    if let Some(text) = text_next_to_temporal(other) {
        if let Some(parsed) = time_of_text(&text) {
            return Ok(Some(time.cmp(&parsed)));
        }
        truncated(ctx, format!("Incorrect time value: '{text}'"), span)?;
        return Ok(Some(collation.cmp_str(&format_time(time), &text)));
    }
    // Next to a number a `TIME` is the number that its digits spell.
    Ok(double(other).and_then(|n| {
        // A number that spells a date and a time stands for its time of day.
        let n = if n >= 1e10 { n % 1e6 } else { n };
        let own = double(&temporal_number(&EvalValue::Time(time)))?;
        Some(total(own, n))
    }))
}

/// The time that a string next to a `TIME` stands for. `None` if MySQL does not read all of it,
/// which leaves the comparison to the texts.
pub(super) fn time_of_text(text: &str) -> Option<i64> {
    crate::temporal::parse_time(text)
        .filter(|time| !time.truncated)
        .map(|time| time.micros)
}

/// A parameter next to a `TIME` column is read as `CAST` reads it, as far as it goes.
pub(super) fn time_parameter(value: &mut EvalValue<'_>) {
    if let EvalValue::Text(text) = value
        && let Some(time) = crate::temporal::parse_time(text)
    {
        *value = EvalValue::Time(time.micros);
    }
}

/// The order of `l` against `r` when `l` decides how they compare.
fn ordered(
    l: &EvalValue<'_>,
    r: &EvalValue<'_>,
    collation: Collation,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<Ordering>, SqlError> {
    Ok(match l {
        EvalValue::Date(days) => {
            moment_other(i64::from(*days) * MICROS_PER_DAY, true, r, ctx, span)?
        }
        EvalValue::DateTime(micros) => moment_other(*micros, false, r, ctx, span)?,
        EvalValue::Time(time) => time_other(*time, r, collation, ctx, span)?,
        EvalValue::Year(year) => match numeric_text(r) {
            Some(text) => Some(total(f64::from(*year), double_of_text(&text, ctx, span)?)),
            None => double(r).map(|n| total(f64::from(*year), n)),
        },
        _ => None,
    })
}

/// A binary string next to an `ENUM` or `SET` compares with its label.
fn label_order(bytes: &EvalValue<'_>, other: &EvalValue<'_>) -> Option<Ordering> {
    match (bytes, other) {
        (
            EvalValue::Bytes(bytes) | EvalValue::RawStringBytes(bytes),
            EvalValue::Enum { label, .. } | EvalValue::Set { label, .. },
        ) => Some(bytes.as_ref().cmp(label.as_bytes())),
        _ => None,
    }
}

/// A date next to a `YEAR` compares with `YYYY-00-00`, the day before the first of that year.
fn year_order(date: &EvalValue<'_>, year: &EvalValue<'_>) -> Option<Ordering> {
    let (own, EvalValue::Year(year)) = (year_of_date(date)?, year) else {
        return None;
    };
    Some(match *year == 0 || own >= i32::from(*year) {
        true => Ordering::Greater,
        false => Ordering::Less,
    })
}

/// The year of a date or of a date and time.
fn year_of_date(value: &EvalValue<'_>) -> Option<i32> {
    let days = match value {
        EvalValue::Date(days) => *days,
        EvalValue::DateTime(micros) => micros.div_euclid(MICROS_PER_DAY) as i32,
        _ => return None,
    };
    Some(days_to_ymd(days).0)
}

/// How values of different types compare. `None` if MySQL has no rule for the pair.
pub(super) fn mixed_order(
    l: &EvalValue<'_>,
    r: &EvalValue<'_>,
    collation: Collation,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<Ordering>, SqlError> {
    if let Some(order) = year_order(l, r) {
        return Ok(Some(order));
    }
    if let Some(order) = year_order(r, l) {
        return Ok(Some(order.reverse()));
    }
    if let Some(order) = ordered(l, r, collation, ctx, span)? {
        return Ok(Some(order));
    }
    if let Some(order) = ordered(r, l, collation, ctx, span)? {
        return Ok(Some(order.reverse()));
    }
    // An `ENUM` next to a `SET` compares by their labels.
    if let (EvalValue::Enum { label: a, .. }, EvalValue::Set { label: b, .. })
    | (EvalValue::Set { label: a, .. }, EvalValue::Enum { label: b, .. }) = (l, r)
    {
        return Ok(Some(collation.cmp_str(a, b)));
    }
    if let Some(order) = label_order(l, r) {
        return Ok(Some(order));
    }
    if let Some(order) = label_order(r, l) {
        return Ok(Some(order.reverse()));
    }
    if let (Some(a), Some(b)) = (numeric_text(l), numeric_text(r)) {
        return Ok(Some(collation.cmp_str(&a, &b)));
    }
    if let Some(text) = numeric_text(r) {
        return number_text(l, &text, ctx, span);
    }
    if let Some(text) = numeric_text(l) {
        return Ok(number_text(r, &text, ctx, span)?.map(Ordering::reverse));
    }
    Ok(numbers(l, r))
}

/// A value in numeric context: a string and the index of an `ENUM` or `SET` are a `DOUBLE`, a date
/// or time is the number that its digits spell. Other values are returned as they are.
#[inline]
pub(super) fn numeric_operand<'a>(
    value: EvalValue<'a>,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<EvalValue<'a>, SqlError> {
    Ok(match value {
        EvalValue::Text(_)
        | EvalValue::Json(_)
        | EvalValue::RawStringBytes(_)
        | EvalValue::Bytes(_) => {
            let text = numeric_text(&value).unwrap_or_default();
            EvalValue::Float(double_of_text(&text, ctx, span)?)
        }
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => temporal_number(&value),
        EvalValue::Enum { idx, .. } => EvalValue::Float(idx.into()),
        EvalValue::Set { bits, .. } => EvalValue::Float(bits as f64),
        other => other,
    })
}

/// `2024-01-02 03:04:05` as the number `20240102030405`, with its fraction.
pub(super) fn temporal_number(value: &EvalValue<'_>) -> EvalValue<'static> {
    let text = match value {
        // The zero date.
        EvalValue::DateTime(NO_MOMENT) => return EvalValue::Int(0),
        EvalValue::Date(days) => format_date(*days),
        EvalValue::DateTime(micros) => format_datetime(*micros),
        EvalValue::Time(micros) => format_time(*micros),
        _ => return EvalValue::Null,
    };
    let digits: String = text
        .char_indices()
        .filter(|&(at, c)| c.is_ascii_digit() || c == '.' || c == '-' && at == 0)
        .map(|(_, c)| c)
        .collect();
    match digits.parse::<i128>() {
        Ok(n) => EvalValue::Int(n),
        Err(_) => DecimalVal::parse_str(&digits).map_or(EvalValue::Null, EvalValue::Decimal),
    }
}

/// The value that a column for dates or times is to store: a `TIME` is that time of today, and a date
/// is midnight. As in MySQL, losing a time of day, or the date of a string, gives a note.
pub(super) fn for_time_column<'a>(
    value: EvalValue<'a>,
    col: &ColumnDef,
    row: usize,
    strict: bool,
) -> EvalValue<'a> {
    const SECOND: i64 = 1_000_000;
    // The seconds are rounded first, so the last half second of a day is the next day.
    let has_time = |us: i64| (us + SECOND / 2).rem_euclid(MICROS_PER_DAY) >= SECOND;
    let relevant = match (&value, col.col_type) {
        // A year is read from the digits.
        (EvalValue::Time(_), ColumnType::Year) => {
            return time_for_number_column(value, ColumnType::BigInt);
        }
        (EvalValue::Text(text), ColumnType::Date) => text.len() > 10,
        // Only a longer text can be a date with a time. Leading spaces do not count.
        (EvalValue::Text(text), ColumnType::Time) => text.trim_start().len() > 10,
        (EvalValue::Int(n), ColumnType::Date) => *n > 99_999_999,
        (EvalValue::UInt(n), ColumnType::Date) => *n > 99_999_999,
        (EvalValue::Decimal(_) | EvalValue::Float(_), ColumnType::Date) => true,
        (EvalValue::Time(_), ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp)
        | (EvalValue::DateTime(_), ColumnType::Date)
        | (EvalValue::Date(_), ColumnType::Time) => true,
        _ => false,
    };
    if !relevant {
        return value;
    }
    let lost = |text: String| {
        if crate::stmt_env::get().stored_expression {
            return;
        }
        let (code, message) = if strict {
            (
                1292,
                format!(
                    "Incorrect {} value: '{text}' for column '{}' at row {row}",
                    if col.col_type == ColumnType::Time {
                        "time"
                    } else {
                        "date"
                    },
                    col.name
                ),
            )
        } else {
            (
                1265,
                format!("Data truncated for column '{}' at row {row}", col.name),
            )
        };
        crate::stmt_env::note(code, message);
    };
    match value {
        EvalValue::Date(_) => EvalValue::Time(0),
        EvalValue::Time(time) => {
            let now = crate::stmt_env::get().now_us;
            if col.col_type == ColumnType::Date {
                lost(format_time(time / SECOND * SECOND));
            }
            EvalValue::DateTime(now - now.rem_euclid(MICROS_PER_DAY) + time)
        }
        other => {
            // A date with a fraction is left for the column to refuse.
            let whole = whole_of_date_with_fraction(&other).is_none();
            let Some(us) = stored_moment(&other).filter(|_| whole) else {
                return other;
            };
            if col.col_type == ColumnType::Time || has_time(us) {
                lost(match &other {
                    EvalValue::Text(text) => text.to_string(),
                    EvalValue::Int(n) => n.to_string(),
                    EvalValue::UInt(n) => n.to_string(),
                    EvalValue::Decimal(n) => n.to_string(),
                    EvalValue::Float(n) => crate::types::format_f64(*n),
                    _ => format_datetime(us.div_euclid(SECOND) * SECOND),
                });
            }
            if col.col_type == ColumnType::Time {
                EvalValue::Time(us.rem_euclid(MICROS_PER_DAY))
            } else {
                EvalValue::Date((us + SECOND / 2).div_euclid(MICROS_PER_DAY) as i32)
            }
        }
    }
}

/// A time as the number that a column of type `col` stores for it. A column for whole numbers takes
/// the nearest second, so `23:59:59.6` on the last day of a year is the next year.
pub(crate) fn time_for_number_column<'a>(value: EvalValue<'a>, col: ColumnType) -> EvalValue<'a> {
    const SECOND: i64 = 1_000_000;
    let whole = match col {
        ColumnType::Float | ColumnType::Double | ColumnType::Decimal { .. } => false,
        ColumnType::TinyInt
        | ColumnType::TinyIntUnsigned
        | ColumnType::SmallInt
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumInt
        | ColumnType::MediumIntUnsigned
        | ColumnType::Int
        | ColumnType::IntUnsigned
        | ColumnType::BigInt
        | ColumnType::BigIntUnsigned => true,
        _ => return value,
    };
    let rounded = |us: i64| {
        let up = (us.abs() + SECOND / 2) / SECOND * SECOND;
        if us < 0 { -up } else { up }
    };
    match value {
        EvalValue::DateTime(us) if whole => temporal_number(&EvalValue::DateTime(
            us.saturating_add(SECOND / 2).div_euclid(SECOND) * SECOND,
        )),
        EvalValue::Time(us) if whole => temporal_number(&EvalValue::Time(rounded(us))),
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => temporal_number(&value),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Constants next to a column
// ---------------------------------------------------------------------------

fn is_number(value: &EvalValue<'_>) -> bool {
    double(value).is_some()
}

/// What a constant is for a column of another type.
pub(super) enum ForColumn {
    /// The constant is compared as it is.
    Same,
    /// Comparing the column with this value gives the same result.
    As(EvalValue<'static>),
    /// No value of the column's type stands for the constant, so the rows must be compared.
    Rows,
}

/// Converts a constant that is compared with a column of type `col`, so that an index or a typed
/// comparison can use it. A string that was read only in part is not used by a statement that
/// writes rows in strict mode, which must fail on it.
pub(super) fn for_column(col: ColumnType, value: &EvalValue<'_>, strict: bool) -> ForColumn {
    // A hex constant next to these is a number or a label, which only the comparison knows.
    if matches!(col, ColumnType::Enum | ColumnType::Set | ColumnType::Bit(_))
        && matches!(value, EvalValue::Bytes(_))
    {
        return ForColumn::Rows;
    }
    // An index orders binary strings byte by byte, not as the numbers they spell.
    if matches!(
        col,
        ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob
    ) && is_number(value)
        && !matches!(value, EvalValue::Bytes(_))
    {
        return ForColumn::Rows;
    }
    let (constant, complete) = converted(col, value);
    match constant {
        Some(constant) if complete || !strict => ForColumn::As(constant),
        None if complete => ForColumn::Same,
        _ => ForColumn::Rows,
    }
}

/// Whether an item of a list is a string or number that a date or time column of type `col` reads
/// as a value of its own.
pub(super) fn is_literal_of(col: ColumnType, item: &Expr<'_>) -> bool {
    let value = match &item.kind {
        ExprKind::StrLit(text) => EvalValue::Text(Cow::Borrowed(text)),
        // Next to a `TIME` a hexadecimal literal is the string of its bytes.
        ExprKind::HexLit(bytes) | ExprKind::BitLit(bytes) if col == ColumnType::Time => {
            EvalValue::Text(Cow::Owned(String::from_utf8_lossy(bytes).into_owned()))
        }
        ExprKind::IntLit(number) => EvalValue::Int(*number),
        ExprKind::BoolLit(truth) => EvalValue::Int(i128::from(*truth)),
        ExprKind::DecLit(number) => EvalValue::Text(Cow::Borrowed(number)),
        // A negative number is a time but no date.
        ExprKind::UnaryNeg(_) => return col == ColumnType::Time,
        _ => return false,
    };
    let is_date = matches!(
        col,
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
    );
    match (&item.kind, value) {
        (ExprKind::DecLit(_), EvalValue::Text(digits)) if is_date => {
            digits.parse().is_ok_and(is_date_number)
        }
        (ExprKind::IntLit(_) | ExprKind::BoolLit(_), value) if is_date => {
            double(&value).is_some_and(is_date_number)
        }
        (ExprKind::DecLit(_), EvalValue::Text(digits)) => {
            let whole = digits.split('.').next().unwrap_or_default();
            whole
                .parse()
                .is_ok_and(|whole| converted(col, &EvalValue::Int(whole)).1)
        }
        (_, value) => converted(col, &value).1,
    }
}

/// Whether a number is a date to MySQL, also one with a zero month or day.
fn is_date_number(number: f64) -> bool {
    let number = number.trunc();
    // Between `YYMMDD` and `YYYYMMDD` it is a date of a year before 1000.
    if (991_232.0..10_000_101.0).contains(&number) {
        return number % 10_000.0 < 1300.0 && number % 100.0 < 32.0;
    }
    number == 0.0 || number > 0.0 && moment_at(&EvalValue::Float(number)).is_some()
}

/// The value that stands for a constant next to a column, and whether all of it was read. `None`
/// and complete means that no conversion applies.
fn converted(col: ColumnType, value: &EvalValue<'_>) -> (Option<EvalValue<'static>>, bool) {
    let text = string_of(value);
    let none = (None, true);
    // Next to a number column a date or time is the number that its digits spell.
    let is_temporal = matches!(
        value,
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_)
    );
    let is_numeric = col.is_integer()
        || matches!(
            col,
            ColumnType::Float | ColumnType::Double | ColumnType::Decimal { .. }
        );
    if is_temporal && is_numeric {
        let number = match temporal_number(value) {
            EvalValue::Decimal(number) if col.is_integer() => EvalValue::Float(number.to_f64()),
            number => number.into_owned(),
        };
        return (Some(number), true);
    }
    match col {
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
            if let Some(text) = text {
                return match parse_moment(&text) {
                    Some(m) => (Some(EvalValue::DateTime(m.micros)), !m.truncated),
                    None => (None, false),
                };
            }
            if !is_plain_number(value) || double(value) == Some(0.0) {
                return none;
            }
            match exact_moment(value) {
                // As a `DATE` it has no time.
                Some(micros) if col == ColumnType::Date => {
                    let day = micros.div_euclid(MICROS_PER_DAY) * MICROS_PER_DAY;
                    (Some(EvalValue::DateTime(day)), true)
                }
                Some(micros) => (Some(EvalValue::DateTime(micros)), true),
                None => (None, false),
            }
        }
        ColumnType::Time => {
            if let Some(text) = text {
                return match time_of_text(&text) {
                    Some(time) => (Some(EvalValue::Time(time)), true),
                    None => (None, false),
                };
            }
            match value {
                EvalValue::Int(n) => match time_of_number(*n as f64) {
                    Some(time) => (Some(EvalValue::Time(time)), true),
                    // No time is that number, so the rows are compared.
                    None => (None, false),
                },
                _ => none,
            }
        }
        ColumnType::Year => {
            // A date is its year, a time that of today.
            let moment = match value {
                EvalValue::Time(_) => Some(EvalValue::DateTime(crate::stmt_env::get().now_us)),
                _ => None,
            };
            if let Some(year) = year_of_date(moment.as_ref().unwrap_or(value)) {
                return (Some(EvalValue::Year(year as u16)), true);
            }
            let (n, complete) = match &text {
                Some(text) => {
                    let prefix = number_prefix(text);
                    let n = prefix.value.round();
                    let short = !prefix.rest && !prefix.digits.is_empty() && text.trim().len() < 4;
                    (if n == 0.0 && short { 2000.0 } else { n }, !prefix.rest)
                }
                None => match double(value).or_else(|| match value {
                    EvalValue::Bytes(b) => super::bytes_to_u64_be(b).map(|n| n as f64),
                    _ => None,
                }) {
                    // MySQL stores a `DOUBLE` without its fraction, and rounds a `DECIMAL`.
                    Some(n) if matches!(value, EvalValue::Float(_)) => (n.trunc(), true),
                    Some(n) => (n.round(), true),
                    None => return none,
                },
            };
            let n = full_year(n);
            (Some(EvalValue::Int(n as i128)), complete)
        }
        ColumnType::Decimal { .. } => match text {
            Some(text) => {
                let prefix = number_prefix(&text);
                let complete = !prefix.rest && !prefix.digits.is_empty();
                (prefix.decimal().map(EvalValue::Decimal), complete)
            }
            None => none,
        },
        ColumnType::Float | ColumnType::Double => match text {
            Some(text) => {
                let prefix = number_prefix(&text);
                (Some(EvalValue::Float(prefix.value)), !prefix.rest)
            }
            None => none,
        },
        col if col.is_integer() => match text {
            Some(text) => {
                let prefix = number_prefix(&text);
                let n = match prefix.integer() {
                    Some(n) => EvalValue::Int(n),
                    None => EvalValue::Float(prefix.value),
                };
                (Some(n), !prefix.rest)
            }
            None => none,
        },
        _ => none,
    }
}

/// For an integer column a bound with a fraction becomes the next integer, and an equality with
/// one matches nothing (`NULL`).
pub(super) fn integer_bound(
    col: ColumnType,
    op: BinaryOp,
    value: EvalValue<'_>,
    strict: bool,
) -> (BinaryOp, EvalValue<'_>) {
    if !col.is_integer() {
        return (op, value);
    }
    let number = match for_column(col, &value, strict) {
        ForColumn::As(EvalValue::Float(f)) => f,
        ForColumn::Same => match &value {
            EvalValue::Float(f) => *f,
            EvalValue::Decimal(d) => d.to_f64(),
            _ => return (op, value),
        },
        _ => return (op, value),
    };
    // A `DOUBLE` stands for one integer, also beyond 2^53.
    if number.fract() == 0.0 {
        return match value {
            EvalValue::Float(f) => (op, EvalValue::Int(f as i128)),
            value => (op, value),
        };
    }
    match op {
        BinaryOp::Eq => (op, EvalValue::Null),
        BinaryOp::Gt | BinaryOp::GtEq => (BinaryOp::GtEq, EvalValue::Int(number.ceil() as i128)),
        BinaryOp::Lt | BinaryOp::LtEq => (BinaryOp::LtEq, EvalValue::Int(number.floor() as i128)),
        _ => (op, value),
    }
}

/// The error MySQL gives for a string constant that is no date next to a date.
pub(super) fn invalid_temporal(
    temporal: &EvalValue<'_>,
    constant: &EvalValue<'_>,
    span: Span,
) -> Result<(), SqlError> {
    let kind = match temporal {
        EvalValue::Date(_) => "DATE",
        EvalValue::DateTime(_) => "DATETIME",
        _ => return Ok(()),
    };
    match numeric_text(constant) {
        Some(text) if compared_moment(&text).is_none() => Err(SqlError::new(
            ErrorCategory::TypeError,
            1525,
            "HY000",
            format!("Incorrect {kind} value: '{text}'"),
            Some(span),
        )),
        _ => Ok(()),
    }
}

/// What the operands of a `BETWEEN` are compared as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BetweenAs {
    Numbers,
    Moments,
    Strings,
}

/// The kinds of values among the operands of a `BETWEEN`.
#[derive(Clone, Copy, Default)]
pub(super) struct Kinds {
    number: bool,
    date: bool,
    time: bool,
    string: bool,
}

impl Kinds {
    pub(super) fn add(&mut self, value: &EvalValue<'_>) {
        match value {
            EvalValue::Null => {}
            EvalValue::Date(_) | EvalValue::DateTime(_) => self.date = true,
            EvalValue::Time(_) => self.time = true,
            EvalValue::Text(_)
            | EvalValue::Json(_)
            | EvalValue::Bytes(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Enum { .. }
            | EvalValue::Set { .. } => self.string = true,
            _ => self.number = true,
        }
    }

    /// The kind that an operand which is `NULL` has by its type.
    pub(super) fn add_type(&mut self, col: ColumnType) {
        match col {
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => self.date = true,
            ColumnType::Time => self.time = true,
            ColumnType::Decimal { .. }
            | ColumnType::Float
            | ColumnType::Double
            | ColumnType::Year
            | ColumnType::Bit(_) => self.number = true,
            col if col.is_integer() => self.number = true,
            _ => self.string = true,
        }
    }

    pub(super) fn has_number(self) -> bool {
        self.number
    }

    /// Whether a column reads the constants, which it does not if dates compare with strings.
    pub(super) fn read_constants(self) -> bool {
        self.number || !self.date
    }

    /// Whether all are dates or times.
    pub(super) fn are_moments(self) -> bool {
        !self.number && !self.string
    }

    pub(super) fn are_mixed(self) -> bool {
        self.common().is_some()
    }

    /// How values of different kinds compare. `None` if they are of one kind.
    fn common(self) -> Option<BetweenAs> {
        let Self {
            number,
            date,
            time,
            string,
        } = self;
        match (number, date) {
            _ if u8::from(number) + u8::from(date) + u8::from(time) + u8::from(string) < 2 => None,
            (true, _) => Some(BetweenAs::Numbers),
            (false, true) => Some(BetweenAs::Moments),
            (false, false) => Some(BetweenAs::Strings),
        }
    }
}

/// `BETWEEN` compares its three operands in one way. If one of them is a number, all are numbers,
/// otherwise if one is a date all are dates, and otherwise all are strings. `kinds` has the kinds
/// of all operands.
pub(super) fn between_operands<'a>(
    operands: [&mut EvalValue<'a>; 3],
    kinds: Kinds,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<(), SqlError> {
    let Some(common) = kinds.common() else {
        return Ok(());
    };
    for operand in operands {
        let value = std::mem::replace(operand, EvalValue::Null);
        *operand = match (common, value) {
            (_, EvalValue::Null) => EvalValue::Null,
            (BetweenAs::Numbers, EvalValue::Enum { idx, .. }) => EvalValue::Int(idx.into()),
            (BetweenAs::Numbers, EvalValue::Set { bits, .. }) => EvalValue::UInt(bits),
            (BetweenAs::Numbers, value) => numeric_operand(value, ctx, span)?,
            (BetweenAs::Moments, value @ (EvalValue::Date(_) | EvalValue::DateTime(_))) => value,
            (BetweenAs::Moments, EvalValue::Time(time)) => EvalValue::DateTime(today(ctx) + time),
            (BetweenAs::Moments, value) => {
                let text = text_next_to_temporal(&value).unwrap_or_default();
                let moment = compared_moment(&text);
                if moment.as_ref().is_none_or(|m| m.truncated) {
                    truncated(ctx, format!("Incorrect datetime value: '{text}'"), span)?;
                }
                // What is no date is before all dates.
                EvalValue::DateTime(moment.map_or(i64::MIN, |m| m.micros))
            }
            (BetweenAs::Strings, EvalValue::Time(time)) => {
                EvalValue::Text(Cow::Owned(format_time(time)))
            }
            (BetweenAs::Strings, value) => value,
        };
    }
    Ok(())
}

/// How a date or time column compares with the two constants of a `BETWEEN`.
pub(super) enum Bounds {
    /// Like other operands.
    Unread,
    /// With both as values of its type.
    Read([EvalValue<'static>; 2]),
    /// Each for itself: whether the column is not before the low one and not after the high one.
    Apart([TriBool; 2]),
}

/// Reads the constants of a `BETWEEN` as values of the date or time column that has the value
/// `stored`, of which at least one is a constant. MySQL replaces each that it can read by a value of the column. If it cannot read the
/// other one, it then compares numbers, and the packed value of a date or time is greater than the
/// number of any.
pub(super) fn bounds_of_column(
    stored: &EvalValue<'_>,
    bounds: [(&Expr<'_>, &EvalValue<'_>); 2],
    is_of_moments: impl Fn(&Expr<'_>) -> bool,
    null_type: impl Fn(&Expr<'_>) -> Option<ColumnType>,
    is_timestamp: bool,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Bounds, SqlError> {
    // A constant that was rounded for the column is still a string or a number here.
    let is_number = |(expr, value): (&Expr<'_>, &EvalValue<'_>)| {
        is_plain_number(value) || matches!(expr.kind, ExprKind::DecLit(_) | ExprKind::UnaryNeg(_))
    };
    let is_text = |(expr, value): (&Expr<'_>, &EvalValue<'_>)| {
        is_string(value) || matches!(expr.kind, ExprKind::StrLit(_))
    };
    let is_moment = |bound: (&Expr<'_>, &EvalValue<'_>)| {
        matches!(
            bound.1,
            EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_)
        ) && !is_number(bound)
            && !is_text(bound)
    };
    let is_time = matches!(stored, EvalValue::Time(_));
    let is_operand = |(expr, _): (&Expr<'_>, &EvalValue<'_>)| !super::constants::is_constant(expr);
    if (bounds.into_iter())
        .any(|bound| is_operand(bound) && matches!(bound.0.kind, ExprKind::Placeholder(_)))
    {
        return Ok(Bounds::Unread);
    }
    // A `NULL` of a date or time leaves the other end as it is next to others. Next to a `NULL` of
    // a number the ends are numbers.
    let type_of_null = |(expr, value): (&Expr<'_>, &EvalValue<'_>)| {
        matches!(value, EvalValue::Null)
            .then(|| null_type(expr))
            .flatten()
    };
    if (bounds.into_iter().filter_map(type_of_null)).any(super::scan::is_temporal_type) {
        return Ok(Bounds::Unread);
    }
    let has_number = bounds.into_iter().any(is_number)
        || (bounds.into_iter().filter_map(type_of_null))
            .any(|col| col.is_number() || col == ColumnType::Year);
    if bounds
        .into_iter()
        .any(|bound| !is_operand(bound) && matches!(bound.1, EvalValue::Float(_)))
    {
        return Ok(Bounds::Unread);
    }
    // Without a number, dates and strings compare as dates, and times as times.
    if !has_number && !(is_time && bounds.into_iter().any(is_text))
        || !has_number
            && (bounds.into_iter())
                .any(|bound| is_moment(bound) && !matches!(bound.1, EvalValue::Time(_)))
    {
        return Ok(Bounds::Unread);
    }
    // The value of another operand stays as it is, and if it is a date or time it is not packed.
    let read = bounds.map(|(expr, value)| {
        if !is_operand((expr, value)) {
            return constant_of_column(stored, value, is_timestamp, ctx);
        }
        // Next to a number, a date beside a `TIME` column is its time of day.
        let operand = match value {
            EvalValue::Date(_) if is_time && has_number => EvalValue::Time(0),
            EvalValue::DateTime(micros) if is_time && has_number => {
                EvalValue::Time(micros.rem_euclid(MICROS_PER_DAY))
            }
            EvalValue::Date(days) => EvalValue::Date(*days),
            EvalValue::DateTime(micros) => EvalValue::DateTime(*micros),
            EvalValue::Time(time) => EvalValue::Time(*time),
            _ => return None,
        };
        is_of_moments(expr).then_some(operand)
    });
    let is_kept = bounds.into_iter().zip(&read).any(|(bound, read)| {
        read.is_some()
            && (is_operand(bound)
                || is_moment(bound)
                    && std::mem::discriminant(bound.1) == std::mem::discriminant(stored))
    });
    match read {
        [Some(low), Some(high)] => Ok(Bounds::Read([low, high])),
        [None, None] if !has_number => Ok(Bounds::Unread),
        [Some(_), None] | [None, Some(_)] if is_kept => Ok(Bounds::Unread),
        read => {
            let number = numeric_operand(stored.clone(), ctx, span)?;
            let mut within = [TriBool::Unknown; 2];
            for (i, op) in [BinaryOp::GtEq, BinaryOp::LtEq].into_iter().enumerate() {
                within[i] = match &read[i] {
                    Some(EvalValue::Time(0) | EvalValue::DateTime(i64::MIN)) => {
                        compare_eval_values_collated(
                            &number,
                            &EvalValue::Int(0),
                            op,
                            Collation::Utf8mb4Bin,
                            ctx,
                            span,
                        )?
                    }
                    Some(EvalValue::Time(..0)) => TriBool::from_bool(op == BinaryOp::GtEq),
                    Some(_) => TriBool::from_bool(op == BinaryOp::LtEq),
                    None => {
                        let bound = numeric_operand(bounds[i].1.clone(), ctx, span)?;
                        compare_eval_values_collated(
                            &number,
                            &bound,
                            op,
                            Collation::Utf8mb4Bin,
                            ctx,
                            span,
                        )?
                    }
                };
            }
            Ok(Bounds::Apart(within))
        }
    }
}

/// A constant as a value of the date or time column that has the value `stored`.
fn constant_of_column(
    stored: &EvalValue<'_>,
    constant: &EvalValue<'_>,
    is_timestamp: bool,
    ctx: EvalCtx<'_>,
) -> Option<EvalValue<'static>> {
    if matches!(stored, EvalValue::Time(_)) {
        return Some(EvalValue::Time(match constant {
            EvalValue::Time(time) => *time,
            EvalValue::DateTime(micros) => micros.rem_euclid(MICROS_PER_DAY),
            EvalValue::Date(_) => 0,
            // A hexadecimal literal is the string of its bytes here.
            constant => match numeric_text(constant) {
                Some(text) => time_of_text(&text)?,
                None => time_of_number(double(constant)?)?,
            },
        }));
    }
    let micros = match constant {
        EvalValue::DateTime(micros) => *micros,
        EvalValue::Date(days) => i64::from(*days) * MICROS_PER_DAY,
        EvalValue::Time(time) => today(ctx) + time,
        number if is_plain_number(number) && double(number) == Some(0.0) => i64::MIN,
        constant if is_timestamp => timestamp_of(constant)?,
        constant => match string_of(constant) {
            Some(text) => compared_moment(&text)?.micros,
            None => moment_at(constant)?,
        },
    };
    let is_day = matches!(stored, EvalValue::Date(_)) && micros != i64::MIN;
    let time = if is_day {
        micros.rem_euclid(MICROS_PER_DAY)
    } else {
        0
    };
    Some(EvalValue::DateTime(micros - time))
}

/// Whether a number written in the statement has a fraction and too few digits for a time of day,
/// which a `TIMESTAMP` does not read and so does not round.
pub(super) fn is_unread_by_timestamp(expr: &Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::DecLit(digits)
        if digits.parse().is_ok_and(|n: f64| n < 1e8 && n.fract() != 0.0))
}

/// A constant as a date of a `TIMESTAMP`, which has none with a zero month or day but the zero
/// date. One that is read in part only is none, and a number with a fraction and no time of day.
fn timestamp_of(constant: &EvalValue<'_>) -> Option<i64> {
    match string_of(constant) {
        Some(text) => {
            let is_zero = |m: &Moment| m.micros == NO_MOMENT && !m.truncated;
            let zero = compared_moment(&text).filter(is_zero);
            zero.or_else(|| parse_moment(&text).filter(|m| !m.truncated))
                .map(|m| m.micros)
        }
        None => {
            let number = double(constant)?;
            if number < 1e8 && number.fract() != 0.0 {
                return None;
            }
            exact_moment(constant)
        }
    }
}

/// Whether the constants of a `BETWEEN` need [`bounds_of_column`] for a column of type `col`, as
/// converting each of them does not do.
pub(super) fn are_bounds_apart(col: ColumnType, bounds: [&EvalValue<'_>; 2]) -> bool {
    let is_unread = |bound: &EvalValue<'_>| converted(col, bound).0.is_none();
    match col {
        ColumnType::Time => bounds.into_iter().any(is_unread),
        ColumnType::Date | ColumnType::DateTime => {
            bounds.into_iter().any(is_plain_number) && bounds.into_iter().any(is_unread)
        }
        ColumnType::Timestamp => {
            bounds.into_iter().any(is_plain_number)
                && (bounds.into_iter())
                    .any(|bound| double(bound) != Some(0.0) && timestamp_of(bound).is_none())
        }
        _ => false,
    }
}

/// A constant in a `BETWEEN` as a value of the type of its target, a `YEAR`, date or time column with
/// the value `of_column`.
pub(super) fn read_as_column<'a>(
    constant: &EvalValue<'_>,
    of_column: &EvalValue<'_>,
) -> Option<EvalValue<'a>> {
    match of_column {
        EvalValue::DateTime(_) => stored_moment(constant).map(EvalValue::DateTime),
        EvalValue::Date(_) => stored_moment(constant)
            .filter(|micros| micros % MICROS_PER_DAY == 0)
            .and_then(|micros| i32::try_from(micros / MICROS_PER_DAY).ok())
            .map(EvalValue::Date),
        EvalValue::Year(_) => match converted(ColumnType::Year, constant) {
            (year, true) => year,
            _ => None,
        },
        EvalValue::Time(_) => match converted(ColumnType::Time, constant) {
            (time, true) => time,
            _ => None,
        },
        _ => None,
    }
}

/// Whether a column of this type reads the constants of a `BETWEEN` as values of its own type.
pub(super) fn reads_constants(col: ColumnType) -> bool {
    col.is_integer()
        || matches!(
            col,
            ColumnType::Year
                | ColumnType::Bit(_)
                | ColumnType::Date
                | ColumnType::DateTime
                | ColumnType::Timestamp
                | ColumnType::Time
        )
}

// ---------------------------------------------------------------------------
// Values stored in date and time columns
// ---------------------------------------------------------------------------

/// The date and time that a string or a number gives a column. `None` if it is none, or if only a
/// part of it could be read.
pub(super) fn stored_moment(value: &EvalValue<'_>) -> Option<i64> {
    let (number, fraction) = match value {
        EvalValue::DateTime(micros) => return Some(*micros),
        EvalValue::Date(days) => return Some(i64::from(*days) * MICROS_PER_DAY),
        EvalValue::Int(n) => (*n, 0),
        EvalValue::UInt(n) => (i128::from(*n), 0),
        EvalValue::Decimal(d) => {
            let micros = (d.fraction().abs() * 1e6).round() as u32;
            (d.to_i128_truncated(), micros)
        }
        EvalValue::Float(f) if f.is_finite() => {
            (f.trunc() as i128, (f.fract().abs() * 1e6).round() as u32)
        }
        other => {
            let parsed = parse_moment(&text_next_to_temporal(other)?)?;
            return (!parsed.truncated).then_some(parsed.micros);
        }
    };
    moment_of_number(number, fraction.min(999_999))
}

/// A `TIME` next to a string column is its text.
pub(super) fn time_as_text(value: &mut EvalValue<'_>) {
    if let EvalValue::Time(time) = value {
        *value = EvalValue::Text(Cow::Owned(format_time(*time)));
    }
}

/// [`time_as_text`] with the fraction digits of the type of the time. 0 keeps what the value has.
pub(super) fn time_with_digits(value: &mut EvalValue<'_>, digits: u8) {
    match value {
        EvalValue::Time(time) if digits > 0 => {
            *value = EvalValue::Text(Cow::Owned(format_time_fsp(*time, digits)));
        }
        _ => time_as_text(value),
    }
}

/// Two columns that do not convert like a column and a constant: a `TIME` next to a string
/// column is its text, and a date next to a number column is the number that its digits spell.
pub(super) fn beside_column<'a>(
    value: &mut EvalValue<'a>,
    column: &EvalValue<'_>,
    digits: impl FnOnce() -> u8,
) {
    match (&*value, column) {
        (EvalValue::Time(_), column) if is_string(column) => time_with_digits(value, digits()),
        (EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_), column)
            if is_number(column)
                && !matches!(
                    column,
                    EvalValue::Date(_)
                        | EvalValue::DateTime(_)
                        | EvalValue::Time(_)
                        | EvalValue::Year(_)
                ) =>
        {
            *value = temporal_number(value);
        }
        _ => {}
    }
}

/// A constant that is compared with a `YEAR` as the year that it stands for.
pub(super) fn year_of(value: &EvalValue<'_>) -> Option<EvalValue<'static>> {
    converted(ColumnType::Year, value).0
}

/// A number that is compared with a `DATE` column is a date without a time.
pub(super) fn beside_date(value: &mut EvalValue<'_>) {
    if is_plain_number(value)
        && let (Some(day), _) = converted(ColumnType::Date, value)
    {
        *value = day;
    }
}

/// Next to a constant number that is no date, a date is a number.
pub(super) fn beside_no_date(date: &mut EvalValue<'_>, constant: &EvalValue<'_>) {
    if matches!(date, EvalValue::Date(_) | EvalValue::DateTime(_))
        && !matches!(constant, EvalValue::Year(_))
        && is_no_moment(constant)
    {
        *date = temporal_number(date);
    }
}

/// A date containing a parameter compares with YYYY-00-00, even inside a cast.
/// Neither the scan nor its index range may fold it into a YEAR.
pub(super) fn parameterized_date(expr: &Expr<'_>, value: &EvalValue<'_>) -> bool {
    matches!(value, EvalValue::Date(_) | EvalValue::DateTime(_))
        && super::listed::has_parameter(std::iter::once(expr))
}

/// What a comparison makes of one operand because of the other one: a hexadecimal literal next to
/// a number is a number, and a constant next to a `YEAR` is read as a year.
pub(super) fn beside<'a>(
    expr: &Expr<'_>,
    constant: bool,
    value: &mut EvalValue<'a>,
    other: &EvalValue<'_>,
) {
    read_quietly(expr, value, other);
    if is_number(other)
        && matches!(value, EvalValue::Bytes(_))
        && !matches!(other, EvalValue::Enum { .. } | EvalValue::Set { .. })
    {
        let bytes = std::mem::replace(value, EvalValue::Null);
        *value = literal_number(expr, bytes);
    }
    if constant
        && matches!(other, EvalValue::Year(_))
        && !parameterized_date(expr, value)
        && let (Some(year), _) = converted(ColumnType::Year, value)
    {
        *value = year;
    }
}
