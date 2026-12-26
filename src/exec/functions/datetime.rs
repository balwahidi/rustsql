//! Date and time functions, `INTERVAL` arithmetic and the formats of `DATE_FORMAT` and
//! `STR_TO_DATE`. `lc_time_names` is always `en_US`, and there are no time zone tables.

use std::fmt::Write as _;

use super::string::text_result;
use super::*;
use crate::temporal::{self, MAX_TIME, Parsed, ParsedTime};
use crate::types::current_utc_datetime_us_precise;

/// The session's distance from UTC in microseconds. Every conversion between UTC and the
/// session's clock goes through here.
pub(in crate::exec) fn session_offset_us(ctx: EvalCtx<'_>) -> i64 {
    ctx.config.tz_offset_us()
}

/// The start of this statement on the session's clock.
pub(in crate::exec) fn local_now(ctx: EvalCtx<'_>) -> i64 {
    // `SessionConfig::now_us` has added the offset already.
    ctx.now_utc_us
}

/// The start of this statement in UTC.
fn utc_now(ctx: EvalCtx<'_>) -> i64 {
    ctx.now_utc_us - session_offset_us(ctx)
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const SHORT_MONTHS: [[u8; 3]; 12] = first_letters(&MONTHS);
const SHORT_DAYS: [[u8; 3]; 7] = first_letters(&DAYS);

/// The first three letters of names, in lower case.
const fn first_letters<const N: usize>(names: &[&str; N]) -> [[u8; 3]; N] {
    let mut out = [[0; 3]; N];
    let mut i = 0;
    while i < N {
        let name = names[i].as_bytes();
        out[i] = [
            name[0].to_ascii_lowercase(),
            name[1].to_ascii_lowercase(),
            name[2].to_ascii_lowercase(),
        ];
        i += 1;
    }
    out
}

/// `TO_DAYS('1970-01-01')`.
const EPOCH_DAY: i64 = 719_528;

fn days_of(p: &Parsed) -> i64 {
    p.micros().map_or(0, |us| us.div_euclid(MICROS_PER_DAY))
}

fn parts_of(us: i64) -> Parsed {
    let (y, m, d, hour, minute, second, micro) = datetime_to_ymdhms_us(us);
    Parsed {
        year: y.max(0) as u32,
        month: m.into(),
        day: d.into(),
        hour: hour.into(),
        minute: minute.into(),
        second: second.into(),
        micro,
        has_time: true,
        ..Parsed::default()
    }
}

fn date_parts(days: i64) -> Parsed {
    Parsed {
        has_time: false,
        ..parts_of(days * MICROS_PER_DAY)
    }
}

/// Monday is 0.
fn weekday_of(days: i64) -> i64 {
    (days + 3).rem_euclid(7)
}

fn day_of_year(p: &Parsed) -> i64 {
    days_of(p) - ymd_to_days(p.year as i32, 1, 1).map_or(0, i64::from) + 1
}

fn days_in_year(year: i64) -> i64 {
    if year % 4 == 0 && (year % 100 != 0 || (year % 400 == 0 && year != 0)) {
        366
    } else {
        365
    }
}

/// MySQL's week number and the year it belongs to, for a mode of `WEEK()`.
fn week_of(p: &Parsed, mode: i128) -> (i64, i64) {
    let mut mode = mode.rem_euclid(8);
    if mode & 1 == 0 {
        mode ^= 4;
    }
    let monday_first = mode & 1 != 0;
    let mut week_year = mode & 2 != 0;
    let first_weekday = mode & 4 != 0;
    let daynr = days_of(p) + EPOCH_DAY;
    let mut year = i64::from(p.year);
    let mut first = daynr - day_of_year(p) + 1;
    let weekday_from = |day: i64| (day + 5 + i64::from(!monday_first)).rem_euclid(7);
    let mut weekday = weekday_from(first);
    let late_start = |weekday: i64| {
        if first_weekday {
            weekday != 0
        } else {
            weekday >= 4
        }
    };
    if p.month == 1 && i64::from(p.day) <= 7 - weekday {
        if !week_year && late_start(weekday) {
            return (0, year);
        }
        week_year = true;
        year -= 1;
        let days = days_in_year(year);
        first -= days;
        weekday = (weekday + 53 * 7 - days).rem_euclid(7);
    }
    let days = if late_start(weekday) {
        daynr - (first + (7 - weekday))
    } else {
        daynr - (first - weekday)
    };
    if week_year && days >= 52 * 7 {
        let next = (weekday + days_in_year(year)).rem_euclid(7);
        if !late_start(next) {
            return (1, year + 1);
        }
    }
    (days / 7 + 1, year)
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

/// The integer part and the microseconds of a number.
fn split_number(v: &EvalValue<'_>) -> Option<(i128, u32)> {
    match v {
        EvalValue::Int(n) => Some((*n, 0)),
        EvalValue::UInt(u) => Some((i128::from(*u), 0)),
        EvalValue::Bool(b) => Some((i128::from(*b), 0)),
        EvalValue::Year(y) => Some((i128::from(*y), 0)),
        EvalValue::Bit { value, .. } => Some((i128::from(*value), 0)),
        EvalValue::Decimal(d) => Some(d.whole_and_micros()),
        EvalValue::Float(f) => split_f64(*f),
        EvalValue::Float32(f) => split_f64(f64::from(*f)),
        _ => None,
    }
}

fn split_f64(f: f64) -> Option<(i128, u32)> {
    // The fraction by itself: a date and time as a number leaves few digits for it.
    let micros = (f.fract() * 1e6).round() as i128;
    (f.abs() < 1e24).then(|| {
        (
            f.trunc() as i128 + micros / 1_000_000,
            (micros % 1_000_000).unsigned_abs() as u32,
        )
    })
}

fn incorrect_datetime(ctx: EvalCtx<'_>, text: &str) {
    ctx.config
        .functions
        .warn(1292, format!("Incorrect datetime value: '{text}'"));
}

/// The date and time that `v` stands for, warning if it stands for none.
fn datetime_of(v: &EvalValue<'_>, ctx: EvalCtx<'_>) -> Option<Parsed> {
    let p = match v {
        EvalValue::Null => return None,
        EvalValue::Date(d) => return Some(date_parts(i64::from(*d))),
        EvalValue::DateTime(us) => return Some(parts_of(*us)),
        EvalValue::Time(us) => {
            let today = local_now(ctx).div_euclid(MICROS_PER_DAY) * MICROS_PER_DAY;
            return Some(parts_of(today + us));
        }
        v => match split_number(v) {
            Some((n, micro)) => temporal::datetime_from_number(n).map(|p| Parsed {
                micro: if p.has_time { micro } else { 0 },
                ..p
            }),
            None => temporal::parse_datetime(&eval_value_to_string(v)),
        },
    };
    match p.filter(|p| p.micros().is_some()) {
        Some(p) => {
            if p.truncated {
                let text = eval_value_to_string(v);
                let kind = if p.has_time { "datetime" } else { "date" };
                ctx.config
                    .functions
                    .warn(1292, format!("Truncated incorrect {kind} value: '{text}'"));
            }
            // A seventh fraction digit can round up to the next second.
            if p.micro >= 1_000_000 {
                let has_time = p.has_time;
                return p.micros().map(|us| Parsed {
                    has_time,
                    ..parts_of(us)
                });
            }
            Some(p)
        }
        None => {
            incorrect_datetime(ctx, &eval_value_to_string(v));
            None
        }
    }
}

fn datetime_arg(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result<Option<Parsed>, SqlError> {
    let v = call.value(i)?;
    Ok(datetime_of(&v, call.ctx))
}

fn truncated_time(call: &Call<'_, '_, '_, '_, '_>, text: &str) {
    call.warn(1292, format!("Truncated incorrect time value: '{text}'"));
}

/// Whether a function reads its argument as a duration or a time of day.
pub(super) fn reads_times(name: &str) -> bool {
    [
        "TIME",
        "HOUR",
        "MINUTE",
        "SECOND",
        "MICROSECOND",
        "TIME_TO_SEC",
        "ADDTIME",
        "SUBTIME",
        "TIMEDIFF",
    ]
    .iter()
    .any(|function| name.eq_ignore_ascii_case(function))
}

/// The duration or time of day that `v` stands for.
fn time_of(call: &Call<'_, '_, '_, '_, '_>, v: &EvalValue<'_>) -> Option<ParsedTime> {
    let whole = |micros| ParsedTime {
        micros,
        fsp: 6,
        truncated: false,
    };
    let t = match v {
        EvalValue::Null => return None,
        EvalValue::Time(us) => return Some(whole(*us)),
        EvalValue::Date(_) => return Some(whole(0)),
        EvalValue::DateTime(us) => return Some(whole(us.rem_euclid(MICROS_PER_DAY))),
        v => match split_number(v) {
            // Unlike a string, a number that is too large is no time.
            Some((n, micro)) => temporal::time_from_number(n, micro).filter(|t| !t.truncated),
            None => temporal::parse_time(&eval_value_to_string(v)),
        },
    };
    if t.is_none_or(|t| t.truncated) {
        truncated_time(call, &eval_value_to_string(v));
    }
    t
}

fn int_value(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result<Option<i128>, SqlError> {
    let v = call.value(i)?;
    Ok(match v {
        EvalValue::Null => None,
        v => Some(call.integer(i, &v)),
    })
}

fn text_value(s: String) -> EvalValue<'static> {
    EvalValue::Text(Cow::Owned(s))
}

fn int<'a>(n: i64) -> Result<EvalValue<'a>, SqlError> {
    Ok(EvalValue::Int(n.into()))
}

/// The unit that the parser wrote as the first argument.
fn unit_arg(call: &Call<'_, '_, '_, '_, '_>) -> IntervalUnit {
    match &call.args[0].kind {
        ExprKind::StrLit(s) => IntervalUnit::from_name(s).unwrap_or(IntervalUnit::Day),
        _ => IntervalUnit::Day,
    }
}

// ---------------------------------------------------------------------------
// Intervals
// ---------------------------------------------------------------------------

fn is_compound(unit: IntervalUnit) -> bool {
    unit.fields() > 1
}

fn unit_micros(unit: IntervalUnit) -> i128 {
    let second = i128::from(MICROS_PER_SEC);
    match unit {
        IntervalUnit::Week => 7 * i128::from(MICROS_PER_DAY),
        IntervalUnit::Day => i128::from(MICROS_PER_DAY),
        IntervalUnit::Hour => 3600 * second,
        IntervalUnit::Minute => 60 * second,
        IntervalUnit::Second => second,
        _ => 1,
    }
}

/// The amount of `INTERVAL amount unit` as a count of a unit with one field; a compound unit
/// becomes months or microseconds. `None` if the amount cannot be read.
pub(in crate::exec) fn interval_amount(
    v: &EvalValue<'_>,
    unit: IntervalUnit,
    ctx: EvalCtx<'_>,
) -> Option<(i128, IntervalUnit)> {
    let warn = |kind: &str, text: &str| {
        ctx.config
            .functions
            .warn(1292, format!("Truncated incorrect {kind} value: '{text}'"));
    };
    if matches!(v, EvalValue::Null) {
        return None;
    }
    if is_compound(unit) {
        let text = eval_value_to_string(v);
        let trimmed = text.trim();
        let neg = trimmed.starts_with('-');
        let groups: Vec<&str> = trimmed
            .split(|c: char| !c.is_ascii_digit())
            .filter(|g| !g.is_empty())
            .collect();
        let fields = unit.fields();
        if groups.len() > fields {
            warn("INTERVAL", &text);
            return None;
        }
        // Missing fields are the leftmost ones.
        let mut values = [0i128; 5];
        for (slot, group) in values[fields - groups.len()..fields]
            .iter_mut()
            .zip(&groups)
        {
            *slot = group.parse().ok()?;
        }
        if unit.ends_in_microseconds()
            && let Some(last) = groups.last()
            && last.len() < 6
        {
            values[fields - 1] *= 10i128.pow(6 - last.len() as u32);
        }
        let sign = if neg { -1 } else { 1 };
        if unit == IntervalUnit::YearMonth {
            let months = values[0].checked_mul(12)?.checked_add(values[1])?;
            return Some((sign * months, IntervalUnit::Month));
        }
        let mut micros = 0i128;
        for (value, part) in values[..fields].iter().zip(unit.parts()) {
            micros = micros.checked_add(value.checked_mul(unit_micros(*part))?)?;
        }
        return Some((sign * micros, IntervalUnit::Microsecond));
    }
    // A date or time is the number of its digits.
    let number;
    let v = match v {
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            number = convert::temporal_number(v);
            &number
        }
        v => v,
    };
    // Seconds keep their fraction.
    let fraction_of_second = unit == IntervalUnit::Second
        && match v {
            EvalValue::Decimal(d) => d.scale() > 0,
            EvalValue::Float(_) | EvalValue::Float32(_) => true,
            EvalValue::Text(s) => s.contains('.'),
            _ => false,
        };
    let amount = match v {
        EvalValue::Text(_) | EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) => {
            let text = eval_value_to_string(v);
            if fraction_of_second {
                let f = text.trim().parse::<f64>().unwrap_or_else(|_| {
                    warn("DECIMAL", &text);
                    parse_leading_f64_mysql(&text)
                });
                let (int, micro) = split_f64(f)?;
                let micro = i128::from(micro) * if f < 0.0 { -1 } else { 1 };
                return Some((int * 1_000_000 + micro, IntervalUnit::Microsecond));
            }
            let trimmed = text.trim();
            trimmed.parse::<i128>().unwrap_or_else(|_| {
                warn("INTEGER", &text);
                let end = trimmed
                    .char_indices()
                    .find(|&(at, c)| !(c.is_ascii_digit() || (at == 0 && "+-".contains(c))))
                    .map_or(trimmed.len(), |(at, _)| at);
                trimmed[..end].parse().unwrap_or(0)
            })
        }
        EvalValue::Decimal(d) if !fraction_of_second => d.to_i128_rounded(),
        v if fraction_of_second => {
            let (int, micro) = split_number(v)?;
            let negative = eval_as_f64(v).is_some_and(|f| f < 0.0);
            let micro = i128::from(micro) * if negative { -1 } else { 1 };
            return Some((
                int.checked_mul(1_000_000)? + micro,
                IntervalUnit::Microsecond,
            ));
        }
        EvalValue::Float(f) => f.round() as i128,
        EvalValue::Float32(f) => f.round() as i128,
        v => split_number(v)?.0,
    };
    Some((amount, unit))
}

/// `p` moved by `amount` of a unit with one field, if it stays a date.
fn shift(p: &Parsed, amount: i128, unit: IntervalUnit) -> Option<i64> {
    let months = match unit {
        IntervalUnit::Year => Some(12),
        IntervalUnit::Quarter => Some(3),
        IntervalUnit::Month => Some(1),
        _ => None,
    };
    let us = p.micros()?;
    let out = match months {
        Some(scale) => {
            let total = (i128::from(p.year) * 12 + i128::from(p.month) - 1)
                .checked_add(amount.checked_mul(scale)?)?;
            let year = i32::try_from(total.div_euclid(12)).ok()?;
            if !(0..=9999).contains(&year) {
                return None;
            }
            let month = (total.rem_euclid(12) + 1) as u8;
            let day = (p.day as u8).min(days_in_month(year, month));
            i64::from(ymd_to_days(year, month, day)?) * MICROS_PER_DAY
                + us.rem_euclid(MICROS_PER_DAY)
        }
        None => i64::try_from(i128::from(us).checked_add(amount.checked_mul(unit_micros(unit))?)?)
            .ok()?,
    };
    let first = i64::from(ymd_to_days(1, 1, 1)?) * MICROS_PER_DAY;
    let end = (i64::from(ymd_to_days(9999, 12, 31)?) + 1) * MICROS_PER_DAY;
    (first..end).contains(&out).then_some(out)
}

/// `base ± INTERVAL amount unit`, for `DATE_ADD`, `TIMESTAMPADD` and the operators. A string or
/// a number gives a string; a temporal value gives a temporal value.
pub(in crate::exec) fn date_add(
    base: &EvalValue<'_>,
    amount: &EvalValue<'_>,
    unit: IntervalUnit,
    add: bool,
    ctx: EvalCtx<'_>,
) -> EvalValue<'static> {
    if matches!(base, EvalValue::Null) {
        return EvalValue::Null;
    }
    let Some((mut n, simple)) = interval_amount(amount, unit, ctx) else {
        return EvalValue::Null;
    };
    if !add {
        n = n.saturating_neg();
    }
    let overflow = |what: &str| {
        ctx.config
            .functions
            .warn(1441, format!("Datetime function: {what} field overflow"));
        EvalValue::Null
    };
    // Whether the unit alone keeps a date without a time.
    let date_unit = !unit.has_time_field();
    if let EvalValue::Time(us) = base
        && !unit.has_date_field()
    {
        let out = n
            .checked_mul(unit_micros(simple))
            .and_then(|delta| delta.checked_add(i128::from(*us)));
        return match out {
            Some(out) if out.unsigned_abs() <= u128::from(MAX_TIME.unsigned_abs()) => {
                EvalValue::Time(out as i64)
            }
            _ => overflow("time"),
        };
    }
    let Some(p) = datetime_of(base, ctx) else {
        return EvalValue::Null;
    };
    let Some(out) = shift(&p, n, simple) else {
        return overflow("datetime");
    };
    let days = out.div_euclid(MICROS_PER_DAY) as i32;
    match base {
        EvalValue::Date(_) if date_unit => EvalValue::Date(days),
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            EvalValue::DateTime(out)
        }
        _ if date_unit && !p.has_time => text_value(format_date(days)),
        _ => text_value(format_datetime(out)),
    }
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

fn ordinal(day: u32) -> &'static str {
    match (day % 10, day % 100) {
        (1, n) if n != 11 => "st",
        (2, n) if n != 12 => "nd",
        (3, n) if n != 13 => "rd",
        _ => "th",
    }
}

/// `DATE_FORMAT`, or `TIME_FORMAT` if `duration` gives the hours and no date. `None` where the
/// format asks for something the value has not.
fn format(p: &Parsed, format: &str, duration: Option<(bool, u32)>) -> Option<String> {
    let mut out = String::with_capacity(format.len() * 2);
    let hour = duration.map_or(p.hour, |d| d.1);
    if duration.is_some_and(|d| d.0) {
        out.push('-');
    }
    let h12 = (hour % 24 + 11) % 12 + 1;
    let half = if hour % 24 < 12 { "AM" } else { "PM" };
    let dated = || duration.is_none().then_some(());
    let name = |names: &[&'static str], i: i64| -> Option<&'static str> {
        names.get(usize::try_from(i).ok()?).copied()
    };
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        let weekday = weekday_of(days_of(p));
        let _ = match spec {
            'a' => {
                dated()?;
                write!(out, "{}", &name(&DAYS, weekday)?[..3])
            }
            'W' => {
                dated()?;
                write!(out, "{}", name(&DAYS, weekday)?)
            }
            'w' => {
                dated()?;
                write!(out, "{}", (weekday + 1) % 7)
            }
            'b' => write!(out, "{}", &name(&MONTHS, i64::from(p.month) - 1)?[..3]),
            'M' => write!(out, "{}", name(&MONTHS, i64::from(p.month) - 1)?),
            'c' => write!(out, "{}", p.month),
            'm' => write!(out, "{:02}", p.month),
            'D' => {
                dated()?;
                write!(out, "{}{}", p.day, ordinal(p.day))
            }
            'd' => write!(out, "{:02}", p.day),
            'e' => write!(out, "{}", p.day),
            'f' => write!(out, "{:06}", p.micro),
            'H' => write!(out, "{hour:02}"),
            'k' => write!(out, "{hour}"),
            'h' | 'I' => write!(out, "{h12:02}"),
            'l' => write!(out, "{h12}"),
            'i' => write!(out, "{:02}", p.minute),
            'j' => {
                dated()?;
                write!(out, "{:03}", day_of_year(p))
            }
            'p' => write!(out, "{half}"),
            'r' => write!(out, "{h12:02}:{:02}:{:02} {half}", p.minute, p.second),
            'S' | 's' => write!(out, "{:02}", p.second),
            'T' => write!(out, "{hour:02}:{:02}:{:02}", p.minute, p.second),
            'U' | 'u' | 'V' | 'v' => {
                dated()?;
                let mode = match spec {
                    'U' => 0,
                    'u' => 1,
                    'V' => 2,
                    _ => 3,
                };
                write!(out, "{:02}", week_of(p, mode).0)
            }
            'X' | 'x' => {
                dated()?;
                let mode = if spec == 'X' { 2 } else { 3 };
                write!(out, "{:04}", week_of(p, mode).1)
            }
            'Y' => write!(out, "{:04}", p.year),
            'y' => write!(out, "{:02}", p.year % 100),
            other => write!(out, "{other}"),
        };
    }
    Some(out)
}

/// MySQL's `format_length`, in characters.
fn format_length(format: &str) -> u32 {
    let mut size = 0;
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            size += 1;
            continue;
        }
        size += match chars.next() {
            Some('M' | 'W') => 64,
            Some('D' | 'Y' | 'x' | 'X') => 4,
            Some('a' | 'b') => 32,
            Some('j') => 3,
            Some('U' | 'u' | 'V' | 'v' | 'y' | 'm' | 'd' | 'h' | 'i' | 'I' | 'l' | 'p') => 2,
            Some('S' | 's' | 'c' | 'e') => 2,
            Some('k' | 'H') => 7,
            Some('r') => 11,
            Some('T') => 8,
            Some('f') => 6,
            _ => 1,
        };
    }
    size
}

/// What a `STR_TO_DATE` format has: a date, a time, microseconds.
fn format_kinds(format: &str) -> (bool, bool, bool) {
    let (mut date, mut time, mut micro) = (false, false, false);
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('H' | 'h' | 'I' | 'i' | 'k' | 'l' | 'r' | 'S' | 's' | 'T') => time = true,
                Some('f') => (time, micro) = (true, true),
                // A day alone does not make a date of a time: it adds its hours.
                Some('p' | 'd' | 'D' | 'e' | '.' | '@' | '#' | '%') | None => {}
                Some(_) => date = true,
            }
        }
    }
    (date, time, micro)
}

/// What `STR_TO_DATE` read.
#[derive(Default)]
struct Read {
    p: Parsed,
    /// Whether text is left over after the format.
    truncated: bool,
}

/// Whether a byte belongs to the name of a month or a day. MySQL takes the bytes of the word for
/// Latin 1, where those above ASCII are letters.
fn is_letter(&b: &u8) -> bool {
    b.is_ascii_alphabetic() || (b >= 0xC0 && b != 0xD7 && b != 0xF7)
}

/// Whether `STR_TO_DATE` leaves out `c` between the parts: other than in Unicode, only the white space
/// of ASCII.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t'..='\r')
}

/// The text that `STR_TO_DATE` has not read yet.
struct Rest<'t>(&'t str);

impl<'t> Rest<'t> {
    /// Leaves out the characters that `skipped` holds for.
    fn skip(&mut self, skipped: impl Fn(char) -> bool) {
        self.0 = self.0.trim_start_matches(skipped);
    }

    fn skip_spaces(&mut self) {
        match self.0.as_bytes() {
            [] | [0x21..=0x7f, ..] => {}
            _ => self.skip(is_space),
        }
    }

    /// Reads a number of at most `max` digits. Gives it with the number of its digits.
    fn number(&mut self, max: usize) -> Option<(u32, usize)> {
        let digits = self.0.bytes().take(max).take_while(u8::is_ascii_digit);
        let (n, len) = digits.fold((0, 0), |(n, len), d| {
            (n * 10 + u32::from(d - b'0'), len + 1)
        });
        self.0 = &self.0[len..];
        (len > 0).then_some((n, len))
    }

    /// Reads one of the abbreviations `short`, or the start of only one of them, which are those of
    /// `names`.
    fn short_name(&mut self, short: &[[u8; 3]], names: &[&str]) -> Option<u32> {
        if let Some((word, rest)) = self.0.as_bytes().split_first_chunk::<3>()
            && !rest.first().is_some_and(is_letter)
        {
            let word = word.map(|b| b.to_ascii_lowercase());
            if let Some(found) = short.iter().position(|name| *name == word) {
                self.0 = &self.0[3..];
                return Some(found as u32);
            }
        }
        self.name(names, 3)
    }

    /// Reads a word that is one of `names`, or the start of only one of them. Of the names, only the
    /// first `len` letters count.
    fn name(&mut self, names: &[&str], len: usize) -> Option<u32> {
        let text = self.0.as_bytes();
        let word = &text[..text.iter().take_while(|&b| is_letter(b)).count()];
        let first = word.first()?.to_ascii_uppercase();
        let mut found = None;
        for (i, name) in names.iter().enumerate() {
            let name = &name.as_bytes()[..name.len().min(len)];
            if name[0] != first || name.len() < word.len() {
                continue;
            }
            if name[..word.len()].eq_ignore_ascii_case(word) {
                if name.len() == word.len() {
                    found = Some(i);
                    break;
                }
                if found.is_some() {
                    return None; // only an equal name could still decide, and none starts another
                }
                found = Some(i);
            }
        }
        let found = found?;
        self.0 = &self.0[word.len()..];
        Some(found as u32)
    }

    /// Reads `AM` or `PM`. Gives whether it is `PM`.
    fn half_of_day(&mut self) -> Option<bool> {
        let word = self.0.as_bytes().get(..2)?;
        let is_pm = word.eq_ignore_ascii_case(b"PM");
        if !is_pm && !word.eq_ignore_ascii_case(b"AM") {
            return None;
        }
        self.0 = &self.0[2..];
        Some(is_pm)
    }

    fn starts_with(&mut self, c: char) -> bool {
        match self.0.strip_prefix(c) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }
}

/// A part of a `STR_TO_DATE` format.
#[derive(Clone, Copy)]
enum FormatPart {
    Literal(char),
    /// The character after a `%`.
    Specifier(char),
}

/// A format of `STR_TO_DATE`.
pub(in crate::exec) struct DateFormat {
    parts: Vec<FormatPart>,
    /// Whether the result has a date and a time.
    date: bool,
    time: bool,
    /// Whether the time has fraction digits.
    micro: bool,
}

impl DateFormat {
    /// The parts of a format that is not constant do not decide the type of the result.
    pub(in crate::exec) fn new(format: &str, is_constant: bool) -> Self {
        let mut parts = Vec::with_capacity(format.len());
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            parts.push(match c {
                // At the end it stands for itself.
                '%' => chars
                    .next()
                    .map_or(FormatPart::Literal('%'), FormatPart::Specifier),
                // Spaces are left out before each part and at the end of the text anyway.
                c if is_space(c) => continue,
                c => FormatPart::Literal(c),
            });
        }
        let (date, time, micro) = if is_constant {
            format_kinds(format)
        } else {
            (true, true, true)
        };
        Self {
            parts,
            date,
            time,
            micro,
        }
    }

    /// Whether `sql_mode` refuses the parts of a date that are zero: at once, and after the warning
    /// that text is left over. It does not decide what is stored for an expression.
    fn refuses_zeros(&self, p: &Parsed) -> (bool, bool) {
        if p.year != 0 && p.month != 0 && p.day != 0 {
            return (false, false);
        }
        let env = crate::stmt_env::get();
        let has_date = p.year != 0 || p.month != 0 || p.day != 0;
        let zero_date = env.no_zero_date && (self.date || !self.time);
        let at_once = if has_date {
            env.no_zero_in_date && (p.month == 0 || p.day == 0)
        } else {
            zero_date
        };
        let stays = !env.stored_expression;
        (stays && at_once, stays && zero_date)
    }

    /// `STR_TO_DATE(value, format)`
    pub(in crate::exec) fn read(
        &self,
        value: &EvalValue<'_>,
        ctx: EvalCtx<'_>,
    ) -> EvalValue<'static> {
        if matches!(value, EvalValue::Null) {
            return EvalValue::Null;
        }
        let text = eval_value_text(value);
        let warn = |code, message| ctx.config.functions.warn(code, message);
        let refused = |(kind, text)| {
            let message = format!("Incorrect {kind} value: '{text}' for function str_to_date");
            warn(1411, message);
            EvalValue::Null
        };
        let read = match str_to_date(&text, &self.parts) {
            Ok(read) => read,
            Err(what) => return refused(what),
        };
        let (at_once, later) = self.refuses_zeros(&read.p);
        if at_once {
            return refused(("datetime", &*text));
        }
        if read.truncated {
            let kind = match (self.date, self.time) {
                (true, true) => "datetime",
                (false, true) => "time",
                _ => "date",
            };
            warn(1292, format!("Truncated incorrect {kind} value: '{text}'"));
        }
        if later {
            return refused(("datetime", &*text));
        }
        let p = read.p;
        if !self.date && self.time {
            let hours = i64::from(p.day) * 24 + i64::from(p.hour);
            let seconds = hours * 3600 + i64::from(p.minute) * 60 + i64::from(p.second);
            return EvalValue::Time(seconds * MICROS_PER_SEC + i64::from(p.micro));
        }
        let moment = if self.time {
            p.micros().map(EvalValue::DateTime)
        } else {
            // What was read has at most 12 months and 99 days.
            ymd_to_days(p.year as i32, p.month as u8, p.day as u8).map(EvalValue::Date)
        };
        match moment {
            Some(moment) => moment,
            // A zero month or day has no number of days; the text is what MySQL shows.
            None => {
                let mut s = format!("{:04}-{:02}-{:02}", p.year, p.month, p.day);
                if self.time {
                    let _ = write!(s, " {:02}:{:02}:{:02}", p.hour, p.minute, p.second);
                    if self.micro {
                        let _ = write!(s, ".{:06}", p.micro);
                    }
                }
                text_value(s)
            }
        }
    }
}

/// The days from 1970 to the first day of a year, which can be 0.
fn first_day(year: u32) -> Option<i64> {
    match year {
        0 => Some(1 - EPOCH_DAY),
        _ => ymd_to_days(year as i32, 1, 1).map(i64::from),
    }
}

/// `%r` and `%T`
const TIME_OF_12_HOURS: [FormatPart; 6] = [
    FormatPart::Specifier('I'),
    FormatPart::Literal(':'),
    FormatPart::Specifier('i'),
    FormatPart::Literal(':'),
    FormatPart::Specifier('S'),
    FormatPart::Specifier('p'),
];
const TIME_OF_24_HOURS: [FormatPart; 5] = [
    FormatPart::Specifier('H'),
    FormatPart::Literal(':'),
    FormatPart::Specifier('i'),
    FormatPart::Literal(':'),
    FormatPart::Specifier('S'),
];

/// What the parts of a `STR_TO_DATE` format gave so far.
#[derive(Default)]
struct Fields<'t> {
    p: Parsed,
    /// Whether the hour is one of 12, and one of the afternoon.
    twelve: bool,
    pm: bool,
    yearday: Option<u32>,
    weekday: Option<u32>,
    week: Option<u32>,
    week_year: Option<(u32, bool)>,
    /// Whether weeks start on Sunday, and belong to one year each.
    sunday_week: bool,
    strict_week: bool,
    /// The text that `%r` or `%T` refused.
    no_time: Option<&'t str>,
}

impl<'t> Fields<'t> {
    fn read(&mut self, rest: &mut Rest<'t>, format: &[FormatPart]) -> Option<()> {
        for part in format {
            rest.skip_spaces();
            if rest.0.is_empty() {
                break;
            }
            let specifier = match *part {
                FormatPart::Literal(c) if rest.starts_with(c) => continue,
                FormatPart::Literal(_) => return None,
                FormatPart::Specifier(c) => c,
            };
            match specifier {
                'Y' => {
                    let (n, len) = rest.number(4)?;
                    self.p.year = if len <= 2 {
                        n + if n < 70 { 2000 } else { 1900 }
                    } else {
                        n
                    };
                }
                'y' => {
                    let n = rest.number(2)?.0;
                    self.p.year = n + if n < 70 { 2000 } else { 1900 };
                }
                'm' | 'c' => self.p.month = rest.number(2)?.0,
                'M' => self.p.month = rest.name(&MONTHS, usize::MAX)? + 1,
                'b' => self.p.month = rest.short_name(&SHORT_MONTHS, &MONTHS)? + 1,
                'd' | 'e' => self.p.day = rest.number(2)?.0,
                'D' => {
                    self.p.day = rest.number(2)?.0;
                    let mut left = rest.0.chars();
                    left.by_ref().take(2).for_each(drop);
                    rest.0 = left.as_str();
                }
                'H' | 'k' => self.p.hour = rest.number(2)?.0,
                'h' | 'I' | 'l' => {
                    self.p.hour = rest.number(2)?.0;
                    self.twelve = true;
                }
                'i' => self.p.minute = rest.number(2)?.0,
                'S' | 's' => self.p.second = rest.number(2)?.0,
                'f' => {
                    let (n, len) = rest.number(6)?;
                    self.p.micro = n * 10u32.pow(6 - len as u32);
                }
                'p' if self.twelve => self.pm |= rest.half_of_day()?,
                'r' => self.read_time(rest, &TIME_OF_12_HOURS)?,
                'T' => self.read_time(rest, &TIME_OF_24_HOURS)?,
                'a' => self.weekday = Some(rest.short_name(&SHORT_DAYS, &DAYS)?),
                'W' => self.weekday = Some(rest.name(&DAYS, usize::MAX)?),
                'w' => {
                    let n = rest.number(1)?.0;
                    if n > 6 {
                        return None;
                    }
                    self.weekday = Some((n + 6) % 7);
                }
                'j' => self.yearday = Some(rest.number(3)?.0),
                spec @ ('U' | 'u' | 'V' | 'v') => {
                    let n = rest.number(2)?.0;
                    self.sunday_week = matches!(spec, 'U' | 'V');
                    self.strict_week = matches!(spec, 'V' | 'v');
                    if n > 53 || (self.strict_week && n == 0) {
                        return None;
                    }
                    self.week = Some(n);
                }
                spec @ ('X' | 'x') => {
                    self.week_year = Some((rest.number(4)?.0, spec == 'X'));
                }
                '.' => rest.skip(|c| c.is_ascii_punctuation()),
                '@' => rest.skip(|c| c.is_ascii_alphabetic()),
                '#' => rest.skip(|c| c.is_ascii_digit()),
                _ => return None,
            }
        }
        Some(())
    }

    /// Reads a time, which counts as a format of its own.
    fn read_time(&mut self, rest: &mut Rest<'t>, format: &[FormatPart]) -> Option<()> {
        let start = rest.0;
        let mut time = Fields {
            p: self.p,
            ..Fields::default()
        };
        let read = time.read(rest, format).and_then(|()| time.settle_hour());
        if read.is_none() {
            self.no_time = Some(start);
        }
        self.p = time.p;
        read
    }

    fn settle_hour(&mut self) -> Option<()> {
        if self.twelve {
            if !(1..=12).contains(&self.p.hour) {
                return None;
            }
            self.p.hour = self.p.hour % 12 + if self.pm { 12 } else { 0 };
        }
        Some(())
    }
}

/// Reads `text`. An error is the kind of value that was wanted and the text that is none.
fn str_to_date<'t>(text: &'t str, format: &[FormatPart]) -> Result<Read, (&'static str, &'t str)> {
    let mut rest = Rest(text);
    let mut fields = Fields::default();
    let read = fields.read(&mut rest, format);
    read.and_then(|()| finish(&mut fields, rest))
        .ok_or_else(|| {
            fields
                .no_time
                .map_or(("datetime", text), |text| ("time", text))
        })
}

/// The date and time of what was read, `rest` being left over.
fn finish(fields: &mut Fields<'_>, mut rest: Rest<'_>) -> Option<Read> {
    fields.settle_hour()?;
    let mut r = Read {
        p: fields.p,
        truncated: false,
    };
    let (weekday, week, week_year) = (fields.weekday, fields.week, fields.week_year);
    let (sunday_week, strict_week) = (fields.sunday_week, fields.strict_week);
    rest.skip_spaces();
    r.truncated = !rest.0.is_empty();
    let mut days = None;
    if let Some(n) = fields.yearday.filter(|&n| n > 0) {
        days = Some(first_day(r.p.year)? + i64::from(n) - 1);
    }
    if let (Some(week), Some(weekday)) = (week, weekday) {
        // `%V` and `%v` need the matching year, `%U` and `%u` must not have one.
        let year = match week_year {
            Some((year, sunday)) if strict_week && sunday == sunday_week => year,
            None if !strict_week => r.p.year,
            _ => return None,
        };
        let first = first_day(year)?;
        // The first day of week 1, and the offset of the day within a week.
        let (start_day, offset) = if sunday_week {
            ((weekday_of(first) + 1) % 7, (i64::from(weekday) + 1) % 7)
        } else {
            (weekday_of(first), i64::from(weekday))
        };
        let first_week = if sunday_week {
            (7 - start_day) % 7
        } else if start_day <= 3 {
            -start_day
        } else {
            7 - start_day
        };
        days = Some(first + first_week + (i64::from(week) - 1) * 7 + offset);
    }
    if let Some(days) = days {
        (r.p.year, r.p.month, r.p.day) = match days + EPOCH_DAY {
            ..=0 => return None,
            // MySQL has no dates for the days of year 0.
            1..=365 => (0, 0, 0),
            _ => {
                let date = date_parts(days);
                (date.year, date.month, date.day)
            }
        };
    }
    if r.p.year > 9999 || r.p.month > 12 || r.p.hour > 23 || r.p.minute > 59 || r.p.second > 59 {
        return None;
    }
    // A full date must be one of the calendar; without a month or in a time, any day will do.
    if r.p.month > 0
        && r.p.day > 0
        && (u32::from(days_in_month(r.p.year as i32, r.p.month as u8)) < r.p.day
            // Year 0 is no leap year.
            || (r.p.year, r.p.month, r.p.day) == (0, 2, 29))
    {
        return None;
    }
    Some(r)
}

fn eval_str_to_date<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (value, fmt) = (call.text_value(0)?, call.value(1)?);
    if matches!(value, EvalValue::Null) || matches!(fmt, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let is_constant = matches!(call.args[1].kind, ExprKind::StrLit(_))
        || constant_format(&call.args[1], call.ctx, call.params).is_some();
    Ok(DateFormat::new(&eval_value_text(&fmt), is_constant).read(&value, call.ctx))
}

/// The format of a `STR_TO_DATE` that is the same for all rows, which decides the type.
pub(in crate::exec) fn constant_format(
    expr: &Expr<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Option<String> {
    if let ExprKind::StrLit(s) = &expr.kind {
        return Some(s.to_string());
    }
    // `(SELECT '%Y')` is its result.
    if let ExprKind::ScalarSubquery(query) = &expr.kind
        && let QueryBody::Select(select) = &**query
        && let SelectStmt {
            from: None,
            where_clause: None,
            having: None,
            limit: None,
            ..
        } = &**select
        && let [SelectProjectionItem::Expr { expr, .. }] = select.projection.as_slice()
    {
        return constant_format(expr, ctx, params);
    }
    if scan::varies(expr) || scan::expr_any(expr, &|k| matches!(k, ExprKind::Placeholder(_))) {
        return None;
    }
    let value = eval_scalar_expr_with_store(expr, None, ctx, params, "field list", false).ok()?;
    (value != Value::Null).then(|| eval_value_to_string(&value_to_eval(&value)))
}

fn eval_format<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.value(0)?;
    let fmt = call.value(1)?;
    if matches!(value, EvalValue::Null) || matches!(fmt, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let fmt = eval_value_to_string(&fmt);
    if fmt.is_empty() {
        return Ok(EvalValue::Null);
    }
    let out = if call.name.eq_ignore_ascii_case("TIME_FORMAT") {
        time_of(call, &value).and_then(|t| {
            let (neg, hours, minute, second, micro) = time_to_parts(t.micros);
            let p = Parsed {
                minute: minute.into(),
                second: second.into(),
                micro,
                ..Parsed::default()
            };
            format(&p, &fmt, Some((neg, hours)))
        })
    } else {
        datetime_of(&value, call.ctx).and_then(|p| format(&p, &fmt, None))
    };
    Ok(out.map_or(EvalValue::Null, text_value))
}

fn get_format<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let ExprKind::StrLit(kind) = &call.args[0].kind else {
        return Ok(EvalValue::Null);
    };
    let row = match &**kind {
        "DATE" => ["%m.%d.%Y", "%Y-%m-%d", "%Y-%m-%d", "%d.%m.%Y", "%Y%m%d"],
        "TIME" => ["%h:%i:%s %p", "%H:%i:%s", "%H:%i:%s", "%H.%i.%s", "%H%i%s"],
        _ => [
            "%Y-%m-%d %H.%i.%s",
            "%Y-%m-%d %H:%i:%s",
            "%Y-%m-%d %H:%i:%s",
            "%Y-%m-%d %H.%i.%s",
            "%Y%m%d%H%i%s",
        ],
    };
    let locale = call.value(1)?;
    if matches!(locale, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let locale = eval_value_to_string(&locale);
    Ok(["USA", "JIS", "ISO", "EUR", "INTERNAL"]
        .iter()
        .position(|l| l.eq_ignore_ascii_case(&locale))
        .map_or(EvalValue::Null, |i| EvalValue::Text(Cow::Borrowed(row[i]))))
}

// ---------------------------------------------------------------------------
// Parts of a date or time
// ---------------------------------------------------------------------------

/// A number that a function such as `YEAR` takes from a date and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::exec) enum DatePart {
    Year,
    Month,
    Day,
    Quarter,
    DayOfYear,
    DayOfWeek,
    Weekday,
    ToDays,
    Hour,
    Minute,
    Second,
}

impl DatePart {
    pub(in crate::exec) fn of(function: &str) -> Option<Self> {
        const PARTS: [(&str, DatePart); 12] = [
            ("YEAR", DatePart::Year),
            ("MONTH", DatePart::Month),
            ("DAY", DatePart::Day),
            ("DAYOFMONTH", DatePart::Day),
            ("QUARTER", DatePart::Quarter),
            ("DAYOFYEAR", DatePart::DayOfYear),
            ("DAYOFWEEK", DatePart::DayOfWeek),
            ("WEEKDAY", DatePart::Weekday),
            ("TO_DAYS", DatePart::ToDays),
            ("HOUR", DatePart::Hour),
            ("MINUTE", DatePart::Minute),
            ("SECOND", DatePart::Second),
        ];
        let known = PARTS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(function));
        known.map(|&(_, part)| part)
    }

    /// The part of a time in microseconds since 1970 from the year 1 to 9999, `None` outside.
    #[inline]
    pub(in crate::exec) fn of_micros(self, us: i64) -> Option<i64> {
        let days = us.div_euclid(MICROS_PER_DAY);
        let seconds = || us.rem_euclid(MICROS_PER_DAY) / MICROS_PER_SEC;
        if !(MIN_DAY..=MAX_DAY).contains(&days) {
            return None;
        }
        let ymd = || days_to_ymd(days as i32);
        Some(match self {
            Self::Year => ymd().0.into(),
            Self::Month => ymd().1.into(),
            Self::Day => ymd().2.into(),
            Self::Quarter => ymd().1.div_ceil(3).into(),
            Self::DayOfYear => days - i64::from(ymd_to_days(ymd().0, 1, 1)?) + 1,
            Self::DayOfWeek => (weekday_of(days) + 1) % 7 + 1,
            Self::Weekday => weekday_of(days),
            Self::ToDays => days + EPOCH_DAY,
            Self::Hour => seconds() / 3600,
            Self::Minute => seconds() / 60 % 60,
            Self::Second => seconds() % 60,
        })
    }
}

/// `0001-01-01` and `9999-12-31` in days since 1970.
const MIN_DAY: i64 = -719_162;
const MAX_DAY: i64 = 2_932_896;

fn date_part<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.value(0)?;
    let micros = match value {
        EvalValue::Date(d) => Some(i64::from(d) * MICROS_PER_DAY),
        EvalValue::DateTime(us) => Some(us),
        _ => None,
    };
    if let Some(micros) = micros {
        let part = DatePart::of(call.name);
        if let Some(n) = part.and_then(|part| part.of_micros(micros)) {
            // As in MySQL, only the year is unsigned.
            return Ok(if part == Some(DatePart::Year) {
                EvalValue::UInt(n as u64)
            } else {
                EvalValue::Int(n.into())
            });
        }
    }
    let Some(p) = datetime_of(&value, call.ctx) else {
        return Ok(EvalValue::Null);
    };
    let days = days_of(&p);
    let name = call.name.to_ascii_uppercase();
    Ok(match name.as_str() {
        "YEAR" => EvalValue::UInt(p.year.into()),
        "MONTH" => EvalValue::Int(p.month.into()),
        "DAY" | "DAYOFMONTH" => EvalValue::Int(p.day.into()),
        "QUARTER" => EvalValue::Int(p.month.div_ceil(3).into()),
        "DAYOFYEAR" => EvalValue::Int(day_of_year(&p).into()),
        "DAYOFWEEK" => EvalValue::Int(((weekday_of(days) + 1) % 7 + 1).into()),
        "WEEKDAY" => EvalValue::Int(weekday_of(days).into()),
        "DAYNAME" => EvalValue::Text(Cow::Borrowed(DAYS[weekday_of(days) as usize])),
        "MONTHNAME" => EvalValue::Text(Cow::Borrowed(MONTHS[p.month as usize - 1])),
        "DATE" => EvalValue::Date(days as i32),
        "TO_DAYS" => EvalValue::Int((days + EPOCH_DAY).into()),
        "TO_SECONDS" => {
            let us = p.micros().unwrap_or(0) + EPOCH_DAY * MICROS_PER_DAY;
            EvalValue::Int((us / MICROS_PER_SEC).into())
        }
        "LAST_DAY" => {
            let last = days_in_month(p.year as i32, p.month as u8);
            EvalValue::Date((days + i64::from(last) - i64::from(p.day)) as i32)
        }
        _ => EvalValue::Int(week_of(&p, 3).0.into()),
    })
}

fn week<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let p = datetime_arg(call, 0)?;
    let mode = if call.args.len() > 1 {
        int_value(call, 1)?.unwrap_or(0)
    } else if call.name.eq_ignore_ascii_case("YEARWEEK") {
        0
    } else {
        i128::from(crate::stmt_env::get().week_format)
    };
    let Some(p) = p else {
        return Ok(EvalValue::Null);
    };
    if call.name.eq_ignore_ascii_case("YEARWEEK") {
        let (week, year) = week_of(&p, mode | 2);
        int(year * 100 + week)
    } else {
        int(week_of(&p, mode).0)
    }
}

fn time_part<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.value(0)?;
    // A string that is a date and time gives its time of day.
    let Some(t) = time_of(call, &value) else {
        return Ok(EvalValue::Null);
    };
    let (neg, h, m, s, micro) = time_to_parts(t.micros);
    let name = call.name.to_ascii_uppercase();
    int(match name.as_str() {
        "HOUR" => h.into(),
        "MINUTE" => m.into(),
        "SECOND" => s.into(),
        "MICROSECOND" => micro.into(),
        "TIME_TO_SEC" => {
            let total = i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s);
            if neg { -total } else { total }
        }
        _ => return Ok(EvalValue::Time(t.micros)),
    })
}

fn extract<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let unit = unit_arg(call);
    let value = call.value(1)?;
    if matches!(value, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    // `(negative, year, month, day, hour, minute, second, micro)`.
    let parts = if unit.has_time_field()
        && (!unit.has_date_field() || matches!(value, EvalValue::Time(_)))
    {
        time_of(call, &value).map(|t| {
            let (neg, h, m, s, micro) = time_to_parts(t.micros);
            (neg, [0, 0, 0, h, m.into(), s.into(), micro])
        })
    } else {
        datetime_of(&value, call.ctx).map(|p| {
            let fields = [p.year, p.month, p.day, p.hour, p.minute, p.second, p.micro];
            (false, fields)
        })
    };
    let Some((neg, [y, mo, d, h, mi, s, us])) = parts else {
        return Ok(EvalValue::Null);
    };
    let [y, mo, d, h, mi, s, us] = [y, mo, d, h, mi, s, us].map(i64::from);
    let value = match unit {
        IntervalUnit::Year => y,
        IntervalUnit::Quarter => (mo + 2) / 3,
        IntervalUnit::Month => mo,
        IntervalUnit::Week => {
            let p = Parsed {
                year: y as u32,
                month: mo as u32,
                day: d as u32,
                ..Parsed::default()
            };
            week_of(&p, crate::stmt_env::get().week_format.into()).0
        }
        IntervalUnit::Day => d,
        IntervalUnit::Hour => h,
        IntervalUnit::Minute => mi,
        IntervalUnit::Second => s,
        IntervalUnit::Microsecond => us,
        IntervalUnit::YearMonth => y * 100 + mo,
        IntervalUnit::DayHour => d * 100 + h,
        IntervalUnit::DayMinute => (d * 100 + h) * 100 + mi,
        IntervalUnit::DaySecond => ((d * 100 + h) * 100 + mi) * 100 + s,
        IntervalUnit::DayMicrosecond => (((d * 100 + h) * 100 + mi) * 100 + s) * 1_000_000 + us,
        IntervalUnit::HourMinute => h * 100 + mi,
        IntervalUnit::HourSecond => (h * 100 + mi) * 100 + s,
        IntervalUnit::HourMicrosecond => ((h * 100 + mi) * 100 + s) * 1_000_000 + us,
        IntervalUnit::MinuteSecond => mi * 100 + s,
        IntervalUnit::MinuteMicrosecond => (mi * 100 + s) * 1_000_000 + us,
        IntervalUnit::SecondMicrosecond => s * 1_000_000 + us,
    };
    int(if neg { -value } else { value })
}

// ---------------------------------------------------------------------------
// Building dates and times
// ---------------------------------------------------------------------------

fn from_days<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let Some(n) = int_value(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    if n >= 3_652_500 {
        // The zero date in MySQL.
        return Ok(EvalValue::Null);
    }
    if n > 3_652_424 {
        call.warn(1441, "Datetime function: from_days field overflow".into());
        return Ok(EvalValue::Null);
    }
    // MySQL has no dates in year 0.
    Ok(if n < 366 {
        EvalValue::Text(Cow::Borrowed("0000-00-00"))
    } else {
        EvalValue::Date((n as i64 - EPOCH_DAY) as i32)
    })
}

fn makedate<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (year, day) = (int_value(call, 0)?, int_value(call, 1)?);
    let (Some(mut year), Some(day)) = (year, day) else {
        return Ok(EvalValue::Null);
    };
    if day <= 0 || !(0..=9999).contains(&year) || day > 3_652_424 {
        return Ok(EvalValue::Null);
    }
    if year < 70 {
        year += 2000;
    } else if year < 100 {
        year += 1900;
    }
    let first = ymd_to_days(year as i32, 1, 1).map_or(0, i64::from);
    let days = first + day as i64 - 1;
    let last = ymd_to_days(9999, 12, 31).map_or(0, i64::from);
    Ok(if days > last {
        EvalValue::Null
    } else {
        EvalValue::Date(days as i32)
    })
}

fn maketime<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (hour, minute) = (int_value(call, 0)?, int_value(call, 1)?);
    let second = call.number(2)?;
    let (Some(hour), Some(minute)) = (hour, minute) else {
        return Ok(EvalValue::Null);
    };
    let second = match second {
        EvalValue::Null => return Ok(EvalValue::Null),
        v => split_number(&v).unwrap_or_else(|| split_f64(call.real(2, &v)).unwrap_or((0, 0))),
    };
    let (second, micro) = second;
    if !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Ok(EvalValue::Null);
    }
    let micros = hour
        .unsigned_abs()
        .min(1000)
        .cast_signed()
        .saturating_mul(3600)
        .saturating_add(minute * 60 + second)
        * i128::from(MICROS_PER_SEC)
        + i128::from(micro);
    if micros > i128::from(MAX_TIME) {
        truncated_time(call, &format!("{hour}:{minute:02}:{second:02}"));
    }
    let micros = micros.min(i128::from(MAX_TIME)) as i64;
    Ok(EvalValue::Time(if hour < 0 { -micros } else { micros }))
}

fn sec_to_time<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.number(0)?;
    let micros = match &value {
        EvalValue::Null => return Ok(EvalValue::Null),
        v => match split_number(v) {
            Some((int, micro)) => {
                let negative = eval_as_f64(v).is_some_and(|f| f < 0.0);
                let micro = i128::from(micro) * if negative { -1 } else { 1 };
                int.saturating_mul(1_000_000).saturating_add(micro)
            }
            None => (call.real(0, v) * 1e6) as i128,
        },
    };
    let limit = i128::from(MAX_TIME);
    if micros.abs() > limit {
        truncated_time(call, &eval_value_to_string(&value));
    }
    Ok(EvalValue::Time(micros.clamp(-limit, limit) as i64))
}

fn period<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (a, b) = (int_value(call, 0)?, int_value(call, 1)?);
    let (Some(a), Some(b)) = (a, b) else {
        return Ok(EvalValue::Null);
    };
    let wrong = || {
        SqlError::new(
            ErrorCategory::TypeError,
            1210,
            "HY000",
            format!("Incorrect arguments to {}", call.name.to_ascii_lowercase()),
            Some(call.span),
        )
    };
    // Months since year 0 of a period `YYMM` or `YYYYMM`.
    let months = |p: i128| -> Result<i128, SqlError> {
        if p <= 0 || !(1..=12).contains(&(p % 100)) || p > 1_000_000_000 {
            return Err(wrong());
        }
        let mut year = p / 100;
        if year < 70 {
            year += 2000;
        } else if year < 100 {
            year += 1900;
        }
        Ok(year * 12 + p % 100 - 1)
    };
    Ok(EvalValue::Int(
        if call.name.eq_ignore_ascii_case("PERIOD_DIFF") {
            months(a)? - months(b)?
        } else {
            let total = months(a)? + b;
            total.div_euclid(12) * 100 + total.rem_euclid(12) + 1
        },
    ))
}

// ---------------------------------------------------------------------------
// Time zones and the epoch
// ---------------------------------------------------------------------------

/// The last instant a `TIMESTAMP` or `FROM_UNIXTIME` can hold.
const MAX_UNIX_US: i64 = 32_536_771_199_999_999;

fn from_unixtime<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.number(0)?;
    let fmt = if call.args.len() > 1 {
        Some(call.value(1)?)
    } else {
        None
    };
    let micros = match &value {
        EvalValue::Null => return Ok(EvalValue::Null),
        v => match split_number(v) {
            Some((int, micro)) if int >= 0 && eval_as_f64(v).is_none_or(|f| f >= 0.0) => int
                .saturating_mul(1_000_000)
                .saturating_add(i128::from(micro)),
            Some(_) => -1,
            None => (call.real(0, v) * 1e6) as i128,
        },
    };
    if !(0..=i128::from(MAX_UNIX_US)).contains(&micros) {
        return Ok(EvalValue::Null);
    }
    let local = micros as i64 + session_offset_us(call.ctx);
    Ok(match fmt {
        None => EvalValue::DateTime(local),
        Some(EvalValue::Null) => EvalValue::Null,
        Some(f) => {
            let f = eval_value_to_string(&f);
            let out = format(&parts_of(local), &f, None).filter(|_| !f.is_empty());
            out.map_or(EvalValue::Null, text_value)
        }
    })
}

fn unix_timestamp<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    if call.args.is_empty() {
        return int(utc_now(call.ctx).div_euclid(MICROS_PER_SEC));
    }
    let value = call.value(0)?;
    if matches!(value, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let types = call.arg_types()?;
    let fsp = argument_fsp(&types[0]);
    let utc = datetime_of(&value, call.ctx)
        .and_then(|p| p.micros())
        .map(|us| us - session_offset_us(call.ctx))
        // The first second is 0.
        .filter(|us| (MICROS_PER_SEC..=MAX_UNIX_US).contains(us))
        .unwrap_or(0);
    if fsp == 0 {
        return int(utc / MICROS_PER_SEC);
    }
    let unscaled = i128::from(utc) / 10i128.pow(6 - u32::from(fsp));
    Ok(EvalValue::Decimal(DecimalVal::new(unscaled, fsp)))
}

/// The offset of a time zone name: `SYSTEM` or `[+-]HH:MM`. Named zones are unknown.
fn zone_offset(name: &str) -> Option<i64> {
    if name.eq_ignore_ascii_case("SYSTEM") {
        return Some(0);
    }
    let (sign, rest) = match name.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, name.strip_prefix('+')?),
    };
    let (h, m) = rest.split_once(':')?;
    let digits = |s: &str| (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) {
        return None;
    }
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    let minutes = sign * (h * 60 + m);
    (m < 60 && (-13 * 60 - 59..=14 * 60).contains(&minutes))
        .then_some(minutes * 60 * MICROS_PER_SEC)
}

fn convert_tz<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let value = call.value(0)?;
    let (from, to) = (call.value(1)?, call.value(2)?);
    if [&value, &from, &to]
        .iter()
        .any(|v| matches!(v, EvalValue::Null))
    {
        return Ok(EvalValue::Null);
    }
    let Some(us) = datetime_of(&value, call.ctx).and_then(|p| p.micros()) else {
        return Ok(EvalValue::Null);
    };
    let (Some(from), Some(to)) = (
        zone_offset(&eval_value_to_string(&from)),
        zone_offset(&eval_value_to_string(&to)),
    ) else {
        return Ok(EvalValue::Null);
    };
    // A value outside the range of `TIMESTAMP` is returned as it is.
    let utc = us - from;
    Ok(EvalValue::DateTime(
        if (MICROS_PER_SEC..=MAX_UNIX_US).contains(&utc) {
            utc + to
        } else {
            us
        },
    ))
}

// ---------------------------------------------------------------------------
// Arithmetic
// ---------------------------------------------------------------------------

fn clamped_time<'a>(call: &Call<'_, '_, '_, '_, '_>, micros: i64) -> EvalValue<'a> {
    if micros.unsigned_abs() > MAX_TIME.unsigned_abs() {
        let (neg, h, m, s, _) = time_to_parts(micros);
        let sign = if neg { "-" } else { "" };
        truncated_time(call, &format!("{sign}{h:02}:{m:02}:{s:02}"));
    }
    EvalValue::Time(micros.clamp(-MAX_TIME, MAX_TIME))
}

/// The date and time that a string or number of that length stands for, instead of a duration.
fn reads_as_datetime(v: &EvalValue<'_>) -> Option<Parsed> {
    let read = match v {
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => None,
        EvalValue::Text(s) => temporal::parse_date_with_time(s),
        v => split_number(v)
            .filter(|&(n, _)| n >= 10_000_000_000)
            .and_then(|(n, micro)| {
                temporal::datetime_from_number(n).map(|p| Parsed { micro, ..p })
            }),
    };
    read.filter(|p| p.micros().is_some())
}

fn add_time<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (first, second) = (call.value(0)?, call.value(1)?);
    if matches!(first, EvalValue::Null) || matches!(second, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    // The second argument is a duration, never a date.
    if matches!(second, EvalValue::Date(_) | EvalValue::DateTime(_))
        || reads_as_datetime(&second).is_some()
    {
        return Ok(EvalValue::Null);
    }
    let Some(delta) = time_of(call, &second) else {
        return Ok(EvalValue::Null);
    };
    let delta = if call.name.eq_ignore_ascii_case("SUBTIME") {
        -delta.micros
    } else {
        delta.micros
    };
    let base = match &first {
        EvalValue::Date(d) => Some(i64::from(*d) * MICROS_PER_DAY),
        EvalValue::DateTime(us) => Some(*us),
        v => reads_as_datetime(v).and_then(|p| p.micros()),
    };
    let text = !matches!(
        first,
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_)
    );
    if let Some(base) = base {
        let out = base + delta;
        if parts_of(out).year > 9999 || out < 0 && parts_of(out).year == 0 {
            call.warn(1441, "Datetime function: add_time field overflow".into());
            return Ok(EvalValue::Null);
        }
        return Ok(if text {
            text_value(format_datetime(out))
        } else {
            EvalValue::DateTime(out)
        });
    }
    let Some(base) = time_of(call, &first) else {
        return Ok(EvalValue::Null);
    };
    let out = clamped_time(call, base.micros + delta);
    Ok(match out {
        EvalValue::Time(us) if text => text_value(format_time(us)),
        out => out,
    })
}

fn time_diff<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (first, second) = (call.value(0)?, call.value(1)?);
    if matches!(first, EvalValue::Null) || matches!(second, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let as_datetime = |v: &EvalValue<'_>| match v {
        EvalValue::Date(d) => Some(i64::from(*d) * MICROS_PER_DAY),
        EvalValue::DateTime(us) => Some(*us),
        v => reads_as_datetime(v).and_then(|p| p.micros()),
    };
    // MySQL takes a date from a date only.
    let is_date = |v: &EvalValue<'_>| matches!(v, EvalValue::Date(_));
    Ok(match (as_datetime(&first), as_datetime(&second)) {
        (Some(a), Some(b)) if is_date(&first) == is_date(&second) => clamped_time(call, a - b),
        (None, None) => {
            let (a, b) = (time_of(call, &first), time_of(call, &second));
            match (a, b) {
                (Some(a), Some(b)) => clamped_time(call, a.micros - b.micros),
                _ => EvalValue::Null,
            }
        }
        _ => EvalValue::Null,
    })
}

fn date_diff<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let (a, b) = (datetime_arg(call, 0)?, datetime_arg(call, 1)?);
    match (a, b) {
        (Some(a), Some(b)) => int(days_of(&a) - days_of(&b)),
        _ => Ok(EvalValue::Null),
    }
}

/// `TIMESTAMP(a [, b])`: `a` as a date and time, plus the duration `b`.
fn timestamp<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let a = datetime_arg(call, 0)?;
    let b = if call.args.len() > 1 {
        let v = call.value(1)?;
        if reads_as_datetime(&v).is_some()
            || matches!(v, EvalValue::Date(_) | EvalValue::DateTime(_))
        {
            return Ok(EvalValue::Null);
        }
        match time_of(call, &v) {
            Some(t) => t.micros,
            None => return Ok(EvalValue::Null),
        }
    } else {
        0
    };
    Ok(match a.and_then(|p| p.micros()) {
        Some(us) if parts_of(us + b).year <= 9999 => EvalValue::DateTime(us + b),
        _ => EvalValue::Null,
    })
}

fn timestamp_add<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let unit = unit_arg(call);
    let (amount, base) = (call.value(1)?, call.value(2)?);
    Ok(date_add(&base, &amount, unit, true, call.ctx))
}

fn timestamp_diff<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let unit = unit_arg(call);
    let Some(a) = datetime_arg(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    let Some(b) = datetime_arg(call, 2)? else {
        return Ok(EvalValue::Null);
    };
    let (Some(x), Some(y)) = (a.micros(), b.micros()) else {
        return Ok(EvalValue::Null);
    };
    let months = match unit {
        IntervalUnit::Year => Some(12),
        IntervalUnit::Quarter => Some(3),
        IntervalUnit::Month => Some(1),
        _ => None,
    };
    let Some(size) = months else {
        return int((i128::from(y - x) / unit_micros(unit)) as i64);
    };
    // Whole months from the earlier to the later one.
    let (sign, lo, hi, lo_us, hi_us) = if x <= y {
        (1, a, b, x, y)
    } else {
        (-1, b, a, y, x)
    };
    let mut n =
        (i64::from(hi.year) - i64::from(lo.year)) * 12 + i64::from(hi.month) - i64::from(lo.month);
    if (hi.day, hi_us.rem_euclid(MICROS_PER_DAY)) < (lo.day, lo_us.rem_euclid(MICROS_PER_DAY)) {
        n -= 1;
    }
    int(sign * (n / size))
}

// ---------------------------------------------------------------------------
// The current time
// ---------------------------------------------------------------------------

fn now<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError> {
    let fsp = match call.args.first().map(|a| &a.kind) {
        Some(ExprKind::IntLit(n)) => (*n).clamp(0, 6) as u8,
        _ => 0,
    };
    let name = call.name.to_ascii_uppercase();
    let local = local_now(call.ctx);
    let time =
        |us: i64| EvalValue::Time(truncate_time_us_to_fsp(us.rem_euclid(MICROS_PER_DAY), fsp));
    let day = |us: i64| EvalValue::Date(us.div_euclid(MICROS_PER_DAY) as i32);
    let at = |us: i64| EvalValue::DateTime(truncate_datetime_us_to_fsp(us, fsp));
    Ok(match name.as_str() {
        "CURDATE" | "CURRENT_DATE" => day(local),
        "CURTIME" | "CURRENT_TIME" => time(local),
        "UTC_DATE" => day(utc_now(call.ctx)),
        "UTC_TIME" => time(utc_now(call.ctx)),
        "UTC_TIMESTAMP" => at(utc_now(call.ctx)),
        "SYSDATE" => at(current_utc_datetime_us_precise() + session_offset_us(call.ctx)),
        _ => at(local),
    })
}

// ---------------------------------------------------------------------------
// Casts and precision
// ---------------------------------------------------------------------------

/// `us` rounded half away from zero to `fsp` digits, or cut in the mode
/// `TIME_TRUNCATE_FRACTIONAL`.
pub(in crate::exec) fn round_to(us: i64, fsp: u8) -> i64 {
    let step = 10i64.pow(6 - u32::from(fsp.min(6)));
    let env = crate::stmt_env::get();
    if env.time_truncate && !env.stored_expression {
        return us - us % step;
    }
    let half = if us < 0 { -(step / 2) } else { step / 2 };
    (us + half) / step * step
}

pub(in crate::exec) fn cast_date<'a>(v: &EvalValue<'_>, ctx: EvalCtx<'_>) -> EvalValue<'a> {
    datetime_of(v, ctx).map_or(EvalValue::Null, |p| EvalValue::Date(days_of(&p) as i32))
}

pub(in crate::exec) fn cast_datetime<'a>(
    v: &EvalValue<'_>,
    fsp: u8,
    ctx: EvalCtx<'_>,
) -> EvalValue<'a> {
    let us = datetime_of(v, ctx).and_then(|p| p.micros());
    us.map_or(EvalValue::Null, |us| EvalValue::DateTime(round_to(us, fsp)))
}

pub(in crate::exec) fn cast_time<'a>(
    v: &EvalValue<'_>,
    fsp: u8,
    ctx: EvalCtx<'_>,
) -> EvalValue<'a> {
    let us = match v {
        EvalValue::Time(us) => Some(*us),
        EvalValue::DateTime(us) => Some(us.rem_euclid(MICROS_PER_DAY)),
        EvalValue::Date(_) => Some(0),
        v => {
            // A number above the range is no time; a string is clipped to the range.
            let above = |n: i128, t: &temporal::ParsedTime| {
                t.truncated && n.unsigned_abs() > (temporal::MAX_TIME_NUMBER)
            };
            let t = match split_number(v) {
                Some((n, micro)) => temporal::time_from_number(n, micro).filter(|t| !above(n, t)),
                None => temporal::parse_time(&eval_value_to_string(v)),
            };
            if t.is_none_or(|t| t.truncated) {
                let text = eval_value_to_string(v);
                ctx.config
                    .functions
                    .warn(1292, format!("Truncated incorrect time value: '{text}'"));
            }
            t.map(|t| t.micros)
        }
    };
    us.map_or(EvalValue::Null, |us| EvalValue::Time(round_to(us, fsp)))
}

pub(in crate::exec) fn is_time_function(name: &str) -> bool {
    FUNCTIONS
        .iter()
        .any(|f| f.names.iter().any(|n| name.eq_ignore_ascii_case(n)))
}

/// The text of a temporal value with exactly `fsp` fractional digits.
pub(in crate::exec) fn with_precision(mut text: String, fsp: u8) -> String {
    let dot = text.find('.');
    let whole = dot.unwrap_or(text.len());
    if fsp == 0 {
        text.truncate(whole);
    } else {
        if dot.is_none() {
            text.push_str(".000000");
        }
        text.truncate(whole + 1 + usize::from(fsp.min(6)));
    }
    text
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// The fractional digits a temporal result takes from an argument.
pub(super) fn argument_fsp(a: &ArgType<'_, '_>) -> u8 {
    if let ExprKind::StrLit(s) = &a.expr.kind {
        let datetime = temporal::parse_datetime(s);
        if datetime.is_none() && temporal::parse_time(s).is_none() {
            return 6;
        }
        return s
            .rsplit_once('.')
            .filter(|_| datetime.is_some_and(|p| p.has_time) || s.contains(':'))
            .map_or(0, |(_, f)| {
                f.bytes().take_while(u8::is_ascii_digit).count().min(6) as u8
            });
    }
    match a.col {
        ColumnType::Time | ColumnType::DateTime | ColumnType::Timestamp => a.fsp,
        ColumnType::Date => 0,
        ColumnType::Decimal { scale, .. } => scale.min(6),
        ColumnType::Float | ColumnType::Double => 6,
        ColumnType::Varchar(_) | ColumnType::Char(_) | ColumnType::Text => 6,
        ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob => 6,
        ColumnType::Enum | ColumnType::Set => 6,
        _ => 0,
    }
}

/// The fractional digits a result takes from an argument that is read as a number.
fn number_fsp(a: &ArgType<'_, '_>) -> u8 {
    match a.expr.kind {
        ExprKind::StrLit(_) => 6,
        _ => argument_fsp(a),
    }
}

fn datetime_type(fsp: u8, not_null: bool) -> ResultType {
    ResultType::new(ColumnType::DateTime, not_null)
        .len(19 + if fsp > 0 { u32::from(fsp) + 1 } else { 0 })
        .decimals(fsp)
}

fn time_type(fsp: u8, not_null: bool) -> ResultType {
    ResultType::new(ColumnType::Time, not_null)
        .len(10 + if fsp > 0 { u32::from(fsp) + 1 } else { 0 })
        .decimals(fsp)
}

fn max_fsp(a: &[ArgType<'_, '_>]) -> u8 {
    a.iter().map(argument_fsp).max().unwrap_or(0)
}

/// The type of a result that is temporal for temporal arguments and a string for others.
fn like_first(a: &ArgType<'_, '_>, fsp: u8) -> Result<ResultType, SqlError> {
    Ok(match a.col {
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
            datetime_type(fsp, false)
        }
        ColumnType::Time => time_type(fsp, false),
        _ => ResultType::new(ColumnType::Char(29), false),
    })
}

fn precision(a: &[ArgType<'_, '_>]) -> Result<u8, SqlError> {
    match a.first().map(|a| &a.expr.kind) {
        None => Ok(0),
        Some(ExprKind::IntLit(n)) if (0..=6).contains(n) => Ok(*n as u8),
        Some(ExprKind::IntLit(n)) => Err(SqlError::new(
            ErrorCategory::TypeError,
            1426,
            "42000",
            format!("Too-big precision {n} specified for 'now'. Maximum is 6."),
            Some(a[0].expr.span),
        )),
        Some(_) => Err(SqlError::syntax(
            "The precision must be an integer",
            Some(a[0].expr.span),
        )),
    }
}

fn number(digits: u32) -> Result<ResultType, SqlError> {
    Ok(ResultType::int(digits, false))
}

fn date_type() -> Result<ResultType, SqlError> {
    Ok(ResultType::new(ColumnType::Date, false).len(10))
}

const fn pure(
    names: &'static [&'static str],
    min_args: usize,
    max_args: usize,
    result: fn(&[ArgType<'_, '_>]) -> Result<ResultType, SqlError>,
    eval: for<'c, 'a> fn(&mut Call<'c, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError>,
) -> Function {
    Function {
        names,
        min_args,
        max_args,
        result,
        eval,
        ..Function::PURE
    }
}

const fn text(
    names: &'static [&'static str],
    args: usize,
    result: fn(&[ArgType<'_, '_>]) -> Result<ResultType, SqlError>,
    eval: for<'c, 'a> fn(&mut Call<'c, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError>,
) -> Function {
    Function {
        collation: CollationRule::Text(|_| false),
        ..pure(names, args, args, result, eval)
    }
}

/// A function of the current time.
const fn current(
    names: &'static [&'static str],
    max_args: usize,
    result: fn(&[ArgType<'_, '_>]) -> Result<ResultType, SqlError>,
) -> Function {
    Function {
        check_ok: false,
        ..pure(names, 0, max_args, result, now)
    }
}

pub(super) const FUNCTIONS: &[Function] = &[
    current(
        &[
            "NOW",
            "CURRENT_TIMESTAMP",
            "LOCALTIME",
            "LOCALTIMESTAMP",
            "UTC_TIMESTAMP",
        ],
        1,
        |a| Ok(datetime_type(precision(a)?, true)),
    ),
    Function {
        volatile: |_| true,
        ..current(&["SYSDATE"], 1, |a| Ok(datetime_type(precision(a)?, false)))
    },
    current(&["CURDATE", "CURRENT_DATE", "UTC_DATE"], 0, |_| {
        Ok(ResultType::new(ColumnType::Date, true).len(10))
    }),
    current(&["CURTIME", "CURRENT_TIME", "UTC_TIME"], 1, |a| {
        let fsp = precision(a)?;
        Ok(time_type(fsp, true).len(8 + if fsp > 0 { u32::from(fsp) + 1 } else { 0 }))
    }),
    pure(&["DATE"], 1, 1, |_| date_type(), date_part),
    pure(
        &["YEAR"],
        1,
        1,
        |_| {
            let mut t = ResultType::new(ColumnType::IntUnsigned, false).len(4);
            t.mysql_type = Some(13);
            Ok(t)
        },
        date_part,
    ),
    pure(
        &["MONTH", "DAY", "DAYOFMONTH"],
        1,
        1,
        |_| number(3),
        date_part,
    ),
    pure(
        &["QUARTER", "DAYOFWEEK", "WEEKDAY"],
        1,
        1,
        |_| number(2),
        date_part,
    ),
    pure(&["DAYOFYEAR"], 1, 1, |_| number(4), date_part),
    pure(&["WEEKOFYEAR"], 1, 1, |_| number(3), date_part),
    pure(&["TO_DAYS"], 1, 1, |_| number(8), date_part),
    pure(&["TO_SECONDS"], 1, 1, |_| number(21), date_part),
    pure(&["LAST_DAY"], 1, 1, |_| date_type(), date_part),
    text(
        &["DAYNAME", "MONTHNAME"],
        1,
        |_| Ok(text_result(false, 9, false)),
        date_part,
    ),
    pure(&["WEEK"], 1, 2, |_| number(3), week),
    pure(&["YEARWEEK"], 1, 2, |_| number(7), week),
    pure(&["HOUR"], 1, 1, |_| number(4), time_part),
    pure(&["MINUTE", "SECOND"], 1, 1, |_| number(3), time_part),
    pure(&["MICROSECOND"], 1, 1, |_| number(21), time_part),
    pure(&["TIME_TO_SEC"], 1, 1, |_| number(10), time_part),
    pure(
        &["TIME"],
        1,
        1,
        |a| Ok(time_type(max_fsp(a), false)),
        time_part,
    ),
    pure(
        &["EXTRACT"],
        2,
        2,
        |a| {
            let unit = match &a[0].expr.kind {
                ExprKind::StrLit(s) => IntervalUnit::from_name(s).unwrap_or(IntervalUnit::Day),
                _ => IntervalUnit::Day,
            };
            number(match unit {
                IntervalUnit::Year | IntervalUnit::Hour => 4,
                IntervalUnit::Quarter => 2,
                IntervalUnit::Month
                | IntervalUnit::Week
                | IntervalUnit::Day
                | IntervalUnit::Minute
                | IntervalUnit::Second => 3,
                IntervalUnit::Microsecond | IntervalUnit::YearMonth => 7,
                IntervalUnit::DayHour | IntervalUnit::SecondMicrosecond => 9,
                IntervalUnit::DayMinute | IntervalUnit::MinuteMicrosecond => 11,
                IntervalUnit::DaySecond => 13,
                IntervalUnit::DayMicrosecond => 20,
                IntervalUnit::HourMinute => 6,
                IntervalUnit::HourSecond => 8,
                IntervalUnit::HourMicrosecond => 14,
                IntervalUnit::MinuteSecond => 5,
            })
        },
        extract,
    ),
    pure(&["FROM_DAYS"], 1, 1, |_| date_type(), from_days),
    pure(&["MAKEDATE"], 2, 2, |_| date_type(), makedate),
    pure(
        &["MAKETIME"],
        3,
        3,
        |a| Ok(time_type(number_fsp(&a[2]), false)),
        maketime,
    ),
    pure(
        &["SEC_TO_TIME"],
        1,
        1,
        |a| Ok(time_type(number_fsp(&a[0]), false)),
        sec_to_time,
    ),
    pure(&["PERIOD_ADD", "PERIOD_DIFF"], 2, 2, |_| number(6), period),
    Function {
        collation: CollationRule::Text(|_| false),
        ..pure(
            &["FROM_UNIXTIME"],
            1,
            2,
            |a| {
                Ok(match a.get(1) {
                    Some(f) => {
                        text_result(false, f.chars().saturating_mul(10).min(1024).into(), false)
                    }
                    None => datetime_type(number_fsp(&a[0]), false),
                })
            },
            from_unixtime,
        )
    },
    Function {
        check_ok: false,
        ..pure(
            &["UNIX_TIMESTAMP"],
            0,
            1,
            |a| {
                let fsp = a.first().map_or(0, argument_fsp);
                if fsp == 0 {
                    return Ok(ResultType::int(21, a.is_empty()));
                }
                let col = ColumnType::Decimal {
                    precision: 11 + fsp,
                    scale: fsp,
                };
                Ok(ResultType::new(col, false))
            },
            unix_timestamp,
        )
    },
    pure(
        &["CONVERT_TZ"],
        3,
        3,
        |a| Ok(datetime_type(argument_fsp(&a[0]), false)),
        convert_tz,
    ),
    Function {
        collation: CollationRule::Text(|_| false),
        ..pure(
            &["ADDTIME", "SUBTIME"],
            2,
            2,
            |a| {
                let mut t = like_first(&a[0], max_fsp(a))?;
                // A date argument gives a date and time.
                if t.col == ColumnType::Char(29) {
                    t.decimals = None;
                }
                Ok(t)
            },
            add_time,
        )
    },
    pure(
        &["TIMEDIFF"],
        2,
        2,
        |a| Ok(time_type(max_fsp(a), false)),
        time_diff,
    ),
    pure(&["DATEDIFF"], 2, 2, |_| number(9), date_diff),
    pure(
        &["TIMESTAMP"],
        1,
        2,
        |a| Ok(datetime_type(max_fsp(a), false)),
        timestamp,
    ),
    Function {
        collation: CollationRule::Text(|_| false),
        ..pure(
            &["TIMESTAMPADD"],
            3,
            3,
            |a| {
                let unit = match &a[0].expr.kind {
                    ExprKind::StrLit(s) => IntervalUnit::from_name(s).unwrap_or(IntervalUnit::Day),
                    _ => IntervalUnit::Day,
                };
                Ok(match a[2].col {
                    ColumnType::Date if !unit.has_time_field() => date_type()?,
                    _ => like_first(&a[2], argument_fsp(&a[2]))?,
                })
            },
            timestamp_add,
        )
    },
    pure(&["TIMESTAMPDIFF"], 3, 3, |_| number(21), timestamp_diff),
    text(
        &["DATE_FORMAT", "TIME_FORMAT"],
        2,
        |a| {
            let chars = match &a[1].expr.kind {
                ExprKind::StrLit(s) => format_length(s),
                _ => a[1].chars().saturating_mul(10).min(1024),
            };
            Ok(text_result(false, chars.into(), false))
        },
        eval_format,
    ),
    text(
        &["GET_FORMAT"],
        2,
        |_| Ok(text_result(false, 17, false)),
        get_format,
    ),
    pure(
        &["STR_TO_DATE"],
        2,
        2,
        |a| {
            let format = a[1].format.as_deref();
            let (date, time, micro) = format.map_or((true, true, true), format_kinds);
            let fsp = if micro { 6 } else { 0 };
            Ok(match (date, time) {
                (_, false) => date_type()?,
                (false, true) => time_type(fsp, false),
                _ => datetime_type(fsp, false),
            })
        },
        eval_str_to_date,
    ),
];
