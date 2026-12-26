//! Reading dates and times the way MySQL reads them: any punctuation between the parts, parts of
//! one digit, two-digit years, and packed digits (`20240102030405`).

use crate::types::{MICROS_PER_DAY, MICROS_PER_SEC, ymd_to_days};

/// A date and time as written. Month and day may be zero; [`Parsed::micros`] rejects that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parsed {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// Up to 1,000,000: the seventh digit of a fraction rounds.
    pub micro: u32,
    pub has_time: bool,
    /// Digits written after the decimal point, at most 6.
    pub fsp: u8,
    /// Whether other characters follow.
    pub truncated: bool,
}

impl Parsed {
    /// Microseconds since 1970, or `None` if this is no date of the calendar.
    pub fn micros(&self) -> Option<i64> {
        if self.year > 9999 || self.hour > 23 || self.minute > 59 || self.second > 59 {
            return None;
        }
        let days = ymd_to_days(
            self.year as i32,
            u8::try_from(self.month).ok()?,
            u8::try_from(self.day).ok()?,
        )?;
        let seconds = u64::from(self.hour) * 3600 + u64::from(self.minute) * 60;
        Some(
            i64::from(days) * MICROS_PER_DAY
                + (seconds + u64::from(self.second)) as i64 * MICROS_PER_SEC
                + i64::from(self.micro),
        )
    }
}

fn full_year(year: u32, digits: usize) -> u32 {
    match digits {
        2 if year < 70 => year + 2000,
        2 => year + 1900,
        _ => year,
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }

    /// Up to `max` digits and how many they were.
    fn digits(&mut self, max: usize) -> (u32, usize) {
        let (mut n, mut len) = (0u32, 0);
        while len < max
            && let Some(d @ b'0'..=b'9') = self.peek()
        {
            n = n * 10 + u32::from(d - b'0');
            len += 1;
            self.at += 1;
        }
        (n, len)
    }

    fn punctuation(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_punctuation()) {
            self.at += 1;
        }
        self.at > start
    }

    /// The digits after a decimal point as microseconds (rounded) and their number.
    fn fraction(&mut self) -> (u32, u8) {
        let (n, len) = self.digits(6);
        let mut micro = n * 10u32.pow(6 - len as u32);
        if len == 6 {
            if self.peek().is_some_and(|d| (b'5'..=b'9').contains(&d)) {
                micro += 1;
            }
            while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                self.at += 1;
            }
        }
        (micro, len as u8)
    }
}

/// A date, or a date and time. `None` if `s` does not start like one.
pub fn parse_datetime(s: &str) -> Option<Parsed> {
    let mut c = Cursor {
        b: s.trim().as_bytes(),
        at: 0,
    };
    let run = c.b.iter().take_while(|b| b.is_ascii_digit()).count();
    let packed = run >= 5
        && (run == c.b.len() || c.b[run] == b'.' || (c.b[run] == b'T' && (run == 8 || run == 6)));
    let mut p = Parsed::default();
    if packed {
        let year_digits = if run == 8 || run >= 14 { 4 } else { 2 };
        let year = c.digits(year_digits).0;
        p.year = full_year(year, year_digits);
        p.month = c.digits(2).0;
        p.day = c.digits(2).0;
        let split = c.peek() == Some(b'T');
        if split {
            c.at += 1;
        }
        if split || run > year_digits + 4 {
            p.has_time = true;
            p.hour = c.digits(2).0;
            p.minute = c.digits(2).0;
            p.second = c.digits(2).0;
        }
    } else {
        let (year, len) = c.digits(4);
        if len == 0 || !c.punctuation() {
            return None;
        }
        p.year = full_year(year, len);
        let (month, len) = c.digits(2);
        if len == 0 || !c.punctuation() {
            return None;
        }
        p.month = month;
        let (day, len) = c.digits(2);
        if len == 0 {
            return None;
        }
        p.day = day;
        let before_time = c.at;
        if c.peek() == Some(b'T') {
            c.at += 1;
        } else {
            while c.peek().is_some_and(|b| b.is_ascii_whitespace()) {
                c.at += 1;
            }
            if c.at == before_time {
                c.punctuation();
            }
        }
        let (hour, len) = c.digits(2);
        if c.at > before_time && len > 0 {
            p.has_time = true;
            p.hour = hour;
            if c.punctuation() {
                p.minute = c.digits(2).0;
                if c.punctuation() {
                    p.second = c.digits(2).0;
                }
            }
        } else {
            c.at = before_time;
        }
    }
    if p.has_time && c.peek() == Some(b'.') {
        c.at += 1;
        (p.micro, p.fsp) = c.fraction();
    }
    p.truncated = c.at < c.b.len();
    Some(p)
}

/// A date and time, not a duration: `10:11:12.131415` has as many parts, but nothing between the
/// date and the time.
pub fn parse_date_with_time(s: &str) -> Option<Parsed> {
    let s = s.trim();
    // A `T` is only read after digits without punctuation: `2024-01-02T03:04:05` is no time.
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let packed = digits >= 12 || matches!(digits, 6 | 8) && s[digits..].starts_with('T');
    if s.len() < 12 || !(packed || s.contains(' ')) {
        return None;
    }
    parse_datetime(s).filter(|p| p.has_time)
}

/// A number as a date (`240102`, `20240102`) or a date and time (`20240102030405`).
pub fn datetime_from_number(n: i128) -> Option<Parsed> {
    let n = u64::try_from(n).ok()?;
    let full = match n {
        101..=691_231 => (n + 20_000_000) * 1_000_000,
        700_101..=991_231 => (n + 19_000_000) * 1_000_000,
        10_000_101..=99_991_231 => n * 1_000_000,
        101_000_000..=691_231_235_959 => n + 20_000_000_000_000,
        700_101_000_000..=991_231_235_959 => n + 19_000_000_000_000,
        10_000_101_000_000..=99_991_231_235_959 => n,
        _ => return None,
    };
    let part = |div: u64, modulus: u64| (full / div % modulus) as u32;
    Some(Parsed {
        year: part(10_000_000_000, 10_000),
        month: part(100_000_000, 100),
        day: part(1_000_000, 100),
        hour: part(10_000, 100),
        minute: part(100, 100),
        second: part(1, 100),
        has_time: n > 99_991_231,
        ..Parsed::default()
    })
}

/// The largest `TIME`, `838:59:59`.
pub const MAX_TIME: i64 = (838 * 3600 + 59 * 60 + 59) * MICROS_PER_SEC;

/// A `TIME` read from text or a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTime {
    /// Signed, and limited to [`MAX_TIME`].
    pub micros: i64,
    pub fsp: u8,
    pub truncated: bool,
}

fn time_of(neg: bool, h: u64, m: u32, s: u32, micro: u32, fsp: u8, truncated: bool) -> ParsedTime {
    let total = h
        .saturating_mul(3600)
        .saturating_add(u64::from(m) * 60 + u64::from(s));
    let micros = i64::try_from(total)
        .ok()
        .and_then(|t| t.checked_mul(MICROS_PER_SEC))
        .and_then(|t| t.checked_add(i64::from(micro)))
        .unwrap_or(i64::MAX);
    ParsedTime {
        micros: if neg { -1 } else { 1 } * micros.min(MAX_TIME),
        fsp,
        truncated: truncated || micros > MAX_TIME,
    }
}

/// A duration as MySQL reads it: `[-][D ]HH[:MM[:SS]][.f]`, packed `HHMMSS`, or the time of a date
/// and time. `None` also for a date and time that does not exist. What it could not read is
/// `truncated`.
pub fn parse_time(s: &str) -> Option<ParsedTime> {
    let s = s.trim();
    let neg = s.starts_with('-');
    let s = &s[usize::from(neg)..];
    // A date and time gives its time of day, without the sign before it.
    if let Some(p) = parse_date_with_time(s) {
        let mut valid = p;
        // A zero date has a time too.
        (valid.year, valid.month, valid.day) = match (p.year, p.month, p.day) {
            (0, m, d) => (2000, m.max(1), d.max(1)),
            (y, m, d) => (y, m.max(1), d.max(1)),
        };
        valid.micros()?;
        let h = u64::from(p.hour);
        return Some(time_of(
            false,
            h,
            p.minute,
            p.second,
            p.micro,
            p.fsp,
            p.truncated,
        ));
    }
    let mut c = Cursor {
        b: s.as_bytes(),
        at: 0,
    };
    // A colon, and likewise a point, only counts with digits after it.
    let followed = |c: &Cursor<'_>, mark: u8| {
        c.peek() == Some(mark) && c.b.get(c.at + 1).is_some_and(u8::is_ascii_digit)
    };
    let (first, len) = c.digits(9);
    let after_first = c.at;
    while c.peek().is_some_and(|b| b.is_ascii_whitespace()) {
        c.at += 1;
    }
    // What follows the space is the hours if at least two characters are left: `10 1` is `10`.
    let days =
        c.at > after_first && c.b.len() - c.at > 1 && c.peek().is_some_and(|d| d.is_ascii_digit());
    // `:10` is ten minutes and `.5` half a second.
    if len == 0 && !days && !followed(&c, b':') && !followed(&c, b'.') {
        return None;
    }
    let (mut h, mut m, mut sec) = (0u64, 0u32, 0u32);
    if days {
        h = u64::from(first) * 24 + u64::from(c.digits(9).0);
    } else if followed(&c, b':') {
        // Also with a space before the colon.
        h = u64::from(first);
    }
    if followed(&c, b':') {
        c.at += 1;
        m = c.digits(9).0;
        if followed(&c, b':') {
            c.at += 1;
            sec = c.digits(9).0;
        }
    } else if !days {
        h = u64::from(first / 10_000);
        m = first / 100 % 100;
        sec = first % 100;
    }
    let (mut micro, mut fsp) = (0, 0);
    if c.peek() == Some(b'.') {
        c.at += 1;
        (micro, fsp) = c.fraction();
    }
    // An exponent makes it no time.
    let rest = &c.b[c.at..];
    let exponent = matches!(rest, [b'e' | b'E', d, ..] if d.is_ascii_digit())
        || matches!(rest, [b'e' | b'E', b'+' | b'-', d, ..] if d.is_ascii_digit());
    if m > 59 || sec > 59 || exponent {
        return None;
    }
    Some(time_of(neg, h, m, sec, micro, fsp, !rest.is_empty()))
}

/// The largest `TIME`, 838:59:59, written as a number.
pub const MAX_TIME_NUMBER: u128 = 8_385_959;

/// A number `[-]HHHMMSS` as a `TIME`; `None` if its minutes or seconds are no such thing.
pub fn time_from_number(n: i128, micro: u32) -> Option<ParsedTime> {
    let abs = n.unsigned_abs();
    // A whole date and time gives its time of day.
    if abs >= 10_000_000_000 {
        let p = datetime_from_number(n)?;
        // It must be a time of day, of a day that there is or one with a zero month or day.
        let has_day = p.month != 0 && p.day != 0;
        if p.hour > 23 || p.minute > 59 || p.second > 59 || has_day && p.micros().is_none() {
            return None;
        }
        let h = u64::from(p.hour);
        return Some(time_of(false, h, p.minute, p.second, micro, 0, false));
    }
    let (h, m, s) = (abs / 10_000, abs / 100 % 100, abs % 100);
    if m > 59 || s > 59 {
        return None;
    }
    Some(time_of(
        n < 0,
        h as u64,
        m as u32,
        s as u32,
        micro,
        0,
        false,
    ))
}
