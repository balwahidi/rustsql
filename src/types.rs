use std::cmp::Ordering;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// MySQL classic protocol field type codes verified against MySQL 8.4.9 in Wave A E01.
pub const MYSQL_TYPE_TINY: u8 = 1;
pub const MYSQL_TYPE_LONG: u8 = 3;
pub const MYSQL_TYPE_DOUBLE: u8 = 5;
pub const MYSQL_TYPE_TIMESTAMP: u8 = 7;
pub const MYSQL_TYPE_LONGLONG: u8 = 8;
pub const MYSQL_TYPE_DATE: u8 = 10;
pub const MYSQL_TYPE_DATETIME: u8 = 12;
pub const MYSQL_TYPE_JSON: u8 = 245;
pub const MYSQL_TYPE_NEWDECIMAL: u8 = 246;
pub const MYSQL_TYPE_BLOB: u8 = 252;
pub const MYSQL_TYPE_VAR_STRING: u8 = 253;
pub const MYSQL_TYPE_STRING: u8 = 254;

/// Maximum supported `DECIMAL(p, s)` precision (`1..=38`, exact `i128`).
pub const MAX_DECIMAL_PRECISION: u8 = 38;
/// Maximum supported `DECIMAL(p, s)` scale (`0..=18`).
pub const MAX_DECIMAL_SCALE: u8 = 18;

const POW10_I128: [i128; 39] = {
    let mut arr = [1i128; 39];
    let mut i = 1;
    while i < 39 {
        arr[i] = arr[i - 1] * 10;
        i += 1;
    }
    arr
};

/// Returns `10^exp` for `exp <= 38`.
#[inline]
pub const fn pow10_i128(exp: u8) -> i128 {
    POW10_I128[exp as usize]
}

/// Compact, 1-byte-aligned fixed-point decimal value (`unscaled / 10^scale`).
///
/// Storing `i128` as little-endian `[u8; 16]` keeps alignment at 1 byte so
/// `std::mem::size_of::<Value>()` stays `24` bytes on 64-bit platforms.
#[derive(Clone, Copy)]
pub struct DecimalVal {
    bytes: [u8; 16],
    scale: u8,
}

impl DecimalVal {
    #[inline]
    pub const fn new(unscaled: i128, scale: u8) -> Self {
        Self {
            bytes: unscaled.to_le_bytes(),
            scale,
        }
    }

    #[inline]
    pub const fn from_i128(n: i128) -> Self {
        Self::new(n, 0)
    }

    #[inline]
    pub const fn unscaled(self) -> i128 {
        i128::from_le_bytes(self.bytes)
    }

    #[inline]
    pub const fn scale(self) -> u8 {
        self.scale
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.unscaled() == 0
    }

    #[inline]
    pub fn checked_neg(self) -> Option<Self> {
        self.unscaled()
            .checked_neg()
            .map(|n| Self::new(n, self.scale))
    }

    #[inline]
    pub fn abs(self) -> Option<Self> {
        self.unscaled()
            .checked_abs()
            .map(|n| Self::new(n, self.scale))
    }

    /// Parses an ASCII decimal string (e.g. `"12.34"`, `"-0.05"`, `".5"`, `"+100"`).
    pub fn parse_str(raw: &str) -> Result<Self, &'static str> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty decimal string");
        }
        let bytes = s.as_bytes();
        let mut pos = 0usize;
        let neg = match bytes[0] {
            b'-' => {
                pos = 1;
                true
            }
            b'+' => {
                pos = 1;
                false
            }
            _ => false,
        };
        if pos >= bytes.len() {
            return Err("missing digits in decimal");
        }

        let mut acc: u128 = 0;
        let mut seen_digit = false;
        let mut seen_dot = false;
        let mut scale: u8 = 0;
        let mut extra_round_up = false;
        let mut extra_first = true;

        while pos < bytes.len() {
            let b = bytes[pos];
            pos += 1;
            if b == b'.' {
                if seen_dot {
                    return Err("multiple decimal points");
                }
                seen_dot = true;
            } else if b.is_ascii_digit() {
                seen_digit = true;
                let d = u128::from(b - b'0');
                if seen_dot && scale >= MAX_DECIMAL_SCALE {
                    if extra_first {
                        extra_round_up = d >= 5;
                        extra_first = false;
                    }
                    continue;
                }
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d))
                    .ok_or("decimal literal overflow")?;
                if seen_dot {
                    scale += 1;
                }
            } else {
                return Err("invalid character in decimal");
            }
        }
        if !seen_digit {
            return Err("missing digits in decimal");
        }
        if extra_round_up {
            acc = acc.checked_add(1).ok_or("decimal literal overflow")?;
        }

        let unscaled = if neg {
            if acc == (i128::MAX as u128) + 1 {
                i128::MIN
            } else {
                let v = i128::try_from(acc).map_err(|_| "decimal literal out of range")?;
                -v
            }
        } else {
            i128::try_from(acc).map_err(|_| "decimal literal out of range")?
        };
        Ok(Self::new(unscaled, scale))
    }

    /// Rescales this decimal to `(precision, target_scale)` with MySQL half-away-from-zero
    /// rounding, failing if the rescaled value exceeds `precision` total decimal digits.
    pub fn rescale(self, precision: u8, target_scale: u8) -> Result<Self, &'static str> {
        if precision == 0 || precision > MAX_DECIMAL_PRECISION || target_scale > precision {
            return Err("invalid DECIMAL(precision, scale)");
        }
        let raw = self.unscaled();
        let scaled = if target_scale == self.scale {
            raw
        } else if target_scale > self.scale {
            let diff = target_scale - self.scale;
            if diff > MAX_DECIMAL_PRECISION {
                return Err("decimal scale overflow");
            }
            raw.checked_mul(pow10_i128(diff))
                .ok_or("decimal value out of range")?
        } else {
            let diff = self.scale - target_scale;
            if diff > MAX_DECIMAL_PRECISION {
                0
            } else {
                div_round_half_away(raw, pow10_i128(diff))
            }
        };

        let limit = pow10_i128(precision);
        if scaled >= limit || scaled <= -limit {
            return Err("decimal value out of range for column precision");
        }
        Ok(Self::new(scaled, target_scale))
    }

    /// Rounds this decimal to `target_scale` fractional digits (MySQL `ROUND(x, d)` semantics).
    pub fn round_to(self, d: i32) -> Result<Self, &'static str> {
        if d >= 0 {
            let ts = (d as u32).min(u32::from(MAX_DECIMAL_SCALE)) as u8;
            if ts >= self.scale {
                Ok(self)
            } else {
                let diff = self.scale - ts;
                let rounded = div_round_half_away(self.unscaled(), pow10_i128(diff));
                Ok(Self::new(rounded, ts))
            }
        } else {
            let neg_places = d.unsigned_abs();
            let total_drop = u32::from(self.scale).saturating_add(neg_places);
            if total_drop > u32::from(MAX_DECIMAL_PRECISION) {
                return Ok(Self::new(0, 0));
            }
            let rounded = div_round_half_away(self.unscaled(), pow10_i128(total_drop as u8));
            let shifted = rounded
                .checked_mul(pow10_i128(neg_places as u8))
                .ok_or("ROUND overflow")?;
            Ok(Self::new(shifted, 0))
        }
    }

    /// Exact numeric comparison across arbitrary scales without `i128` overflow.
    pub fn cmp_numeric(self, other: Self) -> Ordering {
        let a = self.unscaled();
        let b = other.unscaled();
        if self.scale == other.scale {
            return a.cmp(&b);
        }
        let a_sign = a.signum();
        let b_sign = b.signum();
        if a_sign != b_sign {
            return a_sign.cmp(&b_sign);
        }
        let a_div = pow10_i128(self.scale);
        let b_div = pow10_i128(other.scale);
        let a_int = a / a_div;
        let b_int = b / b_div;
        match a_int.cmp(&b_int) {
            Ordering::Equal => {
                let a_frac = a % a_div;
                let b_frac = b % b_div;
                let max_s = self.scale.max(other.scale);
                let a_aligned = a_frac * pow10_i128(max_s - self.scale);
                let b_aligned = b_frac * pow10_i128(max_s - other.scale);
                a_aligned.cmp(&b_aligned)
            }
            ord => ord,
        }
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let s = self.scale.max(rhs.scale);
        let a = self.unscaled().checked_mul(pow10_i128(s - self.scale))?;
        let b = rhs.unscaled().checked_mul(pow10_i128(s - rhs.scale))?;
        Some(Self::new(a.checked_add(b)?, s))
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let s = self.scale.max(rhs.scale);
        let a = self.unscaled().checked_mul(pow10_i128(s - self.scale))?;
        let b = rhs.unscaled().checked_mul(pow10_i128(s - rhs.scale))?;
        Some(Self::new(a.checked_sub(b)?, s))
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let total_scale = self.scale.saturating_add(rhs.scale);
        if total_scale <= MAX_DECIMAL_SCALE {
            let prod = self.unscaled().checked_mul(rhs.unscaled())?;
            return Some(Self::new(prod, total_scale));
        }
        let neg = (self.unscaled() < 0) ^ (rhs.unscaled() < 0);
        let prod = mul_u128_to_u256(
            self.unscaled().unsigned_abs(),
            rhs.unscaled().unsigned_abs(),
        );
        let drop = total_scale - MAX_DECIMAL_SCALE;
        let q_mag = div_u256_by_u128_round_half_away(prod, pow10_u128(drop))?;
        let q = signed_from_mag(q_mag, neg)?;
        Some(Self::new(q, MAX_DECIMAL_SCALE))
    }

    /// Exact decimal division with MySQL-style result scale `(a.scale + 4).min(18)`.
    /// Uses exact 256-bit integer arithmetic with zero floating-point fallback.
    /// Returns `Ok(None)` on division by zero, `Err` on overflow.
    pub fn checked_div(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        if rhs.is_zero() {
            return Ok(None);
        }
        let target_scale = self.scale.saturating_add(4).min(MAX_DECIMAL_SCALE);
        let neg = (self.unscaled() < 0) ^ (rhs.unscaled() < 0);
        let mut a_mag = self.unscaled().unsigned_abs();
        let mut b_mag = rhs.unscaled().unsigned_abs();
        if a_mag == 0 {
            return Ok(Some(Self::new(0, target_scale)));
        }
        // Result = (a / 10^sa) / (b / 10^sb) * 10^target_scale
        //        = (a * 10^(target_scale + sb - sa)) / b
        let mut shift = i32::from(target_scale) + i32::from(rhs.scale) - i32::from(self.scale);
        while shift > 0 && b_mag.is_multiple_of(10) {
            b_mag /= 10;
            shift -= 1;
        }
        while shift < 0 && a_mag.is_multiple_of(10) {
            a_mag /= 10;
            shift += 1;
        }

        let q = if shift >= 0 {
            let sh = shift as u8;
            let num = mul_u128_to_u256(a_mag, pow10_u128(sh));
            let q_mag =
                div_u256_by_u128_round_half_away(num, b_mag).ok_or("decimal division overflow")?;
            signed_from_mag(q_mag, neg).ok_or("decimal division overflow")?
        } else {
            let neg_sh = (-shift) as u8;
            match b_mag.checked_mul(pow10_u128(neg_sh)) {
                Some(den) => {
                    let q_mag = a_mag / den;
                    let rem = a_mag % den;
                    let rounded = if rem >= den - rem {
                        q_mag.checked_add(1).ok_or("decimal division overflow")?
                    } else {
                        q_mag
                    };
                    signed_from_mag(rounded, neg).ok_or("decimal division overflow")?
                }
                // `den = b_mag * 10^neg_sh > u128::MAX >= 2 * a_mag` (divisible by 5, so strictly
                // > 2^128), hence exact quotient < 0.5 and rounds to 0.
                None => 0,
            }
        };
        Ok(Some(Self::new(q, target_scale)))
    }

    /// Exact decimal modulo (`a % b`). Returns `Ok(None)` on division by zero.
    pub fn checked_rem(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        if rhs.is_zero() {
            return Ok(None);
        }
        let s = self.scale.max(rhs.scale);
        let a = self
            .unscaled()
            .checked_mul(pow10_i128(s - self.scale))
            .ok_or("decimal modulo overflow")?;
        let b = rhs
            .unscaled()
            .checked_mul(pow10_i128(s - rhs.scale))
            .ok_or("decimal modulo overflow")?;
        Ok(Some(Self::new(a % b, s)))
    }

    pub fn to_f64(self) -> f64 {
        let v = (self.unscaled() as f64) / (pow10_i128(self.scale) as f64);
        normalize_f64(v)
    }

    pub fn to_i128_exact(self) -> Option<i128> {
        let d = pow10_i128(self.scale);
        let raw = self.unscaled();
        if raw % d == 0 { Some(raw / d) } else { None }
    }

    pub fn to_i128_rounded(self) -> i128 {
        if self.scale == 0 {
            self.unscaled()
        } else {
            div_round_half_away(self.unscaled(), pow10_i128(self.scale))
        }
    }

    pub fn floor_i128(self) -> i128 {
        if self.scale == 0 {
            return self.unscaled();
        }
        let d = pow10_i128(self.scale);
        let raw = self.unscaled();
        let q = raw / d;
        let r = raw % d;
        if r < 0 { q - 1 } else { q }
    }

    pub fn ceil_i128(self) -> i128 {
        if self.scale == 0 {
            return self.unscaled();
        }
        let d = pow10_i128(self.scale);
        let raw = self.unscaled();
        let q = raw / d;
        let r = raw % d;
        if r > 0 { q + 1 } else { q }
    }
}

#[inline]
fn pow10_u128(exp: u8) -> u128 {
    debug_assert!(exp <= 38);
    let mut acc = 1u128;
    let mut i = 0u8;
    while i < exp {
        acc *= 10;
        i += 1;
    }
    acc
}

/// Exact widening multiplication `u128 * u128 -> [u64; 4]` (little-endian limbs).
fn mul_u128_to_u256(a: u128, b: u128) -> [u64; 4] {
    let a0 = a as u64 as u128;
    let a1 = (a >> 64) as u64 as u128;
    let b0 = b as u64 as u128;
    let b1 = (b >> 64) as u64 as u128;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let w0 = p00 as u64;
    let mid1 = (p00 >> 64) + (p01 as u64 as u128) + (p10 as u64 as u128);
    let w1 = mid1 as u64;
    let mid2 = (mid1 >> 64) + (p01 >> 64) + (p10 >> 64) + (p11 as u64 as u128);
    let w2 = mid2 as u64;
    let w3 = ((mid2 >> 64) + (p11 >> 64)) as u64;
    [w0, w1, w2, w3]
}

/// Exact `u256 / u128` rounded half-away-from-zero, returning `None` if the rounded quotient
/// exceeds `u128::MAX`.
fn div_u256_by_u128_round_half_away(num: [u64; 4], den: u128) -> Option<u128> {
    debug_assert!(den != 0);
    if num[2] == 0 && num[3] == 0 {
        let n = (u128::from(num[1]) << 64) | u128::from(num[0]);
        let q = n / den;
        let r = n % den;
        return if r >= den - r {
            q.checked_add(1)
        } else {
            Some(q)
        };
    }

    let mut q = [0u64; 4];
    let mut rem_lo = 0u128;

    for bit_idx in (0..256usize).rev() {
        let word = num[bit_idx / 64];
        let bit = ((word >> (bit_idx % 64)) & 1) as u128;
        let carry_out = (rem_lo >> 127) != 0;
        rem_lo = (rem_lo << 1) | bit;
        if carry_out || rem_lo >= den {
            rem_lo = rem_lo.wrapping_sub(den);
            q[bit_idx / 64] |= 1u64 << (bit_idx % 64);
        }
    }

    if q[2] != 0 || q[3] != 0 {
        return None;
    }
    let q_u128 = (u128::from(q[1]) << 64) | u128::from(q[0]);
    if rem_lo >= den - rem_lo {
        q_u128.checked_add(1)
    } else {
        Some(q_u128)
    }
}

#[inline]
fn signed_from_mag(mag: u128, neg: bool) -> Option<i128> {
    if neg {
        if mag == (1u128 << 127) {
            Some(i128::MIN)
        } else {
            i128::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i128::try_from(mag).ok()
    }
}

#[inline]
fn div_round_half_away(num: i128, den: i128) -> i128 {
    debug_assert!(den != 0);
    let q = num / den;
    let r = num % den;
    let abs_r = r.unsigned_abs();
    let abs_d = den.unsigned_abs();
    if abs_r.saturating_mul(2) >= abs_d && r != 0 {
        if (num < 0) ^ (den < 0) { q - 1 } else { q + 1 }
    } else {
        q
    }
}

impl fmt::Debug for DecimalVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DecimalVal({self})")
    }
}

impl fmt::Display for DecimalVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw = self.unscaled();
        if raw < 0 {
            f.write_str("-")?;
        }
        let abs = raw.unsigned_abs();
        if self.scale == 0 {
            write!(f, "{abs}")
        } else {
            let div = pow10_i128(self.scale) as u128;
            let int_part = abs / div;
            let frac_part = abs % div;
            write!(
                f,
                "{int_part}.{frac_part:0width$}",
                width = self.scale as usize
            )
        }
    }
}

impl PartialEq for DecimalVal {
    fn eq(&self, other: &Self) -> bool {
        self.unscaled() == other.unscaled() && self.scale == other.scale
    }
}

impl Eq for DecimalVal {}

// ============================================================================
// Pure-Rust Civil Calendar Date / DateTime Helpers (Howard Hinnant algorithm)
// ============================================================================

pub const MICROS_PER_SEC: i64 = 1_000_000;
pub const MICROS_PER_DAY: i64 = 86_400 * MICROS_PER_SEC;

#[inline]
pub const fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

#[inline]
pub const fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a validated Gregorian `(year, month, day)` (`0001-01-01`..=`9999-12-31`) to days since
/// Unix epoch (`1970-01-01`).
pub fn ymd_to_days(year: i32, month: u8, day: u8) -> Option<i32> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    i32::try_from(days).ok()
}

/// Converts days since Unix epoch (`1970-01-01`) to Gregorian `(year, month, day)`.
pub fn days_to_ymd(days: i32) -> (i32, u8, u8) {
    let z = i64::from(days) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

/// Converts `(year, month, day, hour, minute, second, micros)` into microseconds since `1970-01-01 00:00:00`.
pub fn ymdhms_us_to_datetime(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    micros: u32,
) -> Option<i64> {
    if hour > 23 || minute > 59 || second > 59 || micros >= 1_000_000 {
        return None;
    }
    let days = ymd_to_days(year, month, day)?;
    let sod = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    Some(i64::from(days) * MICROS_PER_DAY + sod * MICROS_PER_SEC + i64::from(micros))
}

/// Converts microseconds since `1970-01-01 00:00:00` into `(year, month, day, hour, minute, second, micros)`.
pub fn datetime_to_ymdhms_us(us: i64) -> (i32, u8, u8, u8, u8, u8, u32) {
    let days = us.div_euclid(MICROS_PER_DAY) as i32;
    let rem = us.rem_euclid(MICROS_PER_DAY);
    let secs = rem / MICROS_PER_SEC;
    let micros = (rem % MICROS_PER_SEC) as u32;
    let hour = (secs / 3600) as u8;
    let minute = ((secs % 3600) / 60) as u8;
    let second = (secs % 60) as u8;
    let (year, month, day) = days_to_ymd(days);
    (year, month, day, hour, minute, second, micros)
}

fn parse_ascii_digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Parses `"YYYY-MM-DD"` (strict Gregorian calendar validation).
pub fn parse_date_str(raw: &str) -> Result<i32, &'static str> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err("expected YYYY-MM-DD date");
    }
    let y = parse_ascii_digits(&b[0..4]).ok_or("invalid year")? as i32;
    let m = parse_ascii_digits(&b[5..7]).ok_or("invalid month")? as u8;
    let d = parse_ascii_digits(&b[8..10]).ok_or("invalid day")? as u8;
    ymd_to_days(y, m, d).ok_or("calendar date out of range")
}

/// Parses `"YYYY-MM-DD"`, `"YYYY-MM-DD HH:MM:SS"`, or `"YYYY-MM-DDTHH:MM:SS[.ffffff]"`.
pub fn parse_datetime_str(raw: &str) -> Result<i64, &'static str> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() == 10 {
        let days = parse_date_str(s)?;
        return Ok(i64::from(days) * MICROS_PER_DAY);
    }
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b' ' && b[10] != b'T')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err("expected YYYY-MM-DD HH:MM:SS datetime");
    }
    let y = parse_ascii_digits(&b[0..4]).ok_or("invalid year")? as i32;
    let m = parse_ascii_digits(&b[5..7]).ok_or("invalid month")? as u8;
    let d = parse_ascii_digits(&b[8..10]).ok_or("invalid day")? as u8;
    let hh = parse_ascii_digits(&b[11..13]).ok_or("invalid hour")? as u8;
    let mm = parse_ascii_digits(&b[14..16]).ok_or("invalid minute")? as u8;
    let ss = parse_ascii_digits(&b[17..19]).ok_or("invalid second")? as u8;

    let mut micros = 0u32;
    if b.len() > 19 {
        let rest = &b[19..];
        let frac = if rest.first() == Some(&b'.') {
            let trimmed = rest.strip_suffix(b"Z").unwrap_or(rest);
            let frac = &trimmed[1..];
            if frac.is_empty() {
                return Err("empty fractional seconds");
            }
            frac
        } else if rest == b"Z" {
            &b""[..]
        } else {
            return Err("invalid trailing datetime characters");
        };
        if !frac.is_empty() {
            if frac.len() > 6 {
                return Err("fractional seconds exceed 6 digits");
            }
            let raw_f = parse_ascii_digits(frac).ok_or("invalid fractional seconds")?;
            let mult = 10u32.pow((6 - frac.len()) as u32);
            micros = raw_f * mult;
        }
    }

    ymdhms_us_to_datetime(y, m, d, hh, mm, ss, micros).ok_or("datetime out of range")
}

pub fn format_date(days: i32) -> String {
    let (y, m, d) = days_to_ymd(days);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn format_datetime(us: i64) -> String {
    let (y, m, d, hh, mm, ss, micros) = datetime_to_ymdhms_us(us);
    if micros == 0 {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
    } else {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{micros:06}")
    }
}

/// Returns current UTC timestamp in microseconds since Unix epoch with sub-second precision.
pub fn current_utc_datetime_us_precise() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        (d.as_secs() as i64) * MICROS_PER_SEC + i64::from(d.subsec_micros())
    })
}

/// Truncates a UTC microsecond timestamp to the specified MySQL fractional-seconds precision (`0..=6`).
pub fn truncate_datetime_us_to_fsp(us: i64, fsp: u8) -> i64 {
    let step: i64 = match fsp {
        0 => 1_000_000,
        1 => 100_000,
        2 => 10_000,
        3 => 1_000,
        4 => 100,
        5 => 10,
        _ => 1,
    };
    us - us.rem_euclid(step)
}

/// Returns current UTC timestamp truncated to whole seconds (matching MySQL 8.4 `NOW()` default).
pub fn current_utc_datetime_us() -> i64 {
    truncate_datetime_us_to_fsp(current_utc_datetime_us_precise(), 0)
}

/// Returns current UTC calendar date in days since `1970-01-01`.
pub fn current_utc_date_days() -> i32 {
    current_utc_datetime_us().div_euclid(MICROS_PER_DAY) as i32
}

/// Supported column and result expression data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    TinyInt,
    BigInt,
    Int,
    Double,
    Decimal { precision: u8, scale: u8 },
    Date,
    DateTime,
    Timestamp,
    Varchar(u32),
    Text,
    Json,
    Blob,
    VarBinary(u32),
    Binary(u32),
}

impl ColumnType {
    /// Returns the MySQL 8.4 wire protocol field type code.
    pub const fn mysql_type(self) -> u8 {
        match self {
            Self::TinyInt => MYSQL_TYPE_TINY,
            Self::BigInt => MYSQL_TYPE_LONGLONG,
            Self::Int => MYSQL_TYPE_LONG,
            Self::Double => MYSQL_TYPE_DOUBLE,
            Self::Decimal { .. } => MYSQL_TYPE_NEWDECIMAL,
            Self::Date => MYSQL_TYPE_DATE,
            Self::DateTime => MYSQL_TYPE_DATETIME,
            Self::Timestamp => MYSQL_TYPE_TIMESTAMP,
            Self::Varchar(_) | Self::VarBinary(_) => MYSQL_TYPE_VAR_STRING,
            Self::Binary(_) => MYSQL_TYPE_STRING,
            Self::Text | Self::Blob => MYSQL_TYPE_BLOB,
            Self::Json => MYSQL_TYPE_JSON,
        }
    }

    /// Returns the MySQL wire `ColumnDefinition41` `decimals` metadata field.
    pub const fn mysql_decimals(self) -> u8 {
        match self {
            Self::Decimal { scale, .. } => scale,
            Self::Double => 31,
            _ => 0,
        }
    }
}

/// Column metadata returned alongside row sets (preserved even on empty results).
#[derive(Debug, Clone, Eq)]
pub struct ColumnMeta {
    pub name: String,
    pub table: String,
    /// Originating database/schema for table-backed columns (`Some("")` for expressions,
    /// derived tables, and CTEs; `None` when unspecified by legacy/unit-test callers).
    pub schema: Option<String>,
    pub col_type: ColumnType,
    pub mysql_type: u8,
    pub not_null: bool,
    pub primary_key: bool,
    pub decimals: u8,
}

impl PartialEq for ColumnMeta {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.table == other.table
            && self.col_type == other.col_type
            && self.mysql_type == other.mysql_type
            && self.not_null == other.not_null
            && self.primary_key == other.primary_key
            && self.decimals == other.decimals
    }
}

impl ColumnMeta {
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        col_type: ColumnType,
        not_null: bool,
        primary_key: bool,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            schema: None,
            col_type,
            mysql_type: col_type.mysql_type(),
            not_null,
            primary_key,
            decimals: col_type.mysql_decimals(),
        }
    }

    pub fn with_schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = Some(schema.into());
        self
    }
}

#[inline]
pub fn normalize_f64(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Strongly typed runtime cell value (`32` bytes on 64-bit targets).
#[derive(Debug, Clone)]
pub enum Value {
    Null,
    TinyInt(i8),
    Int(i32),
    BigInt(i64),
    Float(f64),
    Decimal(DecimalVal),
    Date(i32),
    DateTime(i64),
    Text(String),
    Json(Box<str>),
    Bytes(Box<[u8]>),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::TinyInt(a), Self::TinyInt(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::BigInt(a), Self::BigInt(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => {
                let na = normalize_f64(*a);
                let nb = normalize_f64(*b);
                if na.is_nan() && nb.is_nan() {
                    true
                } else {
                    na.to_bits() == nb.to_bits()
                }
            }
            (Self::Decimal(a), Self::Decimal(b)) => a == b,
            (Self::Date(a), Self::Date(b)) => a == b,
            (Self::DateTime(a), Self::DateTime(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Json(a), Self::Json(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        fn rank(v: &Value) -> u8 {
            match v {
                Value::Null => 0,
                Value::TinyInt(_) => 1,
                Value::Int(_) => 2,
                Value::BigInt(_) => 3,
                Value::Float(_) => 4,
                Value::Decimal(_) => 5,
                Value::Date(_) => 6,
                Value::DateTime(_) => 7,
                Value::Text(_) => 8,
                Value::Json(_) => 9,
                Value::Bytes(_) => 10,
            }
        }
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::TinyInt(a), Self::TinyInt(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::BigInt(a), Self::BigInt(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => normalize_f64(*a).total_cmp(&normalize_f64(*b)),
            (Self::Decimal(a), Self::Decimal(b)) => a.cmp_numeric(*b),
            (Self::Date(a), Self::Date(b)) => a.cmp(b),
            (Self::DateTime(a), Self::DateTime(b)) => a.cmp(b),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Json(a), Self::Json(b)) => crate::json::json_compare_str(a, b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

/// Compares two SQL `Value`s with MySQL `ORDER BY` semantics:
/// - `NULL` equals `NULL` and sorts before all non-NULL values (`ASC` = first, `DESC` = last).
/// - Numeric values (`TinyInt`, `Int`, `BigInt`, `Decimal`, `Float`) compare numerically.
/// - Temporal values (`Date`, `DateTime`) compare chronologically.
/// - Text/Bytes values compare lexicographically; JSON values use MySQL 8.4 JSON precedence.
pub fn sql_cmp_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
        (Value::Bytes(x), Value::Text(y)) => x.as_ref().cmp(y.as_bytes()),
        (Value::Text(x), Value::Bytes(y)) => x.as_bytes().cmp(y.as_ref()),
        (Value::Json(x), Value::Json(y)) => crate::json::json_compare_str(x, y),
        (Value::Date(x), Value::Date(y)) => x.cmp(y),
        (Value::DateTime(x), Value::DateTime(y)) => x.cmp(y),
        (Value::Date(x), Value::DateTime(y)) => (i64::from(*x) * MICROS_PER_DAY).cmp(y),
        (Value::DateTime(x), Value::Date(y)) => x.cmp(&(i64::from(*y) * MICROS_PER_DAY)),
        (Value::Decimal(x), Value::Decimal(y)) => x.cmp_numeric(*y),
        (Value::Decimal(x), _) if b.as_i64().is_some() => {
            x.cmp_numeric(DecimalVal::from_i128(i128::from(b.as_i64().unwrap())))
        }
        (_, Value::Decimal(y)) if a.as_i64().is_some() => {
            DecimalVal::from_i128(i128::from(a.as_i64().unwrap())).cmp_numeric(*y)
        }
        (Value::Decimal(x), Value::Float(y)) => {
            normalize_f64(x.to_f64()).total_cmp(&normalize_f64(*y))
        }
        (Value::Float(x), Value::Decimal(y)) => {
            normalize_f64(*x).total_cmp(&normalize_f64(y.to_f64()))
        }
        (Value::Float(x), Value::Float(y)) => normalize_f64(*x).total_cmp(&normalize_f64(*y)),
        (Value::Float(x), _) if b.as_i64().is_some() => {
            compare_i64_f64(b.as_i64().unwrap(), *x).reverse()
        }
        (_, Value::Float(y)) if a.as_i64().is_some() => compare_i64_f64(a.as_i64().unwrap(), *y),
        _ if a.as_i64().is_some() && b.as_i64().is_some() => {
            a.as_i64().unwrap().cmp(&b.as_i64().unwrap())
        }
        _ => a.cmp(b),
    }
}

/// Exact comparison between a signed `i64` and an `f64` without precision loss near `i64::MAX`.
fn compare_i64_f64(i: i64, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if f >= TWO_POW_63 {
        return Ordering::Less;
    }
    if f < -TWO_POW_63 {
        return Ordering::Greater;
    }
    let trunc = f.trunc();
    let fi = trunc as i64;
    match i.cmp(&fi) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            let frac = f - trunc;
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
    }
}

/// SQL 3-valued logic truth value (`TRUE`, `FALSE`, `UNKNOWN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    pub const fn from_bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }

    pub const fn is_true(self) -> bool {
        matches!(self, Self::True)
    }

    pub const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

impl Value {
    pub fn float(v: f64) -> Self {
        Self::Float(normalize_f64(v))
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::TinyInt(v) => Some(i64::from(v)),
            Self::Int(v) => Some(i64::from(v)),
            Self::BigInt(v) => Some(v),
            Self::Null
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match *self {
            Self::TinyInt(v) => Some(i32::from(v)),
            Self::Int(v) => Some(v),
            Self::BigInt(v) => i32::try_from(v).ok(),
            Self::Null
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::TinyInt(v) => Some(f64::from(v)),
            Self::Int(v) => Some(f64::from(v)),
            Self::BigInt(v) => Some(v as f64),
            Self::Float(v) => Some(v),
            Self::Decimal(d) => Some(d.to_f64()),
            Self::Null
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_decimal(&self) -> Option<DecimalVal> {
        match *self {
            Self::TinyInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::Int(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::BigInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::Decimal(d) => Some(d),
            Self::Null
            | Self::Float(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Json(s) => Some(s.as_ref()),
            Self::Null
            | Self::TinyInt(_)
            | Self::Int(_)
            | Self::BigInt(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_ref()),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::TinyInt(v) => write!(f, "{v}"),
            Self::Int(v) => write!(f, "{v}"),
            Self::BigInt(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{}", normalize_f64(*v)),
            Self::Decimal(d) => write!(f, "{d}"),
            Self::Date(days) => f.write_str(&format_date(*days)),
            Self::DateTime(us) => f.write_str(&format_datetime(*us)),
            Self::Text(s) => f.write_str(s),
            Self::Json(s) => f.write_str(s),
            Self::Bytes(b) => {
                f.write_str("0x")?;
                for byte in b.iter() {
                    write!(f, "{byte:02X}")?;
                }
                Ok(())
            }
        }
    }
}

/// Typed output of executing one SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryOutput {
    /// Result set from `SELECT` (column metadata is preserved even when `rows` is empty).
    Rows {
        columns: Vec<ColumnMeta>,
        rows: Vec<Vec<Value>>,
    },
    /// Status counts from DDL/DML statements.
    ///
    /// `affected_rows` equals `matched_rows` when `SessionConfig::found_rows` is true
    /// (matching `mysql2`'s `CLIENT_FOUND_ROWS`) and `changed_rows` when false
    /// (matching the MySQL CLI default).
    Exec {
        matched_rows: u64,
        changed_rows: u64,
        affected_rows: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_stays_compact_32_bytes_on_64bit() {
        // `String` (24B) + discriminant (8B aligned) = 32B; using `[u8; 16]` inside `DecimalVal`
        // keeps `align_of::<Value>() == 8` and `size_of::<Value>() == 32` (instead of 48B with i128).
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<Value>(), 32);
            assert_eq!(std::mem::align_of::<Value>(), 8);
        }
    }

    #[test]
    fn decimal_parse_rescale_arithmetic_and_ordering() {
        let a = DecimalVal::parse_str("19.99").unwrap();
        let b = DecimalVal::parse_str("0.01").unwrap();
        let sum = a.checked_add(b).unwrap();
        assert_eq!(sum.to_string(), "20.00");

        let neg = DecimalVal::parse_str("-12.345").unwrap();
        assert_eq!(neg.rescale(10, 2).unwrap().to_string(), "-12.35");
        assert_eq!(
            DecimalVal::parse_str("12.345")
                .unwrap()
                .rescale(10, 2)
                .unwrap()
                .to_string(),
            "12.35"
        );
        assert!(
            DecimalVal::parse_str("100.00")
                .unwrap()
                .rescale(4, 2)
                .is_err()
        );
        assert_eq!(
            DecimalVal::parse_str("1.50")
                .unwrap()
                .cmp_numeric(DecimalVal::parse_str("1.5").unwrap()),
            Ordering::Equal
        );
        assert_eq!(
            DecimalVal::parse_str("-0.5")
                .unwrap()
                .cmp_numeric(DecimalVal::parse_str("-0.25").unwrap()),
            Ordering::Less
        );
        let div = DecimalVal::parse_str("10")
            .unwrap()
            .checked_div(DecimalVal::parse_str("4").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(div.to_string(), "2.5000");

        // Devin Review regression: high-scale identity division must stay bit-exact (no f64 loss).
        let exact_div = DecimalVal::parse_str("123456789012345.1234")
            .unwrap()
            .checked_div(DecimalVal::parse_str("1.000000000000000000").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(exact_div.to_string(), "123456789012345.12340000");

        // Devin Review regression: high-scale multiplication must not falsely overflow before scale drop.
        let exact_mul = DecimalVal::parse_str("10000000000000.0000000000")
            .unwrap()
            .checked_mul(DecimalVal::parse_str("100.000000000000000000").unwrap())
            .unwrap();
        assert_eq!(exact_mul.to_string(), "1000000000000000.000000000000000000");
    }

    #[test]
    fn civil_date_and_datetime_roundtrip_and_validation() {
        for s in [
            "1970-01-01",
            "2000-02-29",
            "2024-02-29",
            "2026-12-17",
            "0001-01-01",
            "9999-12-31",
        ] {
            let days = parse_date_str(s).unwrap();
            assert_eq!(format_date(days), s);
        }
        assert!(parse_date_str("2023-02-29").is_err());
        assert!(parse_date_str("2026-13-01").is_err());
        assert!(parse_date_str("2026-04-31").is_err());

        for dt in [
            "1970-01-01 00:00:00",
            "1969-12-31 23:59:59",
            "2026-12-17 13:45:09",
            "2026-12-17 13:45:09.123456",
        ] {
            let us = parse_datetime_str(dt).unwrap();
            assert_eq!(format_datetime(us), dt);
        }
        assert_eq!(
            format_datetime(parse_datetime_str("2026-12-17T08:05:01").unwrap()),
            "2026-12-17 08:05:01"
        );
        assert_eq!(
            format_datetime(parse_datetime_str("2026-12-17T08:05:01Z").unwrap()),
            "2026-12-17 08:05:01"
        );
        assert_eq!(
            format_datetime(parse_datetime_str("2026-12-17T08:05:01.25Z").unwrap()),
            "2026-12-17 08:05:01.250000"
        );
        assert!(parse_datetime_str("2026-12-17 24:00:00").is_err());
        assert_eq!(
            parse_datetime_str("2026-12-18T12:00:00."),
            Err("empty fractional seconds")
        );
        assert_eq!(
            parse_datetime_str("2026-12-18T12:00:00.Z"),
            Err("empty fractional seconds")
        );
        assert_eq!(
            parse_datetime_str("2026-12-18 12:00:00."),
            Err("empty fractional seconds")
        );
        assert!(parse_datetime_str("2026-12-18T12:00:00.1234567Z").is_err());
        assert!(parse_datetime_str("2026-12-18T12:00:00.ZZ").is_err());

        // BUG_0007: fractional-seconds truncation across fsp 0..=6 (including pre-1970 timestamps).
        let us = parse_datetime_str("2026-12-17 13:45:09.123456").unwrap();
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 0)),
            "2026-12-17 13:45:09"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 1)),
            "2026-12-17 13:45:09.100000"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 2)),
            "2026-12-17 13:45:09.120000"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 3)),
            "2026-12-17 13:45:09.123000"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 4)),
            "2026-12-17 13:45:09.123400"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 5)),
            "2026-12-17 13:45:09.123450"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(us, 6)),
            "2026-12-17 13:45:09.123456"
        );
        let pre1970 = parse_datetime_str("1969-12-31 23:59:58.765433").unwrap();
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(pre1970, 3)),
            "1969-12-31 23:59:58.765000"
        );
        assert_eq!(
            format_datetime(truncate_datetime_us_to_fsp(pre1970, 0)),
            "1969-12-31 23:59:58"
        );
        assert_eq!(current_utc_datetime_us().rem_euclid(MICROS_PER_SEC), 0);
        assert!(current_utc_datetime_us_precise() > 0);
    }
}
