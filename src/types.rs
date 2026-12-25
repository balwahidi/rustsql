use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::collation::Collation;

/// MySQL classic protocol field type codes verified against MySQL 8.4.9 in Wave A E01.
pub const MYSQL_TYPE_TINY: u8 = 1;
pub const MYSQL_TYPE_SHORT: u8 = 2;
pub const MYSQL_TYPE_LONG: u8 = 3;
pub const MYSQL_TYPE_FLOAT: u8 = 4;
pub const MYSQL_TYPE_DOUBLE: u8 = 5;
pub const MYSQL_TYPE_TIMESTAMP: u8 = 7;
pub const MYSQL_TYPE_LONGLONG: u8 = 8;
pub const MYSQL_TYPE_INT24: u8 = 9;
pub const MYSQL_TYPE_DATE: u8 = 10;
pub const MYSQL_TYPE_TIME: u8 = 11;
pub const MYSQL_TYPE_DATETIME: u8 = 12;
pub const MYSQL_TYPE_YEAR: u8 = 13;
pub const MYSQL_TYPE_BIT: u8 = 16;
pub const MYSQL_TYPE_JSON: u8 = 245;
pub const MYSQL_TYPE_NEWDECIMAL: u8 = 246;
pub const MYSQL_TYPE_ENUM: u8 = 247;
pub const MYSQL_TYPE_SET: u8 = 248;
pub const MYSQL_TYPE_BLOB: u8 = 252;
pub const MYSQL_TYPE_VAR_STRING: u8 = 253;
pub const MYSQL_TYPE_STRING: u8 = 254;

/// Maximum supported `DECIMAL(p, s)` precision (`1..=38`, exact `i128`).
pub const MAX_DECIMAL_PRECISION: u8 = 38;
/// Maximum supported `DECIMAL(p, s)` scale (`0..=18`).
pub const MAX_DECIMAL_SCALE: u8 = 18;
/// Most fraction digits an expression result shows (MySQL's `DECIMAL_MAX_SCALE`).
pub const MAX_DECIMAL_RESULT_SCALE: u8 = 30;
/// Most fraction digits a value carries internally (four 9-digit words, as MySQL counts them).
pub const MAX_DECIMAL_VALUE_SCALE: u8 = 36;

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
///
/// Like MySQL, a quotient keeps more fraction digits than it shows: `scale` counts every digit,
/// and the last `hidden` of them are used in further arithmetic, comparisons and column writes
/// but are rounded away when the value is shown.
#[derive(Clone, Copy)]
pub struct DecimalVal {
    bytes: [u8; 16],
    scale: u8,
    hidden: u8,
    /// How many of the last digits are zeros that were added for the type of a `COALESCE`,
    /// `IFNULL`, `IF` or `CASE`, plus [`QUIET`] if they are not printed and [`WIDE`].
    padding: u8,
}

/// See [`DecimalVal::padded`].
const QUIET: u8 = 0x80;

/// See [`DecimalVal::with_wide_type`].
const WIDE: u8 = 0x40;

impl DecimalVal {
    #[inline]
    pub const fn new(unscaled: i128, scale: u8) -> Self {
        Self {
            bytes: unscaled.to_le_bytes(),
            scale,
            hidden: 0,
            padding: 0,
        }
    }

    /// `unscaled / 10^scale`, showing `shown` fraction digits (at most `scale`).
    #[inline]
    pub const fn with_shown(unscaled: i128, scale: u8, shown: u8) -> Self {
        Self {
            bytes: unscaled.to_le_bytes(),
            scale,
            hidden: scale.saturating_sub(shown),
            padding: 0,
        }
    }

    /// Fraction digits shown when the value is printed or materialized.
    #[inline]
    pub const fn shown_scale(self) -> u8 {
        self.scale - self.hidden
    }

    #[inline]
    pub const fn has_hidden(self) -> bool {
        self.hidden != 0
    }

    /// The value rounded to the digits it shows.
    #[inline]
    pub fn rounded(self) -> Self {
        if self.hidden == 0 {
            return self;
        }
        Self::new(
            div_round_half_away(self.unscaled(), pow10_i128(self.hidden)),
            self.shown_scale(),
        )
    }

    /// The same number showing every digit it carries (MySQL does this when a value is
    /// stored in a string column or a user variable).
    #[inline]
    pub const fn unhidden(self) -> Self {
        Self { hidden: 0, ..self }
    }

    /// The same number as a result with `scale` fraction digits, as far as they fit. If `quiet`,
    /// it is still printed with the digits it had, until it is [materialized](Self::materialized).
    #[must_use]
    pub fn padded(self, scale: u8, quiet: bool) -> Self {
        if self.shown_scale() >= scale {
            return self;
        }
        let more = scale.saturating_sub(self.scale);
        match self.unscaled().checked_mul(pow10_i128(more)) {
            Some(n) if self.hidden == 0 => Self {
                padding: (self.padding & !QUIET) + more + if quiet { QUIET } else { 0 },
                ..Self::new(n, self.scale + more)
            },
            Some(n) => Self::with_shown(n, self.scale + more, scale),
            None => self,
        }
    }

    /// The number without the digits that [`padded`](Self::padded) added.
    #[must_use]
    pub fn unpadded(self) -> Self {
        let padding = self.padding & !(QUIET | WIDE);
        if padding == 0 {
            return self;
        }
        Self::new(self.unscaled() / pow10_i128(padding), self.scale - padding)
    }

    /// The same number as a value of the type `DECIMAL(65,30)`, which MySQL gives to a string
    /// bound to a parameter. MySQL fills results up to 30 digits with zeros, which would leave
    /// only 8 digits before the point here, so a result keeps its own digits; but a quotient
    /// shows all of them.
    #[must_use]
    pub const fn with_wide_type(self) -> Self {
        Self {
            padding: self.padding | WIDE,
            ..self
        }
    }

    const fn has_wide_type(self) -> bool {
        self.padding & WIDE != 0
    }

    /// Gives a result the wide type if one of its operands has it.
    const fn widened(self, wide: bool) -> Self {
        if wide { self.with_wide_type() } else { self }
    }

    /// The number with exactly the digits that are printed.
    #[inline]
    #[must_use]
    pub fn printed(self) -> Self {
        if self.padding & QUIET != 0 {
            self.unpadded()
        } else {
            self.materialized()
        }
    }

    /// The same number, printed with the digits that [`padded`](Self::padded) added.
    #[inline]
    #[must_use]
    pub const fn with_all_digits(self) -> Self {
        Self {
            padding: self.padding & !QUIET,
            ..self
        }
    }

    /// The number as a temporary table keeps it, with exactly the digits of its type.
    #[inline]
    #[must_use]
    pub fn materialized(self) -> Self {
        Self {
            padding: 0,
            ..self.rounded()
        }
    }

    /// The result of an operation. As in MySQL, a computed zero keeps no hidden digits.
    fn computed(unscaled: i128, scale: u8, shown: u8) -> Self {
        if unscaled == 0 {
            Self::new(0, shown)
        } else {
            Self::with_shown(unscaled, scale, shown)
        }
    }

    /// `unscaled` at `scale` digits: exact when widening, truncated toward zero when narrowing.
    fn unscaled_at(self, scale: u8) -> Option<i128> {
        if scale >= self.scale {
            self.unscaled().checked_mul(pow10_i128(scale - self.scale))
        } else {
            Some(self.unscaled() / pow10_i128(self.scale - scale))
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
            .map(|n| Self::with_shown(n, self.scale, self.shown_scale()))
            .map(|n| n.widened(self.has_wide_type()))
    }

    #[inline]
    pub fn abs(self) -> Option<Self> {
        self.unscaled()
            .checked_abs()
            .map(|n| Self::with_shown(n, self.scale, self.shown_scale()))
            .map(|n| n.widened(self.has_wide_type()))
    }

    /// Parses an ASCII decimal string (e.g. `"12.34"`, `"-0.05"`, `".5"`, `"+100"`, `"2.5e-3"`).
    ///
    /// Digits past [`MAX_DECIMAL_VALUE_SCALE`], or past what `i128` can hold, are rounded off.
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
        let mut scale: i32 = 0;
        // First digit that did not fit, and whether any such digit exists.
        let mut dropped: Option<u128> = None;

        while pos < bytes.len() {
            let b = bytes[pos];
            if b == b'.' {
                if seen_dot {
                    return Err("multiple decimal points");
                }
                seen_dot = true;
            } else if b.is_ascii_digit() {
                seen_digit = true;
                let d = u128::from(b - b'0');
                let next = if dropped.is_some() || scale >= i32::from(MAX_DECIMAL_VALUE_SCALE) {
                    None
                } else {
                    acc.checked_mul(10)
                        .and_then(|v| v.checked_add(d))
                        .filter(|v| *v <= i128::MAX as u128 + u128::from(neg))
                };
                match next {
                    Some(v) => {
                        acc = v;
                        scale += i32::from(seen_dot);
                    }
                    // An integer digit that does not fit is an overflow; a fraction digit
                    // only loses precision.
                    None if !seen_dot => return Err("decimal literal overflow"),
                    None => {
                        dropped.get_or_insert(d);
                    }
                }
            } else if (b == b'e' || b == b'E') && seen_digit {
                break;
            } else {
                return Err("invalid character in decimal");
            }
            pos += 1;
        }
        if !seen_digit {
            return Err("missing digits in decimal");
        }
        if dropped.is_some_and(|d| d >= 5) {
            acc = acc.checked_add(1).ok_or("decimal literal overflow")?;
        }

        if pos < bytes.len() {
            // Exponent: shift the decimal point.
            let exp = &s[pos + 1..];
            let digits = exp.strip_prefix(['+', '-']).unwrap_or(exp);
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return Err("invalid character in decimal");
            }
            let exp: i32 = exp.parse().unwrap_or(if exp.starts_with('-') {
                -10_000
            } else {
                10_000
            });
            scale = scale.saturating_sub(exp.clamp(-10_000, 10_000));
            if acc == 0 {
                scale = scale.clamp(0, i32::from(MAX_DECIMAL_VALUE_SCALE));
            }
            if scale < 0 {
                let shift = scale.unsigned_abs();
                if shift > u32::from(MAX_DECIMAL_PRECISION) {
                    return Err("decimal literal overflow");
                }
                acc = acc
                    .checked_mul(pow10_u128(shift as u8))
                    .ok_or("decimal literal overflow")?;
                scale = 0;
            }
            let excess = scale - i32::from(MAX_DECIMAL_VALUE_SCALE);
            if excess > 0 {
                acc = if excess > i32::from(MAX_DECIMAL_PRECISION) {
                    0
                } else {
                    let div = pow10_u128(excess as u8);
                    acc / div + u128::from(acc % div >= div / 2)
                };
                scale = i32::from(MAX_DECIMAL_VALUE_SCALE);
            }
        }

        let unscaled = signed_from_mag(acc, neg).ok_or("decimal literal out of range")?;
        Ok(Self::new(unscaled, scale as u8))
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
            // `ROUND` never shows more digits than its argument does.
            let ts = (d as u32).min(u32::from(self.shown_scale())) as u8;
            if ts >= self.scale {
                Ok(self.unhidden())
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
        let scale = self.scale.max(other.scale);
        if let (Some(a), Some(b)) = (self.unscaled_at(scale), other.unscaled_at(scale)) {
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
        let plain = |d: Self| d.hidden == 0 && !d.has_wide_type();
        if self.scale == rhs.scale && plain(self) && plain(rhs) {
            let sum = self.unscaled().checked_add(rhs.unscaled())?;
            return Some(Self::new(sum, self.scale));
        }
        self.add_or_sub(rhs, i128::checked_add)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.add_or_sub(rhs, i128::checked_sub)
    }

    fn add_or_sub(self, rhs: Self, op: fn(i128, i128) -> Option<i128>) -> Option<Self> {
        let shown = self.shown_scale().max(rhs.shown_scale());
        let mut scale = self.scale.max(rhs.scale);
        let wide = self.has_wide_type() || rhs.has_wide_type();
        loop {
            if let (Some(a), Some(b)) = (self.unscaled_at(scale), rhs.unscaled_at(scale))
                && let Some(sum) = op(a, b)
            {
                return Some(Self::computed(sum, scale, shown).widened(wide));
            }
            // Give up hidden digits before reporting an overflow.
            if scale <= shown {
                return None;
            }
            scale -= 1;
        }
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let total = u16::from(self.scale) + u16::from(rhs.scale);
        let shown = (u16::from(self.shown_scale()) + u16::from(rhs.shown_scale()))
            .min(u16::from(MAX_DECIMAL_RESULT_SCALE)) as u8;
        let mut scale = total.min(u16::from(MAX_DECIMAL_VALUE_SCALE)) as u8;
        let wide = self.has_wide_type() || rhs.has_wide_type();
        if u16::from(scale) == total
            && let Some(prod) = self.unscaled().checked_mul(rhs.unscaled())
        {
            return Some(Self::computed(prod, scale, shown).widened(wide));
        }
        let neg = (self.unscaled() < 0) ^ (rhs.unscaled() < 0);
        let prod = mul_u128_to_u256(
            self.unscaled().unsigned_abs(),
            rhs.unscaled().unsigned_abs(),
        );
        // A product too wide for `i128` gives up hidden digits, then shows at most 18.
        let narrow = shown.min(MAX_DECIMAL_SCALE);
        loop {
            let at_shown = scale <= shown;
            if let Some(mag) = drop_u256_digits(prod, total - u16::from(scale), at_shown)
                && let Some(q) = signed_from_mag(mag, neg)
            {
                return Some(Self::computed(q, scale, shown).widened(wide));
            }
            if scale <= narrow {
                return None;
            }
            scale = if at_shown { narrow } else { scale - 1 };
        }
    }

    /// Exact decimal division as MySQL does it: the quotient shows the dividend's digits plus
    /// four, and internally keeps whole 9-digit words, truncated.
    /// Uses exact 256-bit integer arithmetic with zero floating-point fallback.
    /// Returns `Ok(None)` on division by zero, `Err` on overflow.
    pub fn checked_div(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        const OVERFLOW: &str = "decimal division overflow";
        if rhs.is_zero() {
            return Ok(None);
        }
        let words = |digits: u8| digits.div_ceil(9) * 9;
        let (frac1, frac2) = (words(self.scale), words(rhs.scale));
        let precision_increment = crate::stmt_env::get().div_increment;
        let increment =
            precision_increment.saturating_sub((frac1 - self.scale) + (frac2 - rhs.scale));
        let full = words(frac1 + frac2 + increment).min(MAX_DECIMAL_VALUE_SCALE);
        let shown = if self.has_wide_type() {
            full
        } else {
            self.shown_scale() + precision_increment
        }
        .min(MAX_DECIMAL_RESULT_SCALE);
        let narrow = shown.min(MAX_DECIMAL_SCALE);
        let mut scale = full;
        let neg = (self.unscaled() < 0) ^ (rhs.unscaled() < 0);
        let a = self.unscaled().unsigned_abs();
        let b = rhs.unscaled().unsigned_abs();
        loop {
            let at_shown = scale <= shown;
            // q = a * 10^(scale + rhs.scale - self.scale) / b, truncated as MySQL does it. If
            // the digits do not fit, the narrowed quotient is rounded to what it shows.
            let shift = i16::from(scale) + i16::from(rhs.scale) - i16::from(self.scale);
            if let Some(mag) = scaled_quotient(a, b, shift, at_shown && scale < full)
                && let Some(q) = signed_from_mag(mag, neg)
            {
                return Ok(Some(
                    Self::computed(q, scale, shown).widened(self.has_wide_type()),
                ));
            }
            if scale <= narrow {
                return Err(OVERFLOW);
            }
            scale = if at_shown { narrow } else { scale - 1 };
        }
    }

    /// Exact decimal modulo (`a % b`). Returns `Ok(None)` on division by zero.
    pub fn checked_rem(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        if rhs.is_zero() {
            return Ok(None);
        }
        let shown = self.shown_scale().max(rhs.shown_scale());
        let scale = self.scale.max(rhs.scale);
        // A divisor too large to express at the dividend's scale exceeds the dividend.
        let Some(b) = rhs.unscaled_at(scale) else {
            return Ok(Some(Self::with_shown(self.unscaled(), self.scale, shown)));
        };
        // `|a| * 10^(scale - self.scale) mod |b|`, digit by digit so that it cannot overflow.
        let m = b.unsigned_abs();
        let add = |x: u128, y: u128| if x + y >= m { x + y - m } else { x + y };
        let mut rem = self.unscaled().unsigned_abs() % m;
        for _ in self.scale..scale {
            let two = add(rem, rem);
            let four = add(two, two);
            rem = add(add(four, four), two);
        }
        let rem = signed_from_mag(rem, self.unscaled() < 0).ok_or("decimal modulo overflow")?;
        Ok(Some(
            Self::computed(rem, scale, shown).widened(self.has_wide_type() || rhs.has_wide_type()),
        ))
    }

    /// The nearest `f64`.
    pub fn to_f64(self) -> f64 {
        // Both operands are exact below these bounds, so one IEEE division rounds correctly.
        let v = if self.unscaled().unsigned_abs() <= (1u128 << 53) && self.scale <= 22 {
            (self.unscaled() as f64) / (pow10_i128(self.scale) as f64)
        } else {
            // `<digits>e-<scale>` always parses, and Rust's parser rounds correctly.
            format!("{}e-{}", self.unscaled(), self.scale)
                .parse()
                .unwrap_or(0.0)
        };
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

/// Exact `u256 / u128` quotient and remainder.
fn div_u256_by_u128(num: [u64; 4], den: u128) -> ([u64; 4], u128) {
    debug_assert!(den != 0);
    if num[2] == 0 && num[3] == 0 {
        let n = (u128::from(num[1]) << 64) | u128::from(num[0]);
        let q = n / den;
        return ([q as u64, (q >> 64) as u64, 0, 0], n % den);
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
    (q, rem_lo)
}

/// `num / 10^digits`, rounded half up or truncated; `None` if it does not fit in `u128`.
fn drop_u256_digits(num: [u64; 4], digits: u16, round: bool) -> Option<u128> {
    if digits == 0 {
        return (num[2] == 0 && num[3] == 0)
            .then(|| (u128::from(num[1]) << 64) | u128::from(num[0]));
    }
    // `10^digits` can pass `u128`, so divide in two steps; only the second one rounds.
    let first = digits.saturating_sub(u16::from(MAX_DECIMAL_PRECISION));
    let mut num = num;
    if first > 0 {
        num = div_u256_by_u128(num, pow10_u128(first as u8)).0;
    }
    let (q, rem) = div_u256_by_u128(num, pow10_u128((digits - first) as u8));
    if q[2] != 0 || q[3] != 0 {
        return None;
    }
    let q = (u128::from(q[1]) << 64) | u128::from(q[0]);
    let den = pow10_u128((digits - first) as u8);
    if round && rem >= den - rem {
        q.checked_add(1)
    } else {
        Some(q)
    }
}

/// `a * 10^shift / b` for `shift >= 0` (negative shifts divide further), rounded half up or
/// truncated; `None` if it does not fit in `u128`.
fn scaled_quotient(a: u128, b: u128, shift: i16, round: bool) -> Option<u128> {
    let finish = |q: u128, rem: u128, den: u128| {
        if round && rem >= den - rem {
            q.checked_add(1)
        } else {
            Some(q)
        }
    };
    if shift < 0 {
        return match b.checked_mul(pow10_u128(u8::try_from(-shift).ok()?)) {
            Some(den) => finish(a / den, a % den, den),
            // The divisor is over twice the dividend, so the quotient rounds to zero.
            None => Some(0),
        };
    }
    let narrow =
        |q: [u64; 4]| (q[2] == 0 && q[3] == 0).then(|| (u128::from(q[1]) << 64) | u128::from(q[0]));
    // Long division in steps of at most 38 digits, so `a * 10^shift` never leaves 256 bits.
    let mut shift = u16::try_from(shift).ok()?;
    let mut q = a / b;
    let mut rem = a % b;
    while shift > 0 {
        let step = shift.min(u16::from(MAX_DECIMAL_PRECISION)) as u8;
        let factor = pow10_u128(step);
        let (part, next) = div_u256_by_u128(mul_u128_to_u256(rem, factor), b);
        q = q.checked_mul(factor)?.checked_add(narrow(part)?)?;
        rem = next;
        shift -= u16::from(step);
    }
    finish(q, rem, b)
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
        if self.hidden != 0 || self.padding & QUIET != 0 {
            return self.printed().fmt(f);
        }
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
        self.unscaled() == other.unscaled()
            && self.scale == other.scale
            && self.hidden == other.hidden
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

/// Parses a date as MySQL reads one (`2024-1-2`, `20240102`); nothing may follow it.
pub fn parse_date_str(raw: &str) -> Result<i32, &'static str> {
    match crate::temporal::parse_datetime(raw) {
        Some(p) if !p.has_time && !p.truncated => p
            .micros()
            .map(|us| us.div_euclid(MICROS_PER_DAY) as i32)
            .ok_or("calendar date out of range"),
        _ => Err("expected YYYY-MM-DD date"),
    }
}

/// Parses a date or a date and time as MySQL reads them, with an optional `Z` after a time.
pub fn parse_datetime_str(raw: &str) -> Result<i64, &'static str> {
    let s = raw.trim();
    let (s, zulu) = match s.strip_suffix('Z') {
        Some(rest) => (rest, true),
        None => (s, false),
    };
    if s.ends_with('.') {
        return Err("empty fractional seconds");
    }
    let p = crate::temporal::parse_datetime(s).ok_or("expected YYYY-MM-DD HH:MM:SS datetime")?;
    if p.truncated || (zulu && !p.has_time) {
        return Err("invalid trailing datetime characters");
    }
    if zulu && s.split_once('.').is_some_and(|(_, f)| f.len() > 6) {
        return Err("fractional seconds exceed 6 digits");
    }
    p.micros().ok_or("datetime out of range")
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

/// Maximum magnitude of a MySQL `TIME` value in microseconds (`838:59:59.000000`).
pub const MAX_TIME_MICROS: i64 = (838 * 3600 + 59 * 60 + 59) * MICROS_PER_SEC;

/// Parses a MySQL `TIME` string (`[+-]H[HH]:MM[:SS[.ffffff]]`, `[+-]D HH:MM[:SS[.ffffff]]`,
/// compact `[+-][HHMM]SS[.ffffff]`, or datetime string time component).
pub fn parse_time_str(raw: &str) -> Result<i64, &'static str> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty TIME string");
    }
    // Accept full datetime string by extracting the time component.
    if s.len() >= 19
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && (s.as_bytes()[10] == b' ' || s.as_bytes()[10] == b'T')
    {
        let dt = parse_datetime_str(s)?;
        return Ok(dt.rem_euclid(MICROS_PER_DAY));
    }

    let bytes = s.as_bytes();
    let (neg, rest) = if bytes[0] == b'-' {
        (true, &s[1..])
    } else if bytes[0] == b'+' {
        (false, &s[1..])
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return Err("missing digits in TIME");
    }

    // Optional `D ` day prefix (`D HH:MM[:SS[.ffffff]]`).
    let (day_hours, time_part) = if let Some((day_str, after_sp)) = rest.split_once(' ') {
        let days = parse_ascii_digits(day_str.as_bytes()).ok_or("invalid TIME day prefix")?;
        let dh = u64::from(days)
            .checked_mul(24)
            .ok_or("TIME value out of range")?;
        (dh, after_sp.trim_start())
    } else {
        (0u64, rest)
    };

    let (hms_part, frac_part) = match time_part.split_once('.') {
        Some((h, f)) => {
            if f.is_empty() {
                return Err("empty fractional seconds in TIME");
            }
            if f.len() > 6 {
                return Err("TIME fractional seconds exceed 6 digits");
            }
            let raw_f =
                parse_ascii_digits(f.as_bytes()).ok_or("invalid TIME fractional seconds")?;
            let micros = raw_f * 10u32.pow((6 - f.len()) as u32);
            (h, micros)
        }
        None => (time_part, 0u32),
    };

    let (hours, minutes, seconds) = if hms_part.contains(':') {
        let mut parts = hms_part.split(':');
        let h_s = parts.next().ok_or("invalid TIME hour")?;
        let m_s = parts.next().ok_or("invalid TIME minute")?;
        let s_s = parts.next();
        if parts.next().is_some() {
            return Err("too many colons in TIME value");
        }
        let h = u64::from(parse_ascii_digits(h_s.as_bytes()).ok_or("invalid TIME hour")?);
        let m = parse_ascii_digits(m_s.as_bytes()).ok_or("invalid TIME minute")?;
        let sec = match s_s {
            Some(ss) => parse_ascii_digits(ss.as_bytes()).ok_or("invalid TIME second")?,
            None => 0,
        };
        if m > 59 || sec > 59 {
            return Err("TIME minute/second out of range");
        }
        (day_hours + h, u64::from(m), u64::from(sec))
    } else {
        if day_hours != 0 {
            return Err("expected HH:MM:SS after TIME day prefix");
        }
        let d = hms_part.as_bytes();
        if d.is_empty() || d.len() > 7 || !d.iter().all(u8::is_ascii_digit) {
            return Err("invalid compact TIME literal");
        }
        let total = parse_ascii_digits(d).ok_or("invalid TIME digits")?;
        let sec = total % 100;
        let m = (total / 100) % 100;
        let h = total / 10_000;
        if m > 59 || sec > 59 {
            return Err("TIME minute/second out of range");
        }
        (u64::from(h), u64::from(m), u64::from(sec))
    };

    let total_secs = hours
        .checked_mul(3600)
        .and_then(|v| v.checked_add(minutes * 60 + seconds))
        .ok_or("TIME value out of range")?;
    let total_us = i64::try_from(total_secs)
        .ok()
        .and_then(|s| s.checked_mul(MICROS_PER_SEC))
        .and_then(|u| u.checked_add(i64::from(frac_part)))
        .ok_or("TIME value out of range")?;
    if total_us > MAX_TIME_MICROS {
        return Err("TIME value out of range (-838:59:59..=838:59:59)");
    }
    Ok(if neg && total_us != 0 {
        -total_us
    } else {
        total_us
    })
}

/// Decomposes a signed microsecond `TIME` duration into `(neg, hours, minutes, seconds, micros)`.
pub fn time_to_parts(us: i64) -> (bool, u32, u8, u8, u32) {
    let neg = us < 0;
    let abs = us.unsigned_abs();
    let total_secs = abs / (MICROS_PER_SEC as u64);
    let micros = (abs % (MICROS_PER_SEC as u64)) as u32;
    let hours = (total_secs / 3600) as u32;
    let minutes = ((total_secs % 3600) / 60) as u8;
    let seconds = (total_secs % 60) as u8;
    (neg, hours, minutes, seconds, micros)
}

/// Truncates a signed `TIME` value toward zero to the requested fractional-seconds precision (`0..=6`).
pub fn truncate_time_us_to_fsp(us: i64, fsp: u8) -> i64 {
    let step: i64 = match fsp {
        0 => 1_000_000,
        1 => 100_000,
        2 => 10_000,
        3 => 1_000,
        4 => 100,
        5 => 10,
        _ => 1,
    };
    (us / step) * step
}

/// Formats a `TIME` microsecond duration (omits fractional part when `micros == 0`).
pub fn format_time(us: i64) -> String {
    let (neg, h, m, s, micros) = time_to_parts(us);
    let sign = if neg { "-" } else { "" };
    if micros == 0 {
        format!("{sign}{h:02}:{m:02}:{s:02}")
    } else {
        format!("{sign}{h:02}:{m:02}:{s:02}.{micros:06}")
    }
}

/// Formats a `TIME(fsp)` microsecond duration with exact `fsp` (`0..=6`) fractional digits.
pub fn format_time_fsp(us: i64, fsp: u8) -> String {
    let (neg, h, m, s, micros) = time_to_parts(truncate_time_us_to_fsp(us, fsp));
    let sign = if neg { "-" } else { "" };
    if fsp == 0 {
        format!("{sign}{h:02}:{m:02}:{s:02}")
    } else {
        let fsp = fsp.min(6) as usize;
        let frac = format!("{micros:06}");
        format!("{sign}{h:02}:{m:02}:{s:02}.{}", &frac[..fsp])
    }
}

/// Parses an integer value into a MySQL `YEAR` (`0` -> `0000`, `1..=69` -> `2001..=2069`,
/// `70..=99` -> `1970..=1999`, `1901..=2155` -> itself).
pub fn parse_year_i64(n: i64) -> Result<u16, &'static str> {
    match n {
        0 => Ok(0),
        1..=69 => Ok((2000 + n) as u16),
        70..=99 => Ok((1900 + n) as u16),
        1901..=2155 => Ok(n as u16),
        _ => Err("YEAR value out of range"),
    }
}

/// Parses a string value into a MySQL `YEAR` (`"0"` / `"00"` -> `2000`, `"0000"` -> `0`,
/// `"01".."69"` -> `2001..=2069`, `"70".."99"` -> `1970..=1999`, `"1901".."2155"` -> itself).
pub fn parse_year_str(raw: &str) -> Result<u16, &'static str> {
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid YEAR string");
    }
    if s == "0000" {
        return Ok(0);
    }
    let val = parse_ascii_digits(s.as_bytes()).ok_or("YEAR value out of range")?;
    if s.len() <= 2 {
        if val == 0 {
            return Ok(2000);
        }
        return parse_year_i64(i64::from(val));
    }
    if s.len() == 4 && (1901..=2155).contains(&val) {
        return Ok(val as u16);
    }
    Err("YEAR value out of range")
}

/// Formats a `BIT(M)` value as minimal big-endian bytes covering `width` bits (`ceil(width / 8)`).
pub fn bit_to_be_bytes(value: u64, width: u8) -> Vec<u8> {
    let w = width.clamp(1, 64);
    let nbytes = usize::from(w).div_ceil(8);
    let full = value.to_be_bytes();
    full[8 - nbytes..].to_vec()
}

/// Supported column and result expression data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    TinyInt,
    TinyIntUnsigned,
    SmallInt,
    SmallIntUnsigned,
    MediumInt,
    MediumIntUnsigned,
    Int,
    IntUnsigned,
    BigInt,
    BigIntUnsigned,
    Float,
    Double,
    Decimal { precision: u8, scale: u8 },
    Date,
    DateTime,
    Timestamp,
    Time,
    Year,
    Bit(u8),
    Char(u32),
    Varchar(u32),
    Text,
    Enum,
    Set,
    Json,
    Blob,
    VarBinary(u32),
    Binary(u32),
}

impl ColumnType {
    /// Returns the MySQL 8.4 wire protocol field type code.
    pub const fn mysql_type(self) -> u8 {
        match self {
            Self::TinyInt | Self::TinyIntUnsigned => MYSQL_TYPE_TINY,
            Self::SmallInt | Self::SmallIntUnsigned => MYSQL_TYPE_SHORT,
            Self::MediumInt | Self::MediumIntUnsigned => MYSQL_TYPE_INT24,
            Self::Int | Self::IntUnsigned => MYSQL_TYPE_LONG,
            Self::BigInt | Self::BigIntUnsigned => MYSQL_TYPE_LONGLONG,
            Self::Float => MYSQL_TYPE_FLOAT,
            Self::Double => MYSQL_TYPE_DOUBLE,
            Self::Decimal { .. } => MYSQL_TYPE_NEWDECIMAL,
            Self::Date => MYSQL_TYPE_DATE,
            Self::DateTime => MYSQL_TYPE_DATETIME,
            Self::Timestamp => MYSQL_TYPE_TIMESTAMP,
            Self::Time => MYSQL_TYPE_TIME,
            Self::Year => MYSQL_TYPE_YEAR,
            Self::Bit(_) => MYSQL_TYPE_BIT,
            Self::Char(_) | Self::Binary(_) | Self::Enum | Self::Set => MYSQL_TYPE_STRING,
            Self::Varchar(_) | Self::VarBinary(_) => MYSQL_TYPE_VAR_STRING,
            Self::Text | Self::Blob => MYSQL_TYPE_BLOB,
            Self::Json => MYSQL_TYPE_JSON,
        }
    }

    /// Returns `true` for unsigned integer column types.
    pub const fn is_unsigned(self) -> bool {
        matches!(
            self,
            Self::TinyIntUnsigned
                | Self::SmallIntUnsigned
                | Self::MediumIntUnsigned
                | Self::IntUnsigned
                | Self::BigIntUnsigned
        )
    }

    /// The type of a value that a subquery or a window function gives for a column of this type.
    /// `ENUM` and `SET` values are only their labels there.
    pub const fn of_result(self) -> Self {
        match self {
            Self::Enum | Self::Set => Self::Varchar(255),
            other => other,
        }
    }

    /// Whether values of this type are integers, `DECIMAL`, `FLOAT` or `DOUBLE`.
    pub const fn is_number(self) -> bool {
        self.is_integer() || matches!(self, Self::Decimal { .. } | Self::Float | Self::Double)
    }

    /// Returns `true` for all integer column types (signed or unsigned).
    pub const fn is_integer(self) -> bool {
        matches!(
            self,
            Self::TinyInt
                | Self::TinyIntUnsigned
                | Self::SmallInt
                | Self::SmallIntUnsigned
                | Self::MediumInt
                | Self::MediumIntUnsigned
                | Self::Int
                | Self::IntUnsigned
                | Self::BigInt
                | Self::BigIntUnsigned
        )
    }

    /// Returns `true` for character string types that carry a `Collation` (`CHAR`, `VARCHAR`,
    /// `TEXT`, `ENUM`, `SET`).
    pub const fn is_text_like(self) -> bool {
        matches!(
            self,
            Self::Char(_) | Self::Varchar(_) | Self::Text | Self::Enum | Self::Set
        )
    }

    /// Returns the MySQL wire `ColumnDefinition41` `decimals` metadata field.
    pub const fn mysql_decimals(self) -> u8 {
        match self {
            Self::Decimal { scale, .. } => scale,
            Self::Float | Self::Double => 31,
            _ => 0,
        }
    }
}

// The size of a TEXT or BLOB column is a class kept in the column's `display_width`, which only
// ZEROFILL integers use otherwise. It is the number of bytes MySQL gives the length of a value:
// 1 TINY, 2 plain, 3 MEDIUM, 4 LONG. Columns of data directories from before have none, and keep
// the limits they had.

pub const LOB_TINY: u8 = 1;
pub const LOB_PLAIN: u8 = 2;
pub const LOB_MEDIUM: u8 = 3;
pub const LOB_LONG: u8 = 4;

/// The most bytes a TEXT or BLOB column of this class holds.
pub const fn lob_max_bytes(col_type: ColumnType, class: Option<u8>) -> Option<u32> {
    if !matches!(col_type, ColumnType::Text | ColumnType::Blob) {
        return None;
    }
    match class {
        Some(LOB_TINY) => Some(0xFF),
        Some(LOB_PLAIN) => Some(0xFFFF),
        Some(LOB_MEDIUM) => Some(0x00FF_FFFF),
        Some(LOB_LONG) => Some(u32::MAX),
        _ => None,
    }
}

/// The smallest class that holds `bytes`, as for `TEXT(M)` and `BLOB(M)`.
pub const fn lob_class_for(bytes: u64) -> u8 {
    if bytes <= 0xFF {
        LOB_TINY
    } else if bytes <= 0xFFFF {
        LOB_PLAIN
    } else if bytes <= 0x00FF_FFFF {
        LOB_MEDIUM
    } else {
        LOB_LONG
    }
}

/// `tinytext`, `blob`, `mediumtext` and the like.
pub const fn lob_type_name(col_type: ColumnType, class: Option<u8>) -> &'static str {
    let text = matches!(col_type, ColumnType::Text);
    match class {
        Some(LOB_TINY) if text => "tinytext",
        Some(LOB_TINY) => "tinyblob",
        Some(LOB_MEDIUM) if text => "mediumtext",
        Some(LOB_MEDIUM) => "mediumblob",
        Some(LOB_LONG) if text => "longtext",
        Some(LOB_LONG) => "longblob",
        _ if text => "text",
        _ => "blob",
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
    pub collation_id: u16,
    pub unsigned: bool,
    pub zerofill: bool,
    pub display_width: Option<u8>,
    pub is_enum: bool,
    pub is_set: bool,
    pub auto_increment: bool,
    /// Wire length of a result column, where it differs from the length of `col_type`.
    pub length: Option<u32>,
    /// What a view tells about the table column that this one is, if there is anything to tell.
    pub source: Option<Arc<ColumnSource>>,
}

/// Attributes of a table column that `INFORMATION_SCHEMA` shows for the column of a view, too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSource {
    pub comment: String,
    /// The collation of a column whose character set is not `utf8mb4` or `binary`.
    pub legacy_collation: Option<&'static str>,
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
            && self.collation_id == other.collation_id
            && self.unsigned == other.unsigned
            && self.zerofill == other.zerofill
            && self.display_width == other.display_width
            && self.is_enum == other.is_enum
            && self.is_set == other.is_set
            && self.auto_increment == other.auto_increment
            && self.length == other.length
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
        let collation_id = if col_type.is_text_like() || col_type == ColumnType::Json {
            Collation::Utf8mb4Bin.wire_id()
        } else {
            Collation::Binary.wire_id()
        };
        Self {
            name: name.into(),
            table: table.into(),
            schema: None,
            col_type,
            mysql_type: col_type.mysql_type(),
            not_null,
            primary_key,
            decimals: col_type.mysql_decimals(),
            collation_id,
            unsigned: col_type.is_unsigned(),
            zerofill: false,
            display_width: None,
            is_enum: matches!(col_type, ColumnType::Enum),
            is_set: matches!(col_type, ColumnType::Set),
            auto_increment: false,
            length: None,
            source: None,
        }
    }

    /// Whether the values are the labels of several `ENUM` or `SET` columns, as a `UNION` of them
    /// gives. Such a column keeps the type, but its values have no number and are strings.
    pub const fn has_labels(&self) -> bool {
        match self.col_type {
            ColumnType::Enum => !self.is_enum,
            ColumnType::Set => !self.is_set,
            _ => false,
        }
    }

    /// The type of a table column that is made from this one.
    pub const fn column_type(&self) -> ColumnType {
        if self.has_labels() {
            ColumnType::Varchar(255)
        } else {
            self.col_type
        }
    }

    pub fn with_schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = Some(schema.into());
        self
    }

    pub fn with_collation(mut self, collation: Collation) -> Self {
        self.collation_id = collation.wire_id();
        self
    }

    pub fn with_decimals(mut self, decimals: u8) -> Self {
        self.decimals = decimals;
        self
    }

    pub fn with_zerofill(mut self, zerofill: bool, display_width: Option<u8>) -> Self {
        self.zerofill = zerofill;
        self.display_width = display_width;
        self
    }

    pub fn with_auto_increment(mut self, auto_increment: bool) -> Self {
        self.auto_increment = auto_increment;
        self
    }
}

#[inline]
pub fn normalize_f32(v: f32) -> f32 {
    if v == 0.0 {
        0.0
    } else if v.is_nan() {
        f32::NAN
    } else {
        v
    }
}

#[inline]
pub fn normalize_f64(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else if v.is_nan() {
        f64::NAN
    } else {
        v
    }
}

/// Writes `v` as MySQL prints a `DOUBLE`: the shortest digits that read back as `v`, in exponent
/// form below `1e-15` and for whole numbers from `1e15`.
pub fn write_f64(out: &mut impl fmt::Write, v: f64) -> fmt::Result {
    let v = normalize_f64(v);
    let a = v.abs();
    let exponent_form = a != 0.0 && (a < 1e-15 || (a >= 1e15 && v.fract() == 0.0));
    // A value with a short binary fraction can lie exactly halfway between two shortest forms.
    // MySQL then takes the even digit, while Rust's `Display` rounds up.
    let bits = v.to_bits();
    let lowest_bit =
        ((bits >> 52) & 0x7ff) as i32 - 1075 + (bits | (1 << 52)).trailing_zeros() as i32;
    if a != 0.0 && (-40..0).contains(&lowest_bit) || (exponent_form && (1.0..1e300).contains(&a)) {
        let mut buf = ShortText::default();
        if exponent_form {
            fmt::Write::write_fmt(&mut buf, format_args!("{v:e}"))?;
        } else {
            fmt::Write::write_fmt(&mut buf, format_args!("{v}"))?;
        }
        let shortest = buf.as_str();
        let mantissa = shortest.split('e').next().unwrap_or("");
        let decimals = mantissa.split_once('.').map_or(0, |(_, f)| f.len());
        // A tie needs exactly one more binary fraction digit than the shortest form shows.
        if exponent_form || decimals as i32 + 1 == -lowest_bit {
            let even = if exponent_form {
                format!("{v:.decimals$e}")
            } else {
                format!("{v:.decimals$}")
            };
            if even.parse() == Ok(v) {
                return out.write_str(&even);
            }
        }
        return out.write_str(shortest);
    }
    if exponent_form {
        write!(out, "{v:e}")
    } else {
        write!(out, "{v}")
    }
}

/// A stack buffer for one formatted `f64` (at most 24 characters in exponent form, and under
/// 64 in the plain form used from `1e-15` on).
struct ShortText {
    bytes: [u8; 64],
    len: usize,
}

impl Default for ShortText {
    fn default() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
        }
    }
}

impl ShortText {
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

impl fmt::Write for ShortText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// [`write_f64`] into a new string.
pub fn format_f64(v: f64) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_f64(&mut out, v);
    out
}

/// The `f64` nearest the six significant digits MySQL shows for a `FLOAT`.
fn f32_shown(v: f32) -> f64 {
    let v = f64::from(v);
    format!("{v:.5e}").parse().unwrap_or(v)
}

/// Writes `v` as MySQL prints a `FLOAT`: six significant digits.
pub fn write_f32(out: &mut impl fmt::Write, v: f32) -> fmt::Result {
    write_f64(out, f32_shown(v))
}

/// [`write_f32`] into a new string.
pub fn format_f32(v: f32) -> String {
    format_f64(f32_shown(v))
}

/// A `FLOAT` literal that reads back as exactly `v` (dumps must not lose the digits MySQL hides).
pub fn format_f32_exact(v: f32) -> String {
    let short: f64 = format!("{v:e}").parse().unwrap_or(f64::from(v));
    if short as f32 == v {
        format_f64(short)
    } else {
        format_f64(f64::from(v))
    }
}

/// Characters MySQL allows a `DOUBLE` and a `FLOAT` converted to a string inside an expression.
pub const F64_TEXT_WIDTH: usize = 22;
/// A `DOUBLE` column read as a string keeps every digit: 24 characters hold any finite value.
pub const F64_COLUMN_TEXT_WIDTH: usize = 24;
pub const F32_TEXT_WIDTH: usize = 12;

/// `v` in at most `width` characters, as MySQL's `my_gcvt` does it: all digits if they fit,
/// otherwise whichever of the plain and exponent forms keeps more of them. `None` if neither fits.
pub fn format_f64_width(v: f64, width: usize) -> Option<String> {
    let full = format_f64(v);
    if full.len() <= width {
        return Some(full);
    }
    let v = normalize_f64(v);
    let sign = usize::from(v < 0.0);
    let sci = format!("{v:e}");
    let (mantissa, exp) = sci.split_once('e')?;
    let exp: i32 = exp.parse().ok()?;
    let digits = mantissa.bytes().filter(u8::is_ascii_digit).count();
    let room = width as i32 - sign as i32;
    // Digits before the decimal point.
    let point = exp + 1;
    let plain_digits = if full.contains('e') {
        None
    } else if point <= 0 {
        // "0." and the leading zeros come first.
        (room >= 2).then(|| room - 2 + point)
    } else if point == room {
        Some(point)
    } else {
        (point < room).then(|| room - 1)
    };
    let sci_digits = room - exp.to_string().len() as i32 - 1 - i32::from(digits > 1);
    let trim = |s: String| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s
        }
    };
    match plain_digits {
        Some(p) if p >= sci_digits => {
            let decimals = (p - point).max(0) as usize;
            let s = trim(format!("{v:.decimals$}"));
            Some(if s == "-0" { "0".to_owned() } else { s })
        }
        _ if sci_digits >= digits as i32 => Some(sci),
        _ if sci_digits >= 1 => {
            let s = format!("{v:.*e}", sci_digits as usize - 1);
            let (mantissa, exp) = s.split_once('e')?;
            Some(format!("{}e{exp}", trim(mantissa.to_owned())))
        }
        _ => None,
    }
}

/// [`format_f64_width`] for a `FLOAT`.
pub fn format_f32_width(v: f32, width: usize) -> Option<String> {
    format_f64_width(f32_shown(v), width)
}

/// Strongly typed runtime cell value (`32` bytes, `8`-byte aligned on 64-bit targets).
#[derive(Debug, Clone)]
pub enum Value {
    Null,
    TinyInt(i8),
    SmallInt(i16),
    Int(i32),
    BigInt(i64),
    UInt(u64),
    Float32(f32),
    Float(f64),
    Decimal(DecimalVal),
    Date(i32),
    DateTime(i64),
    Time(i64),
    Year(u16),
    Bit { value: u64, width: u8 },
    Enum { idx: u16, label: Box<str> },
    Set { bits: u64, label: Box<str> },
    Text(String),
    Json(Box<str>),
    Bytes(Box<[u8]>),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::TinyInt(a), Self::TinyInt(b)) => a == b,
            (Self::SmallInt(a), Self::SmallInt(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::BigInt(a), Self::BigInt(b)) => a == b,
            (Self::UInt(a), Self::UInt(b)) => a == b,
            (Self::Float32(a), Self::Float32(b)) => {
                let na = normalize_f32(*a);
                let nb = normalize_f32(*b);
                if na.is_nan() && nb.is_nan() {
                    true
                } else {
                    na.to_bits() == nb.to_bits()
                }
            }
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
            (Self::Time(a), Self::Time(b)) => a == b,
            (Self::Year(a), Self::Year(b)) => a == b,
            (
                Self::Bit {
                    value: av,
                    width: aw,
                },
                Self::Bit {
                    value: bv,
                    width: bw,
                },
            ) => av == bv && aw == bw,
            (Self::Enum { idx: ai, .. }, Self::Enum { idx: bi, .. }) => ai == bi,
            (Self::Set { bits: ab, .. }, Self::Set { bits: bb, .. }) => ab == bb,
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
                Value::SmallInt(_) => 2,
                Value::Int(_) => 3,
                Value::BigInt(_) => 4,
                Value::UInt(_) => 5,
                Value::Float32(_) => 6,
                Value::Float(_) => 7,
                Value::Decimal(_) => 8,
                Value::Date(_) => 9,
                Value::DateTime(_) => 10,
                Value::Time(_) => 11,
                Value::Year(_) => 12,
                Value::Bit { .. } => 13,
                Value::Enum { .. } => 14,
                Value::Set { .. } => 15,
                Value::Text(_) => 16,
                Value::Json(_) => 17,
                Value::Bytes(_) => 18,
            }
        }
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::TinyInt(a), Self::TinyInt(b)) => a.cmp(b),
            (Self::SmallInt(a), Self::SmallInt(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::BigInt(a), Self::BigInt(b)) => a.cmp(b),
            (Self::UInt(a), Self::UInt(b)) => a.cmp(b),
            (Self::Float32(a), Self::Float32(b)) => normalize_f32(*a).total_cmp(&normalize_f32(*b)),
            (Self::Float(a), Self::Float(b)) => normalize_f64(*a).total_cmp(&normalize_f64(*b)),
            (Self::Decimal(a), Self::Decimal(b)) => a.cmp_numeric(*b),
            (Self::Date(a), Self::Date(b)) => a.cmp(b),
            (Self::DateTime(a), Self::DateTime(b)) => a.cmp(b),
            (Self::Time(a), Self::Time(b)) => a.cmp(b),
            (Self::Year(a), Self::Year(b)) => a.cmp(b),
            (
                Self::Bit {
                    value: a,
                    width: aw,
                },
                Self::Bit {
                    value: b,
                    width: bw,
                },
            ) => a.cmp(b).then_with(|| aw.cmp(bw)),
            (Self::Enum { idx: a, .. }, Self::Enum { idx: b, .. }) => a.cmp(b),
            (Self::Set { bits: a, .. }, Self::Set { bits: b, .. }) => a.cmp(b),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Json(a), Self::Json(b)) => crate::json::json_compare_str(a, b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

/// Compares two SQL `Value`s with MySQL `ORDER BY` semantics using `Collation::Utf8mb4Bin`.
pub fn sql_cmp_values(a: &Value, b: &Value) -> Ordering {
    sql_cmp_values_with_collation(a, b, Collation::Utf8mb4Bin)
}

/// Compares two SQL `Value`s with MySQL `ORDER BY` semantics using an explicit text `Collation`.
pub fn sql_cmp_values_with_collation(a: &Value, b: &Value, collation: Collation) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Enum { idx: x, .. }, Value::Enum { idx: y, .. }) => x.cmp(y),
        (Value::Set { bits: x, .. }, Value::Set { bits: y, .. }) => x.cmp(y),
        (Value::Enum { label: x, .. }, Value::Text(y)) => collation.cmp_str(x, y),
        (Value::Text(x), Value::Enum { label: y, .. }) => collation.cmp_str(x, y),
        (Value::Set { label: x, .. }, Value::Text(y)) => collation.cmp_str(x, y),
        (Value::Text(x), Value::Set { label: y, .. }) => collation.cmp_str(x, y),
        (Value::Enum { label: x, .. }, Value::Bytes(y)) => x.as_bytes().cmp(y.as_ref()),
        (Value::Bytes(x), Value::Enum { label: y, .. }) => x.as_ref().cmp(y.as_bytes()),
        (Value::Set { label: x, .. }, Value::Bytes(y)) => x.as_bytes().cmp(y.as_ref()),
        (Value::Bytes(x), Value::Set { label: y, .. }) => x.as_ref().cmp(y.as_bytes()),
        (Value::Text(x), Value::Text(y)) => collation.cmp_str(x, y),
        (Value::Bytes(x), Value::Bytes(y)) => x.cmp(y),
        (Value::Bytes(x), Value::Text(y)) => x.as_ref().cmp(y.as_bytes()),
        (Value::Text(x), Value::Bytes(y)) => x.as_bytes().cmp(y.as_ref()),
        (Value::Json(x), Value::Json(y)) => crate::json::json_compare_str(x, y),
        (Value::Date(x), Value::Date(y)) => x.cmp(y),
        (Value::DateTime(x), Value::DateTime(y)) => x.cmp(y),
        (Value::Date(x), Value::DateTime(y)) => (i64::from(*x) * MICROS_PER_DAY).cmp(y),
        (Value::DateTime(x), Value::Date(y)) => x.cmp(&(i64::from(*y) * MICROS_PER_DAY)),
        (Value::Time(x), Value::Time(y)) => x.cmp(y),
        (Value::Decimal(x), Value::Decimal(y)) => x.cmp_numeric(*y),
        (Value::Decimal(x), _) if b.as_i128().is_some() => {
            x.cmp_numeric(DecimalVal::from_i128(b.as_i128().unwrap()))
        }
        (_, Value::Decimal(y)) if a.as_i128().is_some() => {
            DecimalVal::from_i128(a.as_i128().unwrap()).cmp_numeric(*y)
        }
        (Value::Decimal(x), Value::Float(y)) => {
            normalize_f64(x.to_f64()).total_cmp(&normalize_f64(*y))
        }
        (Value::Float(x), Value::Decimal(y)) => {
            normalize_f64(*x).total_cmp(&normalize_f64(y.to_f64()))
        }
        (Value::Decimal(x), Value::Float32(y)) => {
            normalize_f64(x.to_f64()).total_cmp(&normalize_f64(f64::from(*y)))
        }
        (Value::Float32(x), Value::Decimal(y)) => {
            normalize_f64(f64::from(*x)).total_cmp(&normalize_f64(y.to_f64()))
        }
        (Value::Float32(x), Value::Float32(y)) => normalize_f32(*x).total_cmp(&normalize_f32(*y)),
        (Value::Float32(x), Value::Float(y)) => {
            normalize_f64(f64::from(*x)).total_cmp(&normalize_f64(*y))
        }
        (Value::Float(x), Value::Float32(y)) => {
            normalize_f64(*x).total_cmp(&normalize_f64(f64::from(*y)))
        }
        (Value::Float(x), Value::Float(y)) => normalize_f64(*x).total_cmp(&normalize_f64(*y)),
        (Value::Float(x), _) if b.as_i128().is_some() => {
            compare_i128_f64(b.as_i128().unwrap(), *x).reverse()
        }
        (_, Value::Float(y)) if a.as_i128().is_some() => compare_i128_f64(a.as_i128().unwrap(), *y),
        (Value::Float32(x), _) if b.as_i128().is_some() => {
            compare_i128_f64(b.as_i128().unwrap(), f64::from(*x)).reverse()
        }
        (_, Value::Float32(y)) if a.as_i128().is_some() => {
            compare_i128_f64(a.as_i128().unwrap(), f64::from(*y))
        }
        _ if a.as_i128().is_some() && b.as_i128().is_some() => {
            a.as_i128().unwrap().cmp(&b.as_i128().unwrap())
        }
        _ => a.cmp(b),
    }
}

/// Exact comparison between an `i128` (covering full `i64` and `u64` ranges) and an `f64`.
fn compare_i128_f64(i: i128, f: f64) -> Ordering {
    if i >= 0 && i <= i128::from(u64::MAX) {
        return compare_u64_f64(i as u64, f);
    }
    if i >= i128::from(i64::MIN) && i <= i128::from(i64::MAX) {
        return compare_i64_f64(i as i64, f);
    }
    if f.is_nan() {
        return Ordering::Less;
    }
    normalize_f64(i as f64).total_cmp(&normalize_f64(f))
}

/// Exact comparison between an unsigned `u64` and an `f64` without precision loss near `u64::MAX`.
pub fn compare_u64_f64(u: u64, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    if f < 0.0 {
        return Ordering::Greater;
    }
    // 2^64 is exactly representable in IEEE-754 f64.
    const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
    if f >= TWO_POW_64 {
        return Ordering::Less;
    }
    let trunc = f.trunc();
    let fu = trunc as u64;
    match u.cmp(&fu) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            let frac = f - trunc;
            if frac > 0.0 {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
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

    pub fn float32(v: f32) -> Self {
        Self::Float32(normalize_f32(v))
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::TinyInt(v) => Some(i64::from(v)),
            Self::SmallInt(v) => Some(i64::from(v)),
            Self::Int(v) => Some(i64::from(v)),
            Self::BigInt(v) => Some(v),
            Self::UInt(v) => i64::try_from(v).ok(),
            Self::Year(v) => Some(i64::from(v)),
            Self::Bit { value, .. } => i64::try_from(value).ok(),
            Self::Null
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::TinyInt(v) => u64::try_from(v).ok(),
            Self::SmallInt(v) => u64::try_from(v).ok(),
            Self::Int(v) => u64::try_from(v).ok(),
            Self::BigInt(v) => u64::try_from(v).ok(),
            Self::UInt(v) => Some(v),
            Self::Year(v) => Some(u64::from(v)),
            Self::Bit { value, .. } => Some(value),
            Self::Null
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match *self {
            Self::TinyInt(v) => Some(i128::from(v)),
            Self::SmallInt(v) => Some(i128::from(v)),
            Self::Int(v) => Some(i128::from(v)),
            Self::BigInt(v) => Some(i128::from(v)),
            Self::UInt(v) => Some(i128::from(v)),
            Self::Year(v) => Some(i128::from(v)),
            Self::Bit { value, .. } => Some(i128::from(value)),
            Self::Null
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match *self {
            Self::TinyInt(v) => Some(i32::from(v)),
            Self::SmallInt(v) => Some(i32::from(v)),
            Self::Int(v) => Some(v),
            Self::BigInt(v) => i32::try_from(v).ok(),
            Self::UInt(v) => i32::try_from(v).ok(),
            Self::Year(v) => Some(i32::from(v)),
            Self::Bit { value, .. } => i32::try_from(value).ok(),
            Self::Null
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::TinyInt(v) => Some(f64::from(v)),
            Self::SmallInt(v) => Some(f64::from(v)),
            Self::Int(v) => Some(f64::from(v)),
            Self::BigInt(v) => Some(v as f64),
            Self::UInt(v) => Some(v as f64),
            Self::Float32(v) => Some(f64::from(v)),
            Self::Float(v) => Some(v),
            Self::Decimal(d) => Some(d.to_f64()),
            Self::Year(v) => Some(f64::from(v)),
            Self::Bit { value, .. } => Some(value as f64),
            Self::Null
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_decimal(&self) -> Option<DecimalVal> {
        match *self {
            Self::TinyInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::SmallInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::Int(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::BigInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::UInt(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::Year(v) => Some(DecimalVal::from_i128(i128::from(v))),
            Self::Bit { value, .. } => Some(DecimalVal::from_i128(i128::from(value))),
            Self::Decimal(d) => Some(d),
            Self::Null
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Enum { .. }
            | Self::Set { .. }
            | Self::Text(_)
            | Self::Json(_)
            | Self::Bytes(_) => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Json(s) => Some(s.as_ref()),
            Self::Enum { label, .. } => Some(label.as_ref()),
            Self::Set { label, .. } => Some(label.as_ref()),
            Self::Null
            | Self::TinyInt(_)
            | Self::SmallInt(_)
            | Self::Int(_)
            | Self::BigInt(_)
            | Self::UInt(_)
            | Self::Float32(_)
            | Self::Float(_)
            | Self::Decimal(_)
            | Self::Date(_)
            | Self::DateTime(_)
            | Self::Time(_)
            | Self::Year(_)
            | Self::Bit { .. }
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
            Self::SmallInt(v) => write!(f, "{v}"),
            Self::Int(v) => write!(f, "{v}"),
            Self::BigInt(v) => write!(f, "{v}"),
            Self::UInt(v) => write!(f, "{v}"),
            Self::Float32(v) => write_f32(f, *v),
            Self::Float(v) => write_f64(f, *v),
            Self::Decimal(d) => write!(f, "{d}"),
            Self::Date(days) => f.write_str(&format_date(*days)),
            Self::DateTime(us) => f.write_str(&format_datetime(*us)),
            Self::Time(us) => f.write_str(&format_time(*us)),
            Self::Year(y) => write!(f, "{y:04}"),
            Self::Bit { value, width } => {
                let bytes = bit_to_be_bytes(*value, *width);
                f.write_str("0x")?;
                for byte in bytes {
                    write!(f, "{byte:02X}")?;
                }
                Ok(())
            }
            Self::Enum { label, .. } => f.write_str(label),
            Self::Set { label, .. } => f.write_str(label),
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
    fn float_text_matches_mysql() {
        for (v, text) in [
            (0.0, "0"),
            (-0.0, "0"),
            (0.1, "0.1"),
            (1e14, "100000000000000"),
            (1e15, "1e15"),
            (1e20, "1e20"),
            (2.5e-20, "2.5e-20"),
            (1e-15, "0.000000000000001"),
            (1e-16, "1e-16"),
            (1_234_567_890_123_456.8, "1234567890123456.8"),
            // Exactly halfway between .2 and .3: the even digit.
            (1_776_447_105_788_423.2, "1776447105788423.2"),
            (f64::from(861.952_7_f32), "861.9526977539062"),
            (0.125, "0.125"),
        ] {
            assert_eq!(format_f64(v), text);
        }
        assert_eq!(format_f32(123_456_789.0), "123457000");
        assert_eq!(format_f32(1.0 / 3.0), "0.333333");
        assert_eq!(format_f32_exact(0.1), "0.1");
        for (v, width, text) in [
            (1.0 / 3.0, 10, Some("0.33333333")),
            (1.0 / 3.0, 2, Some("0")),
            (-1.0 / 3.0, 4, Some("-0.3")),
            (123_456.789, 5, Some("1.2e5")),
            (123_456.789, 4, Some("1e5")),
            (1.5e-7, 5, Some("1e-7")),
            (1.5e-7, 4, None),
            (1e20, 3, None),
            (
                -1.234_567_890_123_456_7e-15,
                22,
                Some("-1.234567890123457e-15"),
            ),
            (
                -1.234_567_890_123_456_7e-300,
                22,
                Some("-1.23456789012346e-300"),
            ),
            // All digits are kept when they fit: no rounding noise.
            (7.005_361_572_6e-11, 22, Some("7.0053615726e-11")),
        ] {
            assert_eq!(format_f64_width(v, width).as_deref(), text, "{v} {width}");
        }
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
