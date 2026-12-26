//! `DECIMAL` numbers, with the arithmetic of MySQL.

mod big;

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use crate::types::normalize_f64;
use big::{Big, POW10_MAX};

/// Most digits of a `DECIMAL(p, s)`.
pub const MAX_DECIMAL_PRECISION: u8 = 65;
/// Most digits after the point of a `DECIMAL(p, s)`, and of a result that is shown.
pub const MAX_DECIMAL_SCALE: u8 = 30;
/// Most digits after the point that a value carries internally. MySQL counts them in words of nine
/// digits, has nine words, and needs one for the digits before the point.
pub const MAX_DECIMAL_VALUE_SCALE: u8 = 72;
/// Most digits that a value has altogether. MySQL has 81, of which it stores 65.
const MAX_DIGITS: usize = 67;
/// MySQL's nine digits.
const WORD: usize = 9;
const WORDS: usize = 9;
/// Most digits after the point of a product: 30, and the rest of their last word.
const PRODUCT_SCALE: u8 = MAX_DECIMAL_SCALE.next_multiple_of(WORD as u8);

/// The most digits that an `i128` always has room for.
const SMALL_DIGITS: u8 = 38;

const POW10_I128: [i128; SMALL_DIGITS as usize + 1] = {
    let mut powers = [1i128; SMALL_DIGITS as usize + 1];
    let mut i = 1;
    while i < powers.len() {
        powers[i] = powers[i - 1] * 10;
        i += 1;
    }
    powers
};

/// Returns `10^exp` for `exp <= 38`.
#[inline]
pub const fn pow10_i128(exp: u8) -> i128 {
    POW10_I128[exp as usize]
}

/// A fixed-point number, `unscaled / 10^scale`, in bytes so that a [`Value`](crate::types::Value)
/// stays small.
///
/// Nearly all numbers fit into an `i128`, which has a fast path in each operation. The others go
/// through [`Big`].
///
/// Like MySQL, a quotient keeps more fraction digits than it shows: `scale` counts every digit,
/// and the last `hidden` of them are used in further arithmetic, comparisons and column writes
/// but are rounded away when the value is shown.
#[derive(Clone, Copy)]
pub struct DecimalVal {
    /// The unscaled number, or the lowest bytes of its magnitude if [`BIG`].
    low: [u8; 16],
    /// Zeros, or the highest bytes of the magnitude, whose first bit is the sign, if [`BIG`].
    high: [u8; HIGH_BYTES],
    scale: u8,
    /// How many of these digits are hidden, and [`UNCOUNTED`].
    hidden: u8,
    /// How many of the last digits are zeros that were added for the type of a `COALESCE`,
    /// `IFNULL`, `IF` or `CASE`, and the flags below.
    padding: u8,
}

/// The number comes from a product, which has [`PRODUCT_SCALE`] digits after the point of which
/// MySQL counts only [`MAX_DECIMAL_SCALE`]. A quotient of it has fewer digits then.
const UNCOUNTED: u8 = 0x80;

const HIDDEN: u8 = 0x7F;

const HIGH_BYTES: usize = 12;

/// The bytes that hold every number of 65 digits, see [`DecimalVal::to_wide_bytes`].
pub const WIDE_BYTES: usize = 16 + HIGH_BYTES;

/// See [`DecimalVal::padded`].
const QUIET: u8 = 0x80;

/// See [`DecimalVal::with_wide_type`].
const WIDE_TYPE: u8 = 0x40;

/// The number is not an `i128`.
const BIG: u8 = 0x20;

const PADDING: u8 = 0x1F;

const NEGATIVE: u8 = 0x80;

const OUT_OF_RANGE: &str = "decimal value out of range";

impl DecimalVal {
    /// Whether `other` also has the same digits that are hidden or were added, which `==` does not
    /// all look at.
    pub(crate) fn is_identical(&self, other: &Self) -> bool {
        self.low == other.low
            && self.high == other.high
            && self.scale == other.scale
            && self.hidden == other.hidden
            && self.padding == other.padding
    }

    #[inline]
    pub const fn new(unscaled: i128, scale: u8) -> Self {
        Self::with_shown(unscaled, scale, scale)
    }

    /// `unscaled / 10^scale`, showing `shown` fraction digits (at most `scale`).
    #[inline]
    pub const fn with_shown(unscaled: i128, scale: u8, shown: u8) -> Self {
        Self {
            low: unscaled.to_le_bytes(),
            high: [0; HIGH_BYTES],
            scale,
            hidden: scale.saturating_sub(shown),
            padding: 0,
        }
    }

    /// `None` if the number has too many digits.
    fn from_big(negative: bool, magnitude: Big, scale: u8, shown: u8) -> Option<Self> {
        if let Some(small) = magnitude.to_u128().and_then(|n| signed(n, negative)) {
            return Some(Self::with_shown(small, scale, shown));
        }
        if magnitude.digits() > MAX_DIGITS {
            return None;
        }
        let bytes = magnitude.to_le_bytes();
        let mut wide = Self::with_shown(0, scale, shown);
        wide.low.copy_from_slice(&bytes[..16]);
        wide.high.copy_from_slice(&bytes[16..WIDE_BYTES]);
        if negative {
            wide.high[HIGH_BYTES - 1] |= NEGATIVE;
        }
        wide.padding = BIG;
        Some(wide)
    }

    /// Like [`from_big`](Self::from_big), but gives up digits after the point that do not fit.
    fn from_long(negative: bool, magnitude: Big, scale: u8, shown: u8) -> Option<Self> {
        let excess = magnitude.digits().saturating_sub(MAX_DIGITS);
        if excess == 0 {
            return Self::from_big(negative, magnitude, scale, shown);
        }
        let scale = scale.checked_sub(u8::try_from(excess).ok()?)?;
        let kept = if scale <= shown {
            magnitude.rounded(excess)
        } else {
            magnitude.truncated(excess)
        };
        Self::from_big(negative, kept, scale, shown.min(scale))
    }

    /// The unscaled number, if it is an `i128`.
    #[inline]
    pub const fn small(self) -> Option<i128> {
        if self.padding & BIG == 0 {
            Some(i128::from_le_bytes(self.low))
        } else {
            None
        }
    }

    #[inline]
    pub const fn is_negative(self) -> bool {
        match self.small() {
            Some(n) => n < 0,
            None => self.high[HIGH_BYTES - 1] & NEGATIVE != 0,
        }
    }

    fn magnitude(self) -> Big {
        if let Some(n) = self.small() {
            return Big::new(n.unsigned_abs());
        }
        let mut bytes = [0; WIDE_BYTES];
        bytes[..16].copy_from_slice(&self.low);
        bytes[16..].copy_from_slice(&self.high);
        bytes[WIDE_BYTES - 1] &= !NEGATIVE;
        Big::from_le_bytes(&bytes)
    }

    /// The largest number with this many digits.
    pub fn most(precision: u8, scale: u8, negative: bool) -> Self {
        let digits = usize::from(precision).min(MAX_DIGITS);
        let most = Big::pow10(digits).sub(Big::new(1));
        Self::from_big(negative, most, scale, scale).unwrap_or(Self::new(0, scale))
    }

    /// How many digits the number has altogether, at least one.
    pub fn digits(self) -> u8 {
        self.magnitude().digits().max(1) as u8
    }

    /// Fraction digits shown when the value is printed or materialized.
    #[inline]
    pub const fn shown_scale(self) -> u8 {
        self.scale - (self.hidden & HIDDEN)
    }

    #[inline]
    pub const fn has_hidden(self) -> bool {
        self.hidden & HIDDEN != 0
    }

    /// The value rounded to the digits it shows.
    #[inline]
    pub fn rounded(self) -> Self {
        if !self.has_hidden() {
            return self;
        }
        self.at_scale(self.shown_scale())
    }

    /// The same number showing every digit it carries (MySQL does this when a value is
    /// stored in a string column or a user variable).
    #[inline]
    pub const fn unhidden(self) -> Self {
        Self {
            hidden: self.hidden & UNCOUNTED,
            ..self
        }
    }

    /// The 64 bits that the number has for a bit operation. MySQL takes the nearest `BIGINT`.
    pub fn to_bits(self) -> u64 {
        let whole = self.to_i128_rounded();
        whole.clamp(i64::MIN.into(), i64::MAX.into()) as u64
    }

    /// The number rounded half away from zero to `scale` digits, which are less than it has.
    fn at_scale(self, scale: u8) -> Self {
        let drop = self.scale - scale;
        if drop <= SMALL_DIGITS
            && let Some(n) = self.small()
        {
            return Self::new(div_round_half_away(n, pow10_i128(drop)), scale);
        }
        let rounded = self.magnitude().rounded(drop.into());
        Self::from_big(self.is_negative(), rounded, scale, scale).unwrap_or(self)
    }

    /// The same number as a result with `scale` fraction digits, as far as they fit. If `quiet`,
    /// it is still printed with the digits it had, until it is [materialized](Self::materialized).
    #[must_use]
    pub fn padded(self, scale: u8, quiet: bool) -> Self {
        if self.shown_scale() >= scale {
            return self;
        }
        let more = scale.saturating_sub(self.scale);
        let Some(wider) = self.widened_by(more) else {
            return self;
        };
        if self.has_hidden() {
            return Self {
                hidden: wider.scale - scale,
                ..wider
            };
        }
        let padding = (self.padding & PADDING) + more;
        Self {
            hidden: 0,
            padding: wider.padding
                | self.padding & WIDE_TYPE
                | padding.min(PADDING)
                | if quiet { QUIET } else { 0 },
            ..wider
        }
    }

    /// The same number with `more` digits after the point, all shown.
    fn widened_by(self, more: u8) -> Option<Self> {
        if more <= SMALL_DIGITS
            && let Some(n) = self.small()
            && let Some(n) = n.checked_mul(pow10_i128(more))
        {
            return Some(Self::new(n, self.scale + more));
        }
        let scale = self.scale + more;
        let magnitude = self.magnitude().shifted(more.into())?;
        Self::from_big(self.is_negative(), magnitude, scale, scale)
    }

    /// The number without the digits that [`padded`](Self::padded) added.
    #[must_use]
    pub fn unpadded(self) -> Self {
        match self.padding & PADDING {
            0 => self,
            padding => self.at_scale(self.scale - padding),
        }
    }

    /// The same number as a value of the type `DECIMAL(65,30)`, which MySQL gives to a string
    /// bound to a parameter: a quotient shows all of its digits.
    #[must_use]
    pub const fn with_wide_type(self) -> Self {
        Self {
            padding: self.padding | WIDE_TYPE,
            ..self
        }
    }

    const fn has_wide_type(self) -> bool {
        self.padding & WIDE_TYPE != 0
    }

    /// Gives a result the wide type if one of its operands has it.
    const fn typed(self, wide: bool) -> Self {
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
        let number = self.rounded();
        Self {
            hidden: 0,
            padding: number.padding & BIG,
            ..number
        }
    }

    /// The result of an operation. As in MySQL, a computed zero keeps no hidden digits.
    const fn computed(unscaled: i128, scale: u8, shown: u8) -> Self {
        if unscaled == 0 {
            Self::new(0, shown)
        } else {
            Self::with_shown(unscaled, scale, shown)
        }
    }

    /// The digits after the point that MySQL counts.
    const fn counted_scale(self) -> u8 {
        if self.hidden & UNCOUNTED == 0 {
            self.scale
        } else {
            MAX_DECIMAL_SCALE
        }
    }

    /// Notes that `counted` digits of a result count.
    const fn counting(self, counted: u8) -> Self {
        if self.scale <= MAX_DECIMAL_SCALE || counted > MAX_DECIMAL_SCALE {
            return self;
        }
        Self {
            hidden: self.hidden | UNCOUNTED,
            ..self
        }
    }

    /// Like [`computed`](Self::computed), without the digits that do not fit.
    fn computed_long(negative: bool, magnitude: Big, scale: u8, shown: u8) -> Option<Self> {
        if magnitude.is_zero() {
            return Some(Self::new(0, shown));
        }
        Self::from_long(negative, magnitude, scale, shown.min(scale))
    }

    /// `unscaled` at `scale` digits, which are not less than it has.
    fn small_at(self, scale: u8) -> Option<i128> {
        let more = scale - self.scale;
        if more > SMALL_DIGITS {
            return None;
        }
        self.small()?.checked_mul(pow10_i128(more))
    }

    /// The magnitude at `scale` digits, truncated if these are less than it has.
    fn magnitude_at(self, scale: usize) -> Option<Big> {
        let own = usize::from(self.scale);
        if scale >= own {
            self.magnitude().shifted(scale - own)
        } else {
            Some(self.magnitude().truncated(own - scale))
        }
    }

    #[inline]
    pub const fn from_i128(n: i128) -> Self {
        Self::new(n, 0)
    }

    #[inline]
    pub const fn scale(self) -> u8 {
        self.scale
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        matches!(self.small(), Some(0))
    }

    #[inline]
    pub fn checked_neg(self) -> Option<Self> {
        if let Some(n) = self.small().and_then(i128::checked_neg) {
            return Some(Self {
                low: n.to_le_bytes(),
                padding: self.padding & WIDE_TYPE,
                ..self
            });
        }
        let negative = !self.is_negative();
        let negated = Self::from_big(negative, self.magnitude(), self.scale, self.shown_scale())?;
        Some(Self {
            hidden: self.hidden,
            padding: negated.padding | self.padding & WIDE_TYPE,
            ..negated
        })
    }

    #[inline]
    pub fn abs(self) -> Option<Self> {
        if self.is_negative() {
            return self.checked_neg();
        }
        Some(Self {
            padding: self.padding & (BIG | WIDE_TYPE),
            ..self
        })
    }

    /// Parses an ASCII decimal string (e.g. `"12.34"`, `"-0.05"`, `".5"`, `"+100"`, `"2.5e-3"`).
    ///
    /// Digits after the point that do not fit are left out. A number with more digits before the
    /// point than a value can have is an error.
    pub fn parse_str(raw: &str) -> Result<Self, &'static str> {
        let text = raw.trim();
        if text.is_empty() {
            return Err("empty decimal string");
        }
        let (negative, number) = match text.as_bytes()[0] {
            b'-' => (true, &text[1..]),
            b'+' => (false, &text[1..]),
            _ => (false, text),
        };
        if number.is_empty() {
            return Err("missing digits in decimal");
        }

        let mut unscaled = 0u128;
        let mut seen_digit = false;
        let mut point = None;
        let mut end = number.len();
        let mut fits = true;
        for (at, byte) in number.bytes().enumerate() {
            match byte {
                b'0'..=b'9' => {
                    seen_digit = true;
                    let next = unscaled
                        .checked_mul(10)
                        .and_then(|n| n.checked_add(u128::from(byte - b'0')));
                    match next {
                        Some(next) => unscaled = next,
                        None => fits = false,
                    }
                }
                b'.' if point.is_none() => point = Some(at),
                b'.' => return Err("multiple decimal points"),
                b'e' | b'E' if seen_digit => {
                    end = at;
                    break;
                }
                _ => return Err("invalid character in decimal"),
            }
        }
        if !seen_digit {
            return Err("missing digits in decimal");
        }
        let exponent = number.get(end + 1..).map_or(Ok(0), parse_exponent)?;
        let scale = point.map_or(0, |point| end - point - 1);
        if exponent == 0
            && fits
            && scale <= usize::from(MAX_DECIMAL_VALUE_SCALE)
            && let Some(small) = signed(unscaled, negative)
        {
            return Ok(Self::new(small, scale as u8));
        }
        Self::parse_long(negative, &number[..end], scale as i64 - exponent)
    }

    fn parse_long(negative: bool, digits: &str, scale: i64) -> Result<Self, &'static str> {
        const OVERFLOW: &str = "decimal literal overflow";
        let digits = digits
            .bytes()
            .filter(|&b| b != b'.')
            .skip_while(|&b| b == b'0');
        let len = digits.clone().count() as i64;
        let most = i64::from(MAX_DECIMAL_VALUE_SCALE);
        if len == 0 {
            return Ok(Self::new(0, scale.clamp(0, most) as u8));
        }
        if len - scale > MAX_DIGITS as i64 {
            return Err(OVERFLOW);
        }
        // How many digits are left of the ones after the point.
        let kept = scale.min(most).min(MAX_DIGITS as i64 - (len - scale));
        let wanted = len - (scale - kept);
        if wanted <= 0 {
            return Ok(Self::new(0, kept.max(0) as u8));
        }
        let mut magnitude = Big::new(0);
        for byte in digits.take(wanted as usize) {
            magnitude = magnitude
                .shifted(1)
                .and_then(|n| n.checked_add(Big::new(u128::from(byte - b'0'))))
                .ok_or(OVERFLOW)?;
        }
        if kept < 0 {
            magnitude = magnitude
                .shifted(kept.unsigned_abs() as usize)
                .ok_or(OVERFLOW)?;
        }
        let scale = kept.max(0) as u8;
        Self::from_big(negative, magnitude, scale, scale).ok_or(OVERFLOW)
    }

    /// Rescales this decimal to `(precision, target_scale)` with MySQL half-away-from-zero
    /// rounding, failing if the rescaled value exceeds `precision` total decimal digits.
    pub fn rescale(self, precision: u8, target_scale: u8) -> Result<Self, &'static str> {
        if precision == 0 || precision > MAX_DECIMAL_PRECISION || target_scale > precision {
            return Err("invalid DECIMAL(precision, scale)");
        }
        let number = if target_scale >= self.scale {
            self.widened_by(target_scale - self.scale)
                .ok_or(OUT_OF_RANGE)?
        } else {
            self.at_scale(target_scale)
        };
        let fits = match number.small() {
            Some(n) if precision <= SMALL_DIGITS => {
                n.unsigned_abs() < pow10_i128(precision).unsigned_abs()
            }
            Some(_) => true,
            None => number.magnitude() < Big::pow10(precision.into()),
        };
        if !fits {
            return Err("decimal value out of range for column precision");
        }
        Ok(Self {
            padding: number.padding & BIG,
            ..number
        })
    }

    /// Rounds this decimal to `target_scale` fractional digits (MySQL `ROUND(x, d)` semantics).
    pub fn round_to(self, d: i32) -> Result<Self, &'static str> {
        if d >= 0 {
            // `ROUND` never shows more digits than its argument does.
            let scale = (d as u32).min(u32::from(self.shown_scale())) as u8;
            return Ok(if scale >= self.scale {
                self.unhidden()
            } else {
                self.at_scale(scale)
            });
        }
        let places = d.unsigned_abs() as usize;
        let drop = places.saturating_add(self.scale.into());
        let magnitude = self.magnitude().rounded(drop);
        magnitude
            .shifted(places)
            .and_then(|n| Self::from_big(self.is_negative(), n, 0, 0))
            .ok_or("ROUND overflow")
    }

    /// The number without the digits after the first `scale` ones after the point.
    pub fn truncate_to(self, scale: u8) -> Self {
        if scale >= self.scale {
            return self;
        }
        let drop = self.scale - scale;
        if drop <= SMALL_DIGITS
            && let Some(n) = self.small()
        {
            return Self::new(n / pow10_i128(drop), scale);
        }
        let kept = self.magnitude().truncated(drop.into());
        Self::from_big(self.is_negative(), kept, scale, scale).unwrap_or(self)
    }

    /// The largest whole number that is not larger.
    pub fn floor(self) -> Option<Self> {
        self.whole(self.is_negative())
    }

    /// The smallest whole number that is not smaller.
    pub fn ceil(self) -> Option<Self> {
        self.whole(!self.is_negative())
    }

    /// The whole number next to it, away from zero if `away`.
    fn whole(self, away: bool) -> Option<Self> {
        let (whole, rest) = self.magnitude().div_rem(Big::pow10(self.scale.into()));
        let whole = if away && !rest.is_zero() {
            whole.checked_add(Big::new(1))?
        } else {
            whole
        };
        Self::from_big(self.is_negative(), whole, 0, 0)
    }

    /// The unscaled numbers if both are like those of one column: with the same digits after the
    /// point, of which none are hidden.
    #[inline]
    const fn alike(self, other: Self) -> Option<(i128, i128)> {
        let flags = (self.padding | other.padding) & (BIG | WIDE_TYPE);
        if self.scale == other.scale && self.hidden | other.hidden | flags == 0 {
            let (a, b) = (self.low, other.low);
            Some((i128::from_le_bytes(a), i128::from_le_bytes(b)))
        } else {
            None
        }
    }

    /// Exact numeric comparison across arbitrary scales.
    #[inline]
    pub fn cmp_numeric(self, other: Self) -> Ordering {
        match self.alike(other) {
            Some((a, b)) => a.cmp(&b),
            None => self.cmp_any(other),
        }
    }

    fn cmp_any(self, other: Self) -> Ordering {
        if let (Some(a), Some(b)) = (self.small(), other.small()) {
            if self.scale == other.scale {
                return a.cmp(&b);
            }
            let scale = self.scale.max(other.scale);
            if scale <= SMALL_DIGITS {
                let at = |n: i128, digits: u8| {
                    let power = pow10_i128(scale - digits);
                    // One multiplication of 64 bits is much faster than that of an `i128`.
                    match (i64::try_from(n), i64::try_from(power)) {
                        (Ok(n), Ok(power)) => Some(i128::from(n) * i128::from(power)),
                        _ => n.checked_mul(power),
                    }
                };
                if let (Some(a), Some(b)) = (at(a, self.scale), at(b, other.scale)) {
                    return a.cmp(&b);
                }
                if a.signum() != b.signum() {
                    return a.signum().cmp(&b.signum());
                }
                let (a_unit, b_unit) = (pow10_i128(self.scale), pow10_i128(other.scale));
                return (a / a_unit).cmp(&(b / b_unit)).then_with(|| {
                    let a = a % a_unit * pow10_i128(scale - self.scale);
                    let b = b % b_unit * pow10_i128(scale - other.scale);
                    a.cmp(&b)
                });
            }
        }
        match (self.is_negative(), other.is_negative()) {
            (false, true) => return Ordering::Greater,
            (true, false) => return Ordering::Less,
            _ => {}
        }
        let scale = self.scale.max(other.scale).into();
        // No number has as many digits that it does not fit then.
        let order = self.magnitude_at(scale).cmp(&other.magnitude_at(scale));
        if self.is_negative() {
            order.reverse()
        } else {
            order
        }
    }

    #[inline]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        if let Some((a, b)) = self.alike(rhs)
            && let Some(sum) = a.checked_add(b)
        {
            return Some(Self::new(sum, self.scale));
        }
        self.add_or_sub(rhs, i128::checked_add, rhs.is_negative())
    }

    #[inline]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        if let Some((a, b)) = self.alike(rhs)
            && let Some(difference) = a.checked_sub(b)
        {
            return Some(Self::new(difference, self.scale));
        }
        self.add_or_sub(rhs, i128::checked_sub, !rhs.is_negative())
    }

    /// `subtracts` is whether the magnitude of `rhs` is.
    fn add_or_sub(
        self,
        rhs: Self,
        op: fn(i128, i128) -> Option<i128>,
        subtracts: bool,
    ) -> Option<Self> {
        let shown = self.shown_scale().max(rhs.shown_scale());
        let scale = self.scale.max(rhs.scale);
        let wide = self.has_wide_type() || rhs.has_wide_type();
        let counted = self.counted_scale().max(rhs.counted_scale());
        if let (Some(a), Some(b)) = (self.small_at(scale), rhs.small_at(scale))
            && let Some(sum) = op(a, b)
        {
            let sum = Self::computed(sum, scale, shown).typed(wide);
            return Some(sum.counting(counted));
        }
        // The digits after the point have the words that those before it leave.
        let whole = self.whole_digits().max(rhs.whole_digits());
        let room = (WORDS.checked_sub(whole.div_ceil(WORD))?) * WORD;
        let scale = usize::from(scale).min(room);
        let (a, b) = (self.magnitude_at(scale)?, rhs.magnitude_at(scale)?);
        let (negative, magnitude) = if self.is_negative() == subtracts {
            (subtracts, a.checked_add(b)?)
        } else if a >= b {
            (self.is_negative(), a.sub(b))
        } else {
            (subtracts, b.sub(a))
        };
        Self::computed_long(negative, magnitude, scale as u8, shown)
            .map(|n| n.typed(wide).counting(counted))
    }

    /// The digits before the point.
    fn whole_digits(self) -> usize {
        self.magnitude().digits().saturating_sub(self.scale.into())
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let total = self.scale + rhs.scale;
        let shown = (self.shown_scale() + rhs.shown_scale()).min(MAX_DECIMAL_SCALE);
        let wide = self.has_wide_type() || rhs.has_wide_type();
        if let (Some(a), Some(b)) = (self.small(), rhs.small())
            && total <= PRODUCT_SCALE
            && let Some(product) = a.checked_mul(b)
        {
            let product = Self::computed(product, total, shown).typed(wide);
            return Some(product.counting(MAX_DECIMAL_SCALE));
        }
        // As MySQL does it: if the words are not enough, the factors lose digits.
        let words = |digits: usize| digits.div_ceil(WORD);
        let room = WORDS.checked_sub(words(self.whole_digits() + rhs.whole_digits()))?;
        let (left, right) = (words(self.scale.into()), words(rhs.scale.into()));
        let excess = (left + right).saturating_sub(room);
        let (less, more) = (excess / 2, excess - excess / 2);
        let (cut_left, cut_right) = if left <= right {
            (less, more)
        } else {
            (more, less)
        };
        // A factor with `kept` words after the point, and how many digits these are. With fewer
        // than none it also loses digits before the point.
        let factor = |n: Self, words: usize, cut: usize| {
            let kept = (words as isize - cut as isize) * WORD as isize;
            match isize::from(n.scale) - kept {
                drop @ 1.. => (n.magnitude().truncated(drop as usize), kept),
                _ => (n.magnitude(), n.scale.into()),
            }
        };
        let (a, scale_a) = factor(self, left, cut_left);
        let (b, scale_b) = factor(rhs, right, cut_right);
        let scale = usize::from(total.min(PRODUCT_SCALE)).min(room * WORD);
        let product = a.checked_mul(b)?;
        let product = match scale as isize - scale_a - scale_b {
            more @ 0.. => product.shifted(more as usize)?,
            less => product.truncated(less.unsigned_abs()),
        };
        let negative = self.is_negative() != rhs.is_negative();
        Self::computed_long(negative, product, scale as u8, shown)
            .map(|n| n.typed(wide).counting(MAX_DECIMAL_SCALE))
    }

    /// Exact decimal division as MySQL does it: the quotient shows the dividend's digits plus
    /// `div_precision_increment`, and internally keeps whole 9-digit words, truncated.
    /// Returns `Ok(None)` on division by zero, `Err` on overflow.
    pub fn checked_div(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        self.div_with_increment(rhs, crate::stmt_env::get().div_increment)
    }

    /// [`checked_div`](Self::checked_div) without the digits after the point, the operator `DIV`.
    pub fn div_whole(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        let quotient = self.div_with_increment(rhs, 0)?;
        Ok(quotient.map(|n| n.truncate_to(0)))
    }

    fn div_with_increment(self, rhs: Self, increment: u8) -> Result<Option<Self>, &'static str> {
        const OVERFLOW: &str = "decimal division overflow";
        if rhs.is_zero() {
            return Ok(None);
        }
        let words = |digits: u8| digits.div_ceil(WORD as u8) * WORD as u8;
        let (frac1, frac2) = (words(self.scale), words(rhs.scale));
        let more = increment
            .saturating_sub((frac1 - self.counted_scale()) + (frac2 - rhs.counted_scale()));
        let mut scale = words(frac1.saturating_add(frac2).saturating_add(more));
        let shown = if self.has_wide_type() {
            scale
        } else {
            self.shown_scale().saturating_add(increment)
        }
        .min(MAX_DECIMAL_SCALE);
        let wide = self.has_wide_type();
        let negative = self.is_negative() != rhs.is_negative();
        // quotient = a * 10^(scale + rhs.scale - self.scale) / b
        if let (Some(a), Some(b)) = (self.small(), rhs.small())
            && scale <= MAX_DECIMAL_VALUE_SCALE / 2
            && let Some(quotient) = scaled_quotient(
                a.unsigned_abs(),
                b.unsigned_abs(),
                i16::from(scale) + i16::from(rhs.scale) - i16::from(self.scale),
            )
            && let Some(quotient) = signed(quotient, negative)
        {
            return Ok(Some(Self::computed(quotient, scale, shown).typed(wide)));
        }
        let (a, b) = (self.magnitude(), rhs.magnitude());
        let (own, other) = (usize::from(self.scale), usize::from(rhs.scale));
        let (len_a, len_b) = (a.digits(), b.digits());
        // How many digits the quotient has before the point, less than none if it starts with zeros.
        let is_longer = a.shifted(len_b) >= b.shifted(len_a);
        let whole = (len_a + other + usize::from(is_longer)) as isize - (len_b + own) as isize;
        let room = WORDS.checked_sub(whole.max(0).unsigned_abs().div_ceil(WORD));
        // One more digit is there to round.
        let fits = usize::try_from(MAX_DIGITS as isize + 1 - whole).map_err(|_| OVERFLOW)?;
        scale = scale.min((room.ok_or(OVERFLOW)? * WORD).min(fits) as u8);
        let shift = usize::from(scale) + other;
        let quotient = if shift >= own {
            a.shifted(shift - own).ok_or(OVERFLOW)?.div_rem(b).0
        } else {
            a.div_rem(b.shifted(own - shift).ok_or(OVERFLOW)?).0
        };
        Self::computed_long(negative, quotient, scale, shown)
            .map(|n| Some(n.typed(wide)))
            .ok_or(OVERFLOW)
    }

    /// Exact decimal modulo (`a % b`). Returns `Ok(None)` on division by zero.
    pub fn checked_rem(self, rhs: Self) -> Result<Option<Self>, &'static str> {
        if rhs.is_zero() {
            return Ok(None);
        }
        let shown = self.shown_scale().max(rhs.shown_scale());
        let scale = self.scale.max(rhs.scale);
        let wide = self.has_wide_type() || rhs.has_wide_type();
        if let (Some(a), Some(b)) = (self.small_at(scale), rhs.small_at(scale)) {
            // `i128::MIN % -1` has no quotient.
            let rest = a.checked_rem(b).unwrap_or(0);
            return Ok(Some(Self::computed(rest, scale, shown).typed(wide)));
        }
        let at = scale.into();
        self.magnitude_at(at)
            .zip(rhs.magnitude_at(at))
            .map(|(a, b)| a.div_rem(b).1)
            .and_then(|rest| Self::computed_long(self.is_negative(), rest, scale, shown))
            .map(|n| Some(n.typed(wide)))
            .ok_or("decimal modulo overflow")
    }

    /// The nearest `f64`.
    pub fn to_f64(self) -> f64 {
        // Both operands are exact below these bounds, so one IEEE division rounds correctly.
        let v = match self.small() {
            Some(n) if n.unsigned_abs() <= (1u128 << 53) && self.scale <= 22 => {
                (n as f64) / (pow10_i128(self.scale) as f64)
            }
            // `<digits>e-<scale>` always parses, and Rust's parser rounds correctly.
            Some(n) => format!("{n}e-{}", self.scale).parse().unwrap_or(0.0),
            None => {
                let sign = if self.is_negative() { "-" } else { "" };
                let digits = self.magnitude().to_text();
                let text = format!("{sign}{digits}e-{}", self.scale);
                text.parse().unwrap_or(0.0)
            }
        };
        normalize_f64(v)
    }

    pub fn to_i128_exact(self) -> Option<i128> {
        if self.scale <= SMALL_DIGITS
            && let Some(n) = self.small()
        {
            let unit = pow10_i128(self.scale);
            return (n % unit == 0).then_some(n / unit);
        }
        let (whole, rest) = self.magnitude().div_rem(Big::pow10(self.scale.into()));
        if rest.is_zero() {
            signed(whole.to_u128()?, self.is_negative())
        } else {
            None
        }
    }

    /// The nearest whole number, or the end of the range next to it.
    pub fn to_i128_rounded(self) -> i128 {
        self.at_scale(0).saturated()
    }

    /// The whole number without the digits after the point, or the end of the range next to it.
    pub fn to_i128_truncated(self) -> i128 {
        self.truncate_to(0).saturated()
    }

    fn saturated(self) -> i128 {
        self.small().unwrap_or(if self.is_negative() {
            i128::MIN
        } else {
            i128::MAX
        })
    }

    /// The digits after the point, as a part of one.
    pub fn fraction(self) -> f64 {
        let whole = self.truncate_to(0);
        self.checked_sub(whole).map_or(0.0, Self::to_f64)
    }

    /// The digits before the point, and the first six after it as a number of microseconds.
    pub fn whole_and_micros(self) -> (i128, u32) {
        if self.scale <= SMALL_DIGITS
            && let Some(n) = self.small()
        {
            let unit = pow10_i128(self.scale);
            let rest = (n % unit).unsigned_abs();
            let micros = match self.scale {
                0..=6 => rest * pow10_i128(6 - self.scale).unsigned_abs(),
                scale => rest / pow10_i128(scale - 6).unsigned_abs(),
            };
            return (n / unit, micros as u32);
        }
        let whole = self.truncate_to(0);
        let micros = self
            .truncate_to(6)
            .checked_sub(whole)
            .and_then(|rest| rest.rescale(MAX_DECIMAL_PRECISION, 6).ok()?.small())
            .unwrap_or(0);
        (whole.saturated(), micros.unsigned_abs() as u32)
    }

    /// The number without the digits below `10^-places`, which are also some before the point if
    /// `places` is negative.
    pub fn truncate_at(self, places: i32) -> Self {
        if let Ok(places) = u8::try_from(places) {
            return self.truncate_to(places);
        }
        if places > 0 {
            return self;
        }
        let zeros = places.unsigned_abs() as usize;
        let kept = self.magnitude().truncated(zeros + usize::from(self.scale));
        kept.shifted(zeros)
            .and_then(|n| Self::from_big(self.is_negative(), n, 0, 0))
            .unwrap_or(Self::new(0, 0))
    }

    /// The next whole number that is not larger, and the digits of what is left of this one: nine
    /// at a time and without the zeros at the end, but at least once.
    pub fn floor_and_digits(self) -> (Self, Vec<u32>) {
        let floor = self.floor().unwrap_or(self);
        let rest = self.checked_sub(floor).unwrap_or(Self::new(0, 0));
        let text = rest.to_string();
        let digits = text.split_once('.').map_or("", |(_, digits)| digits);
        let mut words: Vec<u32> = digits
            .as_bytes()
            .chunks(WORD)
            .map(|word| {
                let number = word.iter().fold(0, |n, b| n * 10 + u32::from(b - b'0'));
                number * 10u32.pow((WORD - word.len()) as u32)
            })
            .collect();
        while words.last() == Some(&0) {
            words.pop();
        }
        if words.is_empty() {
            words.push(0);
        }
        (floor, words)
    }

    /// Two's complement of the unscaled number, the lowest byte first.
    pub fn to_wide_bytes(self) -> [u8; WIDE_BYTES] {
        let mut bytes = [0; WIDE_BYTES];
        if let Some(n) = self.small() {
            bytes = [if n < 0 { 0xFF } else { 0 }; WIDE_BYTES];
            bytes[..16].copy_from_slice(&self.low);
            return bytes;
        }
        bytes.copy_from_slice(&self.magnitude().to_le_bytes()[..WIDE_BYTES]);
        if self.is_negative() {
            negate(&mut bytes);
        }
        bytes
    }

    /// The number whose digits [`to_wide_bytes`](Self::to_wide_bytes) gave; `None` if the bytes
    /// are of no number.
    pub fn from_wide_bytes(mut bytes: [u8; WIDE_BYTES], scale: u8, shown: u8) -> Option<Self> {
        let negative = bytes[WIDE_BYTES - 1] & NEGATIVE != 0;
        if negative {
            negate(&mut bytes);
        }
        Self::from_big(negative, Big::from_le_bytes(&bytes), scale, shown)
    }

    /// The same number without the zeros at the end of its digits after the point.
    pub fn normalized(self) -> Self {
        let mut number = Self {
            hidden: 0,
            padding: self.padding & BIG,
            ..self
        };
        if let Some(mut n) = number.small() {
            if n == 0 {
                return Self::new(0, 0);
            }
            let mut scale = number.scale;
            while scale > 0 && n % 10 == 0 {
                n /= 10;
                scale -= 1;
            }
            return Self::new(n, scale);
        }
        while number.scale > 0 {
            let (quotient, digit) = number.magnitude().div_rem(Big::new(10));
            if !digit.is_zero() {
                break;
            }
            let scale = number.scale - 1;
            match Self::from_big(number.is_negative(), quotient, scale, scale) {
                Some(shorter) if shorter.small().is_some() => return shorter.normalized(),
                Some(shorter) => number = shorter,
                None => break,
            }
        }
        number
    }
}

fn negate(bytes: &mut [u8; WIDE_BYTES]) {
    let mut carry = true;
    for byte in bytes {
        let (negated, over) = (!*byte).overflowing_add(carry.into());
        *byte = negated;
        carry = over;
    }
}

fn parse_exponent(text: &str) -> Result<i64, &'static str> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid character in decimal");
    }
    let most = if text.starts_with('-') {
        -10_000
    } else {
        10_000
    };
    Ok(text.parse().unwrap_or(most).clamp(-10_000, 10_000))
}

/// `a * 10^shift / b`, truncated; `None` if it needs more than `u128`.
#[inline]
fn scaled_quotient(a: u128, b: u128, shift: i16) -> Option<u128> {
    if shift < 0 {
        let power = u8::try_from(-shift).ok().filter(|&n| n <= SMALL_DIGITS)?;
        return Some(a / b.checked_mul(pow10_i128(power).unsigned_abs())?);
    }
    let mut shift = shift as u8;
    let mut quotient = a / b;
    let mut rest = a % b;
    // As many digits at a time as fit, all of them for ordinary numbers.
    while shift > 0 {
        let step = if rest == 0 {
            shift.min(SMALL_DIGITS)
        } else {
            shift
                .min((rest.leading_zeros() * 1233 / 4096) as u8)
                .min(SMALL_DIGITS)
        };
        if step == 0 {
            return None;
        }
        let power = pow10_i128(step).unsigned_abs();
        let n = rest * power;
        quotient = quotient.checked_mul(power)?.checked_add(n / b)?;
        rest = n % b;
        shift -= step;
    }
    Some(quotient)
}

#[inline]
fn signed(magnitude: u128, negative: bool) -> Option<i128> {
    if negative {
        0i128.checked_sub_unsigned(magnitude)
    } else {
        i128::try_from(magnitude).ok()
    }
}

#[inline]
pub(crate) fn div_round_half_away(num: i128, den: i128) -> i128 {
    let quotient = num / den;
    let rest = num % den;
    if rest != 0 && rest.unsigned_abs() >= den.unsigned_abs() - rest.unsigned_abs() {
        if (num < 0) ^ (den < 0) {
            quotient - 1
        } else {
            quotient + 1
        }
    } else {
        quotient
    }
}

impl fmt::Debug for DecimalVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DecimalVal({self})")
    }
}

impl fmt::Display for DecimalVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.has_hidden() || self.padding & QUIET != 0 {
            return self.printed().fmt(f);
        }
        if self.is_negative() {
            f.write_str("-")?;
        }
        let scale = usize::from(self.scale);
        let magnitude = match self.small() {
            Some(n) if self.scale == 0 => return write!(f, "{}", n.unsigned_abs()),
            Some(n) if self.scale <= SMALL_DIGITS => {
                let unit = pow10_i128(self.scale).unsigned_abs();
                let n = n.unsigned_abs();
                return write!(f, "{}.{:0scale$}", n / unit, n % unit);
            }
            _ => self.magnitude(),
        };
        let digits = format!("{:0>1$}", magnitude.to_text(), scale + 1);
        let (whole, fraction) = digits.split_at(digits.len() - scale);
        f.write_str(whole)?;
        if scale > 0 {
            write!(f, ".{fraction}")?;
        }
        Ok(())
    }
}

impl PartialEq for DecimalVal {
    fn eq(&self, other: &Self) -> bool {
        self.low == other.low
            && self.high == other.high
            && self.scale == other.scale
            && self.shown_scale() == other.shown_scale()
    }
}

impl Eq for DecimalVal {}

impl Hash for DecimalVal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.small() {
            Some(n) => n.hash(state),
            None => self.to_wide_bytes().hash(state),
        }
        self.scale.hash(state);
    }
}

const _: () = assert!(POW10_MAX > 2 * MAX_DIGITS);

#[cfg(test)]
mod tests {
    use super::*;

    /// Calculates from left to right; MySQL 8.4 gives the results.
    #[test]
    fn chains_keep_the_digits_that_mysql_keeps() {
        for (chain, result) in [
            ("1.0 / 3 * 3", "1.00000"),
            (
                "0.000000000000000000000000000001 * 0.1 * 10",
                "0.000000000000000000000000000001",
            ),
            (
                "1.5 * 0.0000000000000000000000000000012 * 1000000000000000000000000000000",
                "1.800000000000000000000000000000",
            ),
            (
                "99999999999999999999999999999999999999999999999999999999999999999 * 10",
                "999999999999999999999999999999999999999999999999999999999999999990",
            ),
            (
                "12345678901234567890123456789012345678901234567890 + 0.5",
                "12345678901234567890123456789012345678901234567890.5",
            ),
            ("1234567890123456789012345678901234567890 % 97", "28"),
        ] {
            let mut parts = chain.split(' ');
            let number = |text: &str| DecimalVal::parse_str(text).unwrap();
            let mut value = number(parts.next().unwrap());
            while let (Some(operator), Some(operand)) = (parts.next(), parts.next()) {
                let operand = number(operand);
                value = match operator {
                    "+" => value.checked_add(operand).unwrap(),
                    "*" => value.checked_mul(operand).unwrap(),
                    "/" => value.checked_div(operand).unwrap().unwrap(),
                    _ => value.checked_rem(operand).unwrap().unwrap(),
                };
            }
            assert_eq!(value.to_string(), result, "{chain}");
        }
    }

    #[test]
    fn numbers_of_any_size_compare_and_hash_alike() {
        let texts = [
            "-99999999999999999999999999999999999999999999999999999999999999999",
            "-170141183460469231731687303715884105729",
            "-170141183460469231731687303715884105728",
            "-1.5",
            "0",
            "0.000000000000000000000000000001",
            "1.5",
            "99999999999999999999999999999999999.999999999999999999999999999999",
            "170141183460469231731687303715884105727",
            "170141183460469231731687303715884105728",
            "99999999999999999999999999999999999999999999999999999999999999999",
        ];
        let numbers = texts.map(|text| DecimalVal::parse_str(text).unwrap());
        for (i, (a, text)) in numbers.iter().zip(texts).enumerate() {
            assert_eq!(a.to_string(), text);
            for (j, b) in numbers.iter().enumerate() {
                assert_eq!(a.cmp_numeric(*b), i.cmp(&j), "{a} {b}");
            }
            let wide = DecimalVal::from_wide_bytes(a.to_wide_bytes(), a.scale(), a.scale());
            assert_eq!(wide, Some(*a));
        }
    }
}
