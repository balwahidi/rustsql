//! Unsigned integers of 512 bits, for the decimal numbers that `i128` cannot hold.

use std::cmp::Ordering;

/// In 64-bit limbs, the lowest first.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Big([u64; Big::LIMBS]);

/// `10^POW10_MAX` is the largest power of ten that is a [`Big`].
pub(super) const POW10_MAX: usize = 154;

static POW10: [Big; POW10_MAX + 1] = {
    let mut powers = [Big([0; Big::LIMBS]); POW10_MAX + 1];
    powers[0].0[0] = 1;
    let mut i = 1;
    while i <= POW10_MAX {
        let mut carry = 0;
        let mut limb = 0;
        while limb < Big::LIMBS {
            let n = powers[i - 1].0[limb] as u128 * 10 + carry;
            powers[i].0[limb] = n as u64;
            carry = n >> 64;
            limb += 1;
        }
        i += 1;
    }
    powers
};

impl Big {
    const LIMBS: usize = 8;

    pub(super) const fn new(n: u128) -> Self {
        Self([n as u64, (n >> 64) as u64, 0, 0, 0, 0, 0, 0])
    }

    /// From the lowest bytes.
    pub(super) fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0; Self::LIMBS];
        for (limb, part) in limbs.iter_mut().zip(bytes.chunks(8)) {
            let mut whole = [0; 8];
            whole[..part.len()].copy_from_slice(part);
            *limb = u64::from_le_bytes(whole);
        }
        Self(limbs)
    }

    pub(super) fn to_le_bytes(self) -> [u8; 8 * Self::LIMBS] {
        let mut bytes = [0; 8 * Self::LIMBS];
        for (part, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.0) {
            part.copy_from_slice(&limb.to_le_bytes());
        }
        bytes
    }

    /// `10^exp`.
    pub(super) fn pow10(exp: usize) -> Self {
        POW10[exp]
    }

    pub(super) fn is_zero(self) -> bool {
        self.0 == [0; Self::LIMBS]
    }

    pub(super) fn to_u128(self) -> Option<u128> {
        let [low, high, rest @ ..] = self.0;
        (rest == [0; Self::LIMBS - 2]).then(|| u128::from(high) << 64 | u128::from(low))
    }

    fn bits(self) -> usize {
        self.0
            .iter()
            .rposition(|&limb| limb != 0)
            .map_or(0, |i| 64 * (i + 1) - self.0[i].leading_zeros() as usize)
    }

    /// How many decimal digits it has; none for zero.
    pub(super) fn digits(self) -> usize {
        // `log10(2)` is a little less than 1234/4096.
        let least = self.bits() * 1233 / 4096;
        least + usize::from(self >= POW10[least])
    }

    pub(super) fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut carry = false;
        let mut sum = self;
        for (a, b) in sum.0.iter_mut().zip(rhs.0) {
            let (n, over) = a.overflowing_add(b);
            let (n, more) = n.overflowing_add(carry.into());
            *a = n;
            carry = over || more;
        }
        (!carry).then_some(sum)
    }

    /// `self - rhs`, which must not be more than `self`.
    pub(super) fn sub(self, rhs: Self) -> Self {
        debug_assert!(self >= rhs);
        let mut borrow = false;
        let mut rest = self;
        for (a, b) in rest.0.iter_mut().zip(rhs.0) {
            let (n, under) = a.overflowing_sub(b);
            let (n, more) = n.overflowing_sub(borrow.into());
            *a = n;
            borrow = under || more;
        }
        rest
    }

    pub(super) fn checked_mul(self, rhs: Self) -> Option<Self> {
        let mut product = [0u64; 2 * Self::LIMBS];
        for (i, &a) in self.0.iter().enumerate().filter(|(_, a)| **a != 0) {
            let mut carry = 0;
            for (j, &b) in rhs.0.iter().enumerate() {
                let n = u128::from(a) * u128::from(b) + u128::from(product[i + j]) + carry;
                product[i + j] = n as u64;
                carry = n >> 64;
            }
            product[i + Self::LIMBS] = carry as u64;
        }
        let (low, high) = product.split_first_chunk()?;
        high.iter().all(|&limb| limb == 0).then_some(Self(*low))
    }

    /// `self * 10^exp`
    pub(super) fn shifted(self, exp: usize) -> Option<Self> {
        if self.is_zero() || exp == 0 {
            return Some(self);
        }
        self.checked_mul(*POW10.get(exp)?)
    }

    /// `self / 10^exp`, truncated.
    pub(super) fn truncated(self, exp: usize) -> Self {
        match POW10.get(exp) {
            Some(&power) => self.div_rem(power).0,
            None => Self::new(0),
        }
    }

    /// `self / 10^exp`, rounded half up.
    pub(super) fn rounded(self, exp: usize) -> Self {
        let Some(&power) = POW10.get(exp) else {
            return Self::new(0);
        };
        let (quotient, rest) = self.div_rem(power);
        if rest >= power.sub(rest) && !rest.is_zero() {
            quotient.checked_add(Self::new(1)).unwrap_or(quotient)
        } else {
            quotient
        }
    }

    /// Quotient and rest. `rhs` must not be zero.
    pub(super) fn div_rem(self, rhs: Self) -> (Self, Self) {
        if self < rhs {
            return (Self::new(0), self);
        }
        if let Some(by) = rhs.to_u128() {
            if let Some(n) = self.to_u128() {
                return (Self::new(n / by), Self::new(n % by));
            }
            if let Ok(by) = u64::try_from(by) {
                let (quotient, rest) = self.div_rem_u64(by);
                return (quotient, Self::new(rest.into()));
            }
        }
        self.long_division(rhs)
    }

    fn div_rem_u64(mut self, by: u64) -> (Self, u64) {
        let mut rest = 0;
        for limb in self.0.iter_mut().rev() {
            let n = u128::from(rest) << 64 | u128::from(*limb);
            *limb = (n / u128::from(by)) as u64;
            rest = (n % u128::from(by)) as u64;
        }
        (self, rest)
    }

    /// Knuth's algorithm D, with 32-bit digits.
    fn long_division(self, rhs: Self) -> (Self, Self) {
        const DIGITS: usize = 2 * Big::LIMBS;
        let split = |n: Self| {
            let mut digits = [0u64; DIGITS + 1];
            for (pair, limb) in digits.as_chunks_mut::<2>().0.iter_mut().zip(n.0) {
                pair[0] = limb & 0xFFFF_FFFF;
                pair[1] = limb >> 32;
            }
            digits
        };
        let join = |digits: &[u64; DIGITS + 1]| {
            let mut limbs = [0; Self::LIMBS];
            for (limb, pair) in limbs.iter_mut().zip(digits.as_chunks::<2>().0) {
                *limb = pair[1] << 32 | pair[0];
            }
            Self(limbs)
        };
        // The first digit of the divisor gets its highest bit set.
        let len = rhs.bits().div_ceil(32);
        let shift = 32 * len - rhs.bits();
        let by = split(rhs.shl(shift));
        // The bits that leave the last limb go into the additional digit.
        let mut rest = split(self.shl(shift));
        if shift > 0 {
            rest[DIGITS] = self.0[Self::LIMBS - 1] >> (64 - shift);
        }
        let (first, second) = (by[len - 1], by[len - 2]);
        let mut quotient = [0u64; DIGITS + 1];
        for at in (0..=DIGITS - len).rev() {
            let n = rest[at + len] << 32 | rest[at + len - 1];
            let mut digit = n / first;
            let mut left = n % first;
            while digit >> 32 != 0 || digit * second > (left << 32 | rest[at + len - 2]) {
                digit -= 1;
                left += first;
                if left >> 32 != 0 {
                    break;
                }
            }
            let mut borrow = 0i64;
            let mut carry = 0u64;
            for i in 0..len {
                let product = digit * by[i] + carry;
                carry = product >> 32;
                let n = rest[at + i] as i64 - borrow - (product & 0xFFFF_FFFF) as i64;
                rest[at + i] = n as u64 & 0xFFFF_FFFF;
                borrow = i64::from(n < 0);
            }
            let n = rest[at + len] as i64 - borrow - carry as i64;
            rest[at + len] = n as u64 & 0xFFFF_FFFF;
            if n < 0 {
                digit -= 1;
                let mut carry = 0;
                for i in 0..len {
                    let sum = rest[at + i] + by[i] + carry;
                    rest[at + i] = sum & 0xFFFF_FFFF;
                    carry = sum >> 32;
                }
                rest[at + len] = (rest[at + len] + carry) & 0xFFFF_FFFF;
            }
            quotient[at] = digit;
        }
        (join(&quotient), join(&rest).shr(shift))
    }

    /// `bits` is less than 32.
    fn shl(self, bits: usize) -> Self {
        if bits == 0 {
            return self;
        }
        let mut limbs = [0; Self::LIMBS];
        let mut below = 0;
        for (new, limb) in limbs.iter_mut().zip(self.0) {
            *new = limb << bits | below;
            below = limb >> (64 - bits);
        }
        Self(limbs)
    }

    fn shr(self, bits: usize) -> Self {
        if bits == 0 {
            return self;
        }
        let mut limbs = [0; Self::LIMBS];
        let mut above = 0;
        for (new, limb) in limbs.iter_mut().zip(self.0).rev() {
            *new = limb >> bits | above;
            above = limb << (64 - bits);
        }
        Self(limbs)
    }

    /// The decimal digits, without leading zeros.
    pub(super) fn to_text(self) -> String {
        const PART: u64 = 10_000_000_000_000_000_000;
        let mut parts = Vec::with_capacity(9);
        let mut n = self;
        loop {
            let (quotient, part) = n.div_rem_u64(PART);
            parts.push(part);
            if quotient.is_zero() {
                break;
            }
            n = quotient;
        }
        let mut text = parts.pop().unwrap_or(0).to_string();
        for part in parts.iter().rev() {
            text.push_str(&format!("{part:019}"));
        }
        text
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Big {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(state: &mut u64) -> Big {
        let mut next = || {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        };
        let limbs = next() as usize % Big::LIMBS + 1;
        let mut n = Big::new(0);
        for limb in &mut n.0[..limbs] {
            *limb = match next() % 8 {
                0 => 0,
                1 => u64::MAX,
                2 => u64::MAX << 32,
                3 => 1,
                4 => 0xFFFF_FFFF,
                _ => next(),
            };
        }
        n
    }

    #[test]
    fn division_and_multiplication_agree() {
        let mut state = 88_172_645_463_325_252;
        for _ in 0..200_000 {
            let (a, b) = (random(&mut state), random(&mut state));
            if b.is_zero() {
                continue;
            }
            let (quotient, rest) = a.div_rem(b);
            assert!(rest < b);
            let product = quotient.checked_mul(b).unwrap();
            assert!(product.checked_add(rest) == Some(a));
        }
    }

    #[test]
    fn powers_of_ten() {
        for exp in 0..=POW10_MAX {
            let power = Big::pow10(exp);
            assert_eq!(power.digits(), exp + 1);
            assert_eq!(power.sub(Big::new(1)).digits(), exp);
            assert_eq!(power.to_text(), format!("1{}", "0".repeat(exp)));
            assert!(
                Big::new(7)
                    .shifted(exp)
                    .is_none_or(|n| n.truncated(exp) == Big::new(7))
            );
            let half = power.truncated(1).checked_mul(Big::new(5)).unwrap();
            assert!(half.rounded(exp) == Big::new((exp > 0).into()));
            assert!(half.is_zero() || half.sub(Big::new(1)).rounded(exp).is_zero());
        }
        assert_eq!(Big::new(0).digits(), 0);
        assert_eq!(Big::new(0).to_text(), "0");
        assert!(Big::pow10(POW10_MAX).shifted(1).is_none());
    }
}
