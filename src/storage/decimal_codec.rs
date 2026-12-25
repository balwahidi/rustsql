//! How `DECIMAL` numbers are stored.
//!
//! A number that fits is the `i128` of its digits. A column with more than [`NARROW`] digits can
//! have longer ones: a row gives these a tag of their own, and all keys of such a column are longer.

use super::StorageError;
use crate::decimal::{DecimalVal, WIDE_BYTES};

/// Most digits of a column whose numbers always fit into an `i128`.
const NARROW: u8 = 38;

/// Most digits after the point that a stored number can have. Columns of older versions can have
/// more than `MAX_DECIMAL_SCALE`.
pub const MAX_STORED_SCALE: u8 = NARROW;

/// The scale and the digits of a number that fits.
pub(crate) const SHORT_LEN: usize = 1 + 16;
/// The scale and the digits of any other number.
pub(crate) const LONG_LEN: usize = 1 + WIDE_BYTES;

/// The length of the keys of a column with this many digits.
pub(crate) const fn key_len(precision: u8) -> usize {
    if precision <= NARROW { 16 } else { WIDE_BYTES }
}

/// Appends a key that sorts like the number does in a `DECIMAL(precision, scale)`.
pub(super) fn append_key(
    out: &mut Vec<u8>,
    number: DecimalVal,
    precision: u8,
    scale: u8,
) -> Result<(), StorageError> {
    let invalid = |reason| StorageError::CorruptPage {
        page_id: 0,
        reason: format!("{number} is no key of a DECIMAL({precision},{scale}): {reason}"),
    };
    let number = if number.scale() == scale {
        number
    } else {
        number.rescale(precision, scale).map_err(invalid)?
    };
    if precision <= NARROW {
        let n = number
            .small()
            .ok_or_else(|| invalid("it has too many digits"))?;
        out.extend_from_slice(&super::encode_i128_key(n));
        return Ok(());
    }
    let mut bytes = number.to_wide_bytes();
    bytes.reverse();
    bytes[0] ^= 0x80;
    out.extend_from_slice(&bytes);
    Ok(())
}

/// The unscaled number of a key of 16 bytes. Callers build the value from it in its final place:
/// a `DecimalVal` that is moved out of a `Result` is read back in other pieces than it was
/// written in, and the processor waits for that on each row.
#[inline]
pub(super) fn narrow_key(key: &[u8], precision: u8) -> Option<i128> {
    let key = <[u8; 16]>::try_from(key).ok()?;
    (precision <= NARROW).then(|| (u128::from_be_bytes(key) ^ (1 << 127)) as i128)
}

/// The number of a key that [`append_key`] wrote.
pub(super) fn read_key(key: &[u8], precision: u8, scale: u8) -> Result<DecimalVal, StorageError> {
    if precision <= NARROW {
        return Ok(DecimalVal::new(super::decode_i128_key(key)?, scale));
    }
    read_wide_key(key, scale)
}

fn read_wide_key(key: &[u8], scale: u8) -> Result<DecimalVal, StorageError> {
    <[u8; WIDE_BYTES]>::try_from(key)
        .ok()
        .and_then(|mut bytes| {
            bytes[0] ^= 0x80;
            bytes.reverse();
            DecimalVal::from_wide_bytes(bytes, scale, scale)
        })
        .ok_or_else(|| invalid_number("key"))
}

/// Appends the scale and the digits.
pub(crate) fn append(out: &mut Vec<u8>, number: DecimalVal) {
    out.push(number.scale());
    match number.small() {
        Some(n) => out.extend_from_slice(&n.to_le_bytes()),
        None => out.extend_from_slice(&number.to_wide_bytes()),
    }
}

/// Whether [`append`] writes [`LONG_LEN`] bytes rather than [`SHORT_LEN`].
pub(crate) const fn is_long(number: DecimalVal) -> bool {
    number.small().is_none()
}

/// Reads the bytes that [`append`] wrote.
#[inline]
pub(crate) fn read(bytes: &[u8]) -> Result<DecimalVal, StorageError> {
    let Some((&scale, digits)) = bytes.split_first() else {
        return Err(invalid_number("value"));
    };
    if scale > MAX_STORED_SCALE {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid DECIMAL scale {scale}"),
        });
    }
    if let Ok(digits) = digits.try_into() {
        return Ok(DecimalVal::new(i128::from_le_bytes(digits), scale));
    }
    digits
        .try_into()
        .ok()
        .and_then(|digits| DecimalVal::from_wide_bytes(digits, scale, scale))
        .ok_or_else(|| invalid_number("value"))
}

fn invalid_number(what: &str) -> StorageError {
    StorageError::CorruptPage {
        page_id: 0,
        reason: format!("invalid DECIMAL {what}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sort_like_the_numbers() {
        let nines = |n: usize| "9".repeat(n);
        let mut texts = vec!["0".to_owned(), "1".to_owned(), "0.000001".to_owned()];
        for digits in [1, 19, 20, 32, 33, 38, 39, 40, 57, 58, 59] {
            texts.push(nines(digits));
            texts.push(format!("{}.{}", nines(digits), nines(6)));
            texts.push(format!("1{}", "0".repeat(digits - 1)));
        }
        let mut numbers: Vec<DecimalVal> = texts
            .iter()
            .flat_map(|text| [text.clone(), format!("-{text}")])
            .map(|text| {
                DecimalVal::parse_str(&text)
                    .unwrap()
                    .rescale(65, 6)
                    .unwrap()
            })
            .collect();
        numbers.sort_by(|a, b| a.cmp_numeric(*b));
        let keys: Vec<Vec<u8>> = numbers
            .iter()
            .map(|&number| {
                let mut key = Vec::new();
                append_key(&mut key, number, 65, 6).unwrap();
                assert_eq!(key.len(), key_len(65));
                assert_eq!(read_key(&key, 65, 6).unwrap(), number);
                let mut row = Vec::new();
                append(&mut row, number);
                let len = if is_long(number) { LONG_LEN } else { SHORT_LEN };
                assert_eq!(row.len(), len);
                assert_eq!(read(&row).unwrap(), number);
                key
            })
            .collect();
        assert!(keys.is_sorted());
    }

    #[test]
    fn narrow_columns_keep_their_keys() {
        let mut key = Vec::new();
        append_key(&mut key, DecimalVal::parse_str("-1.5").unwrap(), 38, 2).unwrap();
        assert_eq!(key, super::super::encode_i128_key(-150));
        assert_eq!(read_key(&key, 38, 2).unwrap(), DecimalVal::new(-150, 2));
        let long = DecimalVal::parse_str(&"9".repeat(40)).unwrap();
        assert!(append_key(&mut key, long, 38, 0).is_err());
    }

    #[test]
    fn damaged_numbers_are_errors() {
        assert!(read(&[]).is_err());
        assert!(read(&[2; 5]).is_err());
        assert!(read(&[MAX_STORED_SCALE + 1; SHORT_LEN]).is_err());
        let mut long = [0xFF; LONG_LEN];
        (long[0], long[LONG_LEN - 1]) = (0, 0x7F);
        assert!(read(&long).is_err());
        assert!(read_key(&[0; 16], 65, 0).is_err());
        assert!(read_key(&[0; WIDE_BYTES], 38, 0).is_err());
    }
}
