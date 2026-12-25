//! Keys of texts under a collation that does not compare bytes.
//!
//! The key of a character has up to four bytes, on which the limits of index definitions count, but for
//! some: `㌀` weighs as much as the five letters it is made of. A key that gets longer than its column
//! allows ends with a hash instead. Equal texts still have equal keys, but the hash says nothing about
//! the order, so such a text is never the end of a range. The rows of a range are all found, as both
//! ends of it are shorter than what is left of a shortened key.
//!
//! Whoever takes the order of rows from their keys has to look at each key: one that is no longer than
//! what is left of a shortened key is in its place, see [`LongTexts`]. Longer ones may have a shortened
//! key next to them.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use super::StorageError;
use super::TableLayoutMode;
use super::format::decode_index_col;
use crate::catalog::{ColumnDef, IndexDef, TableSchema};
use crate::collation::Collation;
use crate::types::{ColumnType, Value};

/// How long the columns of a key may be together.
const MAX_DECLARED_KEY_BYTES: usize = 3072;
const HASH_BYTES: usize = 16;
/// Above the first byte of every weight.
const SHORTENED: u8 = 0xFF;
/// Short columns may have keys of this length, whatever their type promises.
const MIN_LIMIT: usize = 128;

/// The longest key of a column with this many characters.
fn limit(chars: usize) -> usize {
    (4 * chars + 2).clamp(MIN_LIMIT, MAX_DECLARED_KEY_BYTES)
}

/// How many characters of a value get into a key; `None` if there is no limit.
pub(super) fn chars(col_type: ColumnType, prefix_len: Option<u32>) -> Option<usize> {
    let declared = match col_type {
        ColumnType::Char(n) | ColumnType::Varchar(n) => Some(n),
        _ => None,
    };
    prefix_len
        .into_iter()
        .chain(declared)
        .min()
        .map(|n| n as usize)
}

pub(super) fn text_key<'a>(
    collation: Collation,
    text: &'a str,
    chars: Option<usize>,
) -> Cow<'a, [u8]> {
    let key = collation.sort_key(text);
    let Some(limit) = chars.map(limit) else {
        return key;
    };
    // That is usual, and quicker to see than the length with escapes.
    if key.len() * 2 <= limit || collation.is_binary() || escaped_len(&key) <= limit {
        return key;
    }
    let mut short = start(&key, limit).to_vec();
    short.push(SHORTENED);
    short.extend_from_slice(&Sha256::digest(&key)[..HASH_BYTES]);
    Cow::Owned(short)
}

/// How long a key gets in an index, which writes a zero as two bytes.
fn escaped_len(key: &[u8]) -> usize {
    key.len() + key.iter().filter(|&&b| b == 0).count()
}

/// How much is left of a key that is longer than `limit`.
fn kept(limit: usize) -> usize {
    limit - HASH_BYTES - 1
}

/// What is left of a key that is longer than `limit`, or a key that is shorter than that.
fn start(key: &[u8], limit: usize) -> &[u8] {
    let mut left = kept(limit);
    let end = key.iter().position(|&b| {
        let len = 1 + usize::from(b == 0);
        let is_full = left < len;
        left = left.saturating_sub(len);
        is_full
    });
    &key[..end.unwrap_or(key.len())]
}

/// Whether the key of the text can be compared with every key of the column.
fn is_ordered(collation: Collation, text: &str, chars: Option<usize>) -> bool {
    collation.is_binary()
        || chars.is_none_or(|n| {
            let kept = kept(limit(n));
            // No character has as many as 32 bytes in its key for each of its own, and one of ASCII
            // that can be printed has up to four.
            text.len() * 32 <= kept
                || text.len() * 4 <= kept && text.bytes().all(|b| matches!(b, b' '..=b'~'))
                || escaped_len(&collation.sort_key(text)) <= kept
        })
}

/// Whether the key of `value` can be an end of a range over a column.
pub(crate) fn can_bound(
    col_type: ColumnType,
    collation: Collation,
    value: &Value,
    prefix_len: Option<u32>,
) -> bool {
    match value {
        Value::Text(text) => is_ordered(collation, text, chars(col_type, prefix_len)),
        _ => true,
    }
}

/// What the keys of all texts start with whose first characters are equal to those of `prefix`.
pub(crate) fn prefix_key(
    col_type: ColumnType,
    collation: Collation,
    prefix: &str,
    prefix_len: Option<u32>,
) -> Vec<u8> {
    let mut key = collation.prefix_key(prefix).into_owned();
    if let Some(n) = chars(col_type, prefix_len).filter(|_| !collation.is_binary()) {
        key.truncate(start(&key, limit(n)).len());
    }
    key
}

/// How long a key of the column is at most if it is certainly in its place, as an index writes it.
/// `None`: every key is.
fn longest_in_place(col: &ColumnDef) -> Option<usize> {
    can_shorten(col.col_type, col.collation)
        .then(|| chars(col.col_type, None).map(|n| kept(limit(n))))
        .flatten()
}

/// Whether texts of this type can have shortened keys.
pub(crate) fn can_shorten(col_type: ColumnType, collation: Collation) -> bool {
    !collation.is_binary() && chars(col_type, None).is_some()
}

/// Finds the keys of an index, or of a primary key, that may be out of place because a text has a
/// shortened key.
pub(crate) struct LongTexts<'s> {
    schema: &'s TableSchema,
    cols: &'s [usize],
    /// A primary key of one column, which has nothing around it.
    is_bare: bool,
    /// The primary key that ends the key of an index.
    locator: Option<usize>,
    /// No key up to this length has a long text.
    harmless: usize,
}

impl<'s> LongTexts<'s> {
    /// `None` if no key of the index can be out of place.
    pub(crate) fn of(
        schema: &'s TableSchema,
        layout_mode: TableLayoutMode,
        index: Option<&'s IndexDef>,
    ) -> Option<Self> {
        let (cols, locator) = match index {
            Some(index) if !index.is_plain_col_index() => return None,
            Some(index) => (
                index.columns.as_slice(),
                schema
                    .pk_index
                    .filter(|_| layout_mode == TableLayoutMode::Clustered),
            ),
            None => (schema.pk_cols(), None),
        };
        let harmless = cols
            .iter()
            .copied()
            .chain(locator)
            .filter_map(|col| longest_in_place(&schema.columns[col]))
            .min()?;
        Some(Self {
            schema,
            cols,
            is_bare: index.is_none() && cols.len() == 1,
            locator,
            harmless,
        })
    }

    /// Whether another key may be on the wrong side of this one.
    pub(crate) fn may_misplace(&self, key: &[u8]) -> Result<bool, StorageError> {
        /// The two zeros behind a text.
        const END: usize = 2;
        /// The mark in front of a value that is not `NULL`, and the end.
        const AROUND: usize = 1 + END;
        if self.is_bare {
            return Ok(escaped_len(key) > self.harmless);
        }
        if key.len() <= self.harmless {
            return Ok(false);
        }
        let mut pos = 0;
        for &col in self.cols {
            let col = &self.schema.columns[col];
            let start = pos;
            decode_index_col(key, &mut pos, col)?;
            if longest_in_place(col).is_some_and(|longest| pos - start > longest + AROUND) {
                return Ok(true);
            }
        }
        Ok(self
            .locator
            .and_then(|col| longest_in_place(&self.schema.columns[col]))
            .is_some_and(|longest| key.len() - pos > longest + END))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_keys_end_with_a_hash() {
        let ci = Collation::Utf8mb40900AiCi;
        let long = "\u{FDFA}".repeat(20);
        let short = text_key(ci, &long, Some(20));
        assert_eq!(short.len(), MIN_LIMIT);
        assert_eq!(text_key(ci, &long.repeat(3), Some(60)).len(), 4 * 60 + 2);
        assert_eq!(short, text_key(ci, &long, Some(20)));
        assert!(!can_bound(
            ColumnType::Varchar(20),
            ci,
            &Value::Text(long.clone()),
            None
        ));
        let other = format!("{}\u{FDFB}", "\u{FDFA}".repeat(19));
        assert_ne!(short, text_key(ci, &other, Some(20)));
        // What a prefix gives is also the start of a shortened key.
        let start = prefix_key(ColumnType::Varchar(20), ci, &long, None);
        assert!(short.starts_with(&start));
        // The zeros in the weights of these take two bytes in an index.
        let ci = Collation::Utf8mb4UnicodeCi;
        let long = "\u{9D00}".repeat(768);
        let short = text_key(ci, &long, Some(768));
        let whole = ci.sort_key(&long);
        assert!(whole.len() < MAX_DECLARED_KEY_BYTES);
        assert!(escaped_len(&whole) > MAX_DECLARED_KEY_BYTES);
        assert_ne!(short, whole);
        assert!(escaped_len(&short) <= MAX_DECLARED_KEY_BYTES + HASH_BYTES);
        let start = prefix_key(ColumnType::Varchar(768), ci, &long, None);
        assert!(short.starts_with(&start));
        // Ordinary text is far below the limit.
        assert_eq!(text_key(ci, "Straße", Some(6)), ci.sort_key("strasse"));
        assert!(can_bound(
            ColumnType::Varchar(255),
            ci,
            &Value::Text("ä".repeat(200)),
            None
        ));
    }

    #[test]
    fn ascii_texts_have_short_keys() {
        for collation in crate::collation::ALL_COLLATIONS {
            for byte in b' '..=b'~' {
                let text = char::from(byte).to_string().repeat(40);
                let len = escaped_len(&collation.sort_key(&text));
                assert!(len <= 4 * 40, "{collation:?} {byte} {len}");
            }
        }
    }

    #[test]
    fn keys_that_may_be_out_of_place_are_found() {
        let mut session = crate::Session::new();
        session
            .execute_one(
                "CREATE TABLE t (v VARCHAR(40) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY, n INT, \
                 b VARCHAR(40) COLLATE utf8mb4_bin, KEY k (n, v, b), KEY b (n, b), \
                 KEY v ((LOWER(v))))",
            )
            .unwrap();
        let schema = session.catalog().get_schema("t").unwrap().clone();
        let (rowid, clustered) = (TableLayoutMode::RowId, TableLayoutMode::Clustered);
        let index = |n: usize| Some(&schema.indexes[n]);
        assert!(LongTexts::of(&schema, rowid, index(1)).is_none());
        assert!(LongTexts::of(&schema, rowid, index(2)).is_none());
        let longest = kept(limit(40));
        let of_len = |len: usize| {
            // One of fifteen bytes, and then letters of two.
            let ci = Collation::Utf8mb40900AiCi;
            let text = "\u{FDFA}".repeat(5);
            let text = (0..90)
                .map(|n| format!("{text}{}", "a".repeat(n)))
                .find(|text| escaped_len(&ci.sort_key(text)) >= len)
                .unwrap();
            Value::Text(text.into())
        };
        for (text, expected) in [
            (Value::Text("a".into()), false),
            (of_len(longest - 1), false),
            (of_len(longest + 1), true),
            (Value::Text("\u{FDFA}".repeat(40).into()), true),
        ] {
            let other = Value::Text("x".repeat(40).into());
            let row = [text, Value::Int(1), other];
            let pk = crate::storage::encode_raw_pk(&schema, &row)
                .unwrap()
                .unwrap();
            let bare = LongTexts::of(&schema, rowid, None).unwrap();
            assert_eq!(bare.may_misplace(&pk).unwrap(), expected, "{row:?}");
            for (n, layout, id) in [
                (0, rowid, Some(7)),
                (0, clustered, None),
                (1, clustered, None),
            ] {
                let key = crate::storage::build_secondary_index_key_for_def(
                    layout,
                    &schema,
                    &schema.indexes[n],
                    &row,
                    id,
                );
                let long = LongTexts::of(&schema, layout, index(n)).unwrap();
                let found = long.may_misplace(&key.unwrap().0).unwrap();
                assert_eq!(found, expected, "{n} {layout:?} {row:?}");
            }
        }
    }
}
