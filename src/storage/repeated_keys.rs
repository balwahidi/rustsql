//! Rows with equal primary keys, which only an older version could store: it told some texts apart
//! that are equal, see [`super::index_rebuild`].
//!
//! The first of them has its key, and each other one the key with a hash of its text behind it. The
//! schema has the hashes ([`TableExtra::repeated_rows`]), so every row still has a key of its own.
//!
//! A text can also have a longer key than in an older version, too long for a page. Such a row has
//! only a zero and its hash for a key, and is among the others in the schema.
//!
//! The hashes stay until the next start, which looks for such rows again. Until then a row that has
//! been deleted can be stored again like before, next to the one that it is equal to.
//!
//! [`TableExtra::repeated_rows`]: crate::catalog::TableExtra::repeated_rows

use sha2::{Digest, Sha256};

use super::format::{MAX_KEY_BYTES, encode_index_col};
use super::{CatalogEntry, StorageError};
use crate::catalog::{RowMark, TableSchema};
use crate::types::Value;

/// Below the first byte of every weight and of every column in a key.
const REPEATED: u8 = 0;

/// The key of `row`, which is `key` if no other row has it.
pub(super) fn own_key(
    schema: &TableSchema,
    row: &[Value],
    key: Result<Vec<u8>, StorageError>,
) -> Result<Vec<u8>, StorageError> {
    let marks = schema.repeated_rows();
    if marks.is_empty() || !matches!(key, Ok(_) | Err(StorageError::KeyTooLarge { .. })) {
        return key;
    }
    let mark = mark(schema, row)?;
    if marks.binary_search(&mark).is_err() {
        return key;
    }
    Ok(marked(key.unwrap_or_default(), &mark))
}

/// The key of a row with a mark, where `key` is empty if it is too long.
pub(super) fn marked(mut key: Vec<u8>, mark: &RowMark) -> Vec<u8> {
    // Too long only with the mark.
    if key.len() + 1 + mark.len() > MAX_KEY_BYTES {
        key.clear();
    }
    key.push(REPEATED);
    key.extend_from_slice(mark);
    key
}

/// Tells rows apart whose primary keys do not have the same bytes. It does not depend on the types of
/// the columns, so that `ALTER TABLE` can change them.
pub(super) fn mark(schema: &TableSchema, row: &[Value]) -> Result<RowMark, StorageError> {
    let mut exact = Vec::new();
    for &col in schema.pk_cols() {
        if let Value::Text(text) = &row[col] {
            exact.extend_from_slice(&(text.len() as u64).to_le_bytes());
            exact.extend_from_slice(text.as_bytes());
        } else {
            encode_index_col(&mut exact, &schema.columns[col], &row[col])?;
        }
    }
    let mut mark = RowMark::default();
    let len = mark.len();
    mark.copy_from_slice(&Sha256::digest(&exact)[..len]);
    Ok(mark)
}

/// A key of a table and the row id that it leads to.
pub(super) type KeyAndRow = (Vec<u8>, Vec<u8>);

/// The keys of a table and the row ids, in order, and the marks of the rows that repeat a key.
/// `read` gives the row with an id. The schema of `entry` must not have marks.
pub(super) fn separate(
    entry: &CatalogEntry,
    mut keys: Vec<KeyAndRow>,
    mut read: impl FnMut(&[u8]) -> Result<Vec<Value>, StorageError>,
) -> Result<(Vec<KeyAndRow>, Vec<RowMark>), StorageError> {
    keys.sort_unstable();
    let mut marks = Vec::new();
    for i in 1..keys.len() {
        if keys[i].0 == keys[i - 1].0 {
            marks.push((i, mark(&entry.schema, &read(&keys[i].1)?)?));
        }
    }
    for (i, mark) in &marks {
        keys[*i].0 = marked(std::mem::take(&mut keys[*i].0), mark);
    }
    if !marks.is_empty() {
        keys.sort_unstable();
    }
    Ok((keys, marks.into_iter().map(|(_, mark)| mark).collect()))
}
