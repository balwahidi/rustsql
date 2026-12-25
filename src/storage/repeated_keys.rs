//! Rows with equal primary keys, which only an older version could store: it told some texts apart
//! that are equal, see [`super::index_rebuild`].
//!
//! The first of them has its key, and each other one the key with a hash of its text behind it. The
//! schema has the hashes ([`TableExtra::repeated_rows`]), so every row still has a key of its own.
//!
//! The hashes stay until the next start, which looks for such rows again. Until then a row that has
//! been deleted can be stored again like before, next to the one that it is equal to.
//!
//! [`TableExtra::repeated_rows`]: crate::catalog::TableExtra::repeated_rows

use sha2::{Digest, Sha256};

use super::format::encode_index_col;
use super::{CatalogEntry, StorageError};
use crate::catalog::{RowMark, TableSchema};
use crate::types::Value;

/// Below the first byte of every weight and of every column in a key.
const REPEATED: u8 = 0;

/// The key of `row`, which is `key` if no other row has it.
pub(super) fn own_key(
    schema: &TableSchema,
    row: &[Value],
    mut key: Vec<u8>,
) -> Result<Vec<u8>, StorageError> {
    let marks = schema.repeated_rows();
    if !marks.is_empty() {
        let mark = mark(schema, row)?;
        if marks.binary_search(&mark).is_ok() {
            key.push(REPEATED);
            key.extend_from_slice(&mark);
        }
    }
    Ok(key)
}

/// Tells rows apart whose primary keys do not have the same bytes. It does not depend on the types of
/// the columns, so that `ALTER TABLE` can change them.
fn mark(schema: &TableSchema, row: &[Value]) -> Result<RowMark, StorageError> {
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
        keys[*i].0.push(REPEATED);
        keys[*i].0.extend_from_slice(mark);
    }
    if !marks.is_empty() {
        keys.sort_unstable();
    }
    Ok((keys, marks.into_iter().map(|(_, mark)| mark).collect()))
}
