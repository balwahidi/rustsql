//! Rows of one table in the order of its primary key or of a secondary index, for queries that an
//! index can answer without reading the whole table.

use std::collections::btree_map;
use std::ops::Bound;

use super::*;
use crate::catalog::Table;
use crate::storage::btree::{ScanBounds, ScanStep};
use crate::storage::format::{
    decode_index_col, decode_row_projected, decode_secondary_index_key, next_prefix_key,
};
use crate::storage::text_key::LongTexts;

/// Whether a stored row, given in its encoded form, may be wanted.
pub(crate) type RowTest<'a> = &'a dyn Fn(&[u8], &[ColumnDef]) -> bool;

/// One read in index order.
#[derive(Clone, Copy)]
pub(crate) struct IndexRead<'a> {
    /// Position of the secondary index, or `None` for primary key order.
    pub index: Option<usize>,
    pub bounds: ScanBounds<'a>,
    pub reverse: bool,
    /// Entries passed over before the first row.
    pub skip: u64,
    /// Most entries to read after them; `None` reads to the end.
    pub limit: Option<u64>,
    /// Leaves out rows that fail the test. Rows that are not read from pages in their encoded
    /// form are not tested.
    pub test: Option<RowTest<'a>>,
    /// Build the rows from the keys alone, without reading the table. Columns that are not in the
    /// key stay NULL.
    pub covering: bool,
    pub needed_mask: Option<u64>,
    /// `Some(n)`: one row for each distinct value of the first `n` columns of a secondary index or
    /// of a composite primary key.
    pub distinct_cols: Option<usize>,
    /// Return the key of every row.
    pub keep_keys: bool,
}

#[derive(Debug, Default)]
pub(crate) struct IndexBatch {
    pub rows: Vec<Vec<Value>>,
    /// Key of each row, with `keep_keys`.
    pub keys: Vec<Vec<u8>>,
    /// Entries read, including those whose rows failed the test.
    pub read: u64,
    /// Key of the last entry read. A further read continues with it as an exclusive bound.
    pub last_key: Option<Vec<u8>>,
    pub skipped: u64,
    /// The rows may not be in the order of their values: a text has a shortened key.
    pub misplaced: bool,
}

/// What an index entry says about its row.
enum Entry {
    /// The key holds every column that is wanted.
    Row(Vec<Value>),
    /// The row is in the primary tree under this key.
    Fetch(Vec<u8>),
}

/// How to read the entries of one index (a secondary index or the PK map).
struct KeyShape<'s> {
    schema: &'s TableSchema,
    layout_mode: TableLayoutMode,
    index: Option<&'s IndexDef>,
    covering: bool,
}

impl KeyShape<'_> {
    /// `map_value` is the RowID that the PK map stores; unused for a secondary index.
    fn resolve(&self, key: &[u8], map_value: &[u8]) -> Result<Entry, StorageError> {
        let columns = &self.schema.columns;
        let Some(index) = self.index else {
            if !self.covering {
                return Ok(Entry::Fetch(map_value.to_vec()));
            }
            let mut row = vec![Value::Null; columns.len()];
            let pk_cols = self.schema.pk_cols();
            if let [col] = pk_cols {
                row[*col] = decode_raw_pk(&columns[*col], key)?;
            } else {
                let mut pos = 0;
                for &col in pk_cols {
                    row[col] = decode_index_col(key, &mut pos, &columns[col])?;
                }
            }
            return Ok(Entry::Row(row));
        };
        let clustered_pk = match self.layout_mode {
            TableLayoutMode::Clustered => self.schema.pk_index,
            TableLayoutMode::RowId => None,
        };
        if !self.covering && clustered_pk.is_none() {
            let Some(rid) = key.len().checked_sub(8).map(|at| &key[at..]) else {
                return Err(StorageError::CorruptPage {
                    page_id: index.root_page_id,
                    reason: format!("secondary index key too short ({} bytes)", key.len()),
                });
            };
            return Ok(Entry::Fetch(rid.to_vec()));
        }
        let (values, locator) = decode_secondary_index_key(
            key,
            columns,
            &index.columns,
            clustered_pk.map(|c| &columns[c]),
        )?;
        if !self.covering {
            return Ok(Entry::Fetch(match locator {
                DecodedLocator::Clustered { raw_pk, .. } => raw_pk,
                DecodedLocator::RowId { raw_key, .. } => raw_key.to_vec(),
            }));
        }
        let mut row = vec![Value::Null; columns.len()];
        for (&col, value) in index.columns.iter().zip(values) {
            row[col] = value;
        }
        if let (Some(col), DecodedLocator::Clustered { pk_val, .. }) = (clustered_pk, locator) {
            row[col] = pk_val;
        }
        Ok(Entry::Row(row))
    }

    /// Length in bytes of the first `cols` columns of `key`.
    fn prefix_len(&self, key: &[u8], cols: usize) -> Result<usize, StorageError> {
        let key_cols = self
            .index
            .map_or(self.schema.pk_cols(), |i| i.columns.as_slice());
        let mut pos = 0;
        for &col in &key_cols[..cols] {
            decode_index_col(key, &mut pos, &self.schema.columns[col])?;
        }
        Ok(pos)
    }

    /// Where a scan for distinct values goes after `key`.
    fn distinct_step(
        &self,
        key: &[u8],
        cols: Option<usize>,
        reverse: bool,
    ) -> Result<ScanStep, StorageError> {
        let Some(cols) = cols else {
            return Ok(ScanStep::Next);
        };
        let prefix = &key[..self.prefix_len(key, cols)?];
        if reverse {
            return Ok(ScanStep::Seek(prefix.to_vec()));
        }
        Ok(next_prefix_key(prefix).map_or(ScanStep::Stop, ScanStep::Seek))
    }
}

impl IndexBatch {
    fn note_key(
        &mut self,
        key: &[u8],
        keep: bool,
        long: Option<&LongTexts<'_>>,
    ) -> Result<(), StorageError> {
        self.read += 1;
        if let Some(long) = long.filter(|_| !self.misplaced) {
            self.misplaced = long.may_misplace(key)?;
        }
        match &mut self.last_key {
            Some(last) => {
                last.clear();
                last.extend_from_slice(key);
            }
            None => self.last_key = Some(key.to_vec()),
        }
        if keep {
            self.keys.push(key.to_vec());
        }
        Ok(())
    }
}

fn read_pages<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    read: &IndexRead<'_>,
) -> Result<IndexBatch, StorageError> {
    let shape = KeyShape {
        schema: &entry.schema,
        layout_mode: entry.layout_mode,
        index: read.index.map(|i| &entry.schema.indexes[i]),
        covering: read.covering,
    };
    let (root, rows_in_tree) = match shape.index {
        Some(index) => (index.root_page_id, false),
        None if entry.pk_index_root_page != INVALID_PAGE_ID => (entry.pk_index_root_page, false),
        None => (entry.root_page_id, true),
    };
    let columns = &entry.schema.columns;
    let long = LongTexts::of(shape.schema, shape.layout_mode, shape.index);
    let mut batch = IndexBatch::default();
    // Rows still to read from the primary tree: `(primary key, position in batch.rows)`.
    let mut fetch: Vec<(Vec<u8>, usize)> = Vec::new();
    batch.skipped = BTree::scan_ordered(
        pager,
        root,
        read.bounds,
        read.reverse,
        read.skip,
        read.limit,
        |key, value| {
            let mut keep = read.keep_keys;
            if rows_in_tree {
                if read.test.is_none_or(|test| test(value, columns)) {
                    let row = decode_row_projected(value, columns, read.needed_mask, None)?;
                    batch.rows.push(row.expect("no filter"));
                } else {
                    keep = false;
                }
            } else {
                match shape.resolve(key, value)? {
                    Entry::Row(row) => batch.rows.push(row),
                    Entry::Fetch(primary) => {
                        fetch.push((primary, batch.rows.len()));
                        batch.rows.push(Vec::new());
                    }
                }
            }
            batch.note_key(key, keep, long.as_ref())?;
            shape.distinct_step(key, read.distinct_cols, read.reverse)
        },
    )?;

    // Read the rows in the order of the primary tree, so that neighbours share a leaf.
    let by_leaf = fetch.len() >= 16;
    if by_leaf {
        fetch.sort_unstable();
    }
    let mut leaf_hint = None;
    let mut left_out = false;
    for (primary, at) in fetch {
        // A row has at least one column: an empty one stands for a row that failed the test.
        let decode = |bytes: &[u8]| {
            if read.test.is_none_or(|test| test(bytes, columns)) {
                decode_row_projected(bytes, columns, read.needed_mask, None)
            } else {
                Ok(Some(Vec::new()))
            }
        };
        let row = if by_leaf {
            BTree::get_with_leaf_hint(pager, entry.root_page_id, &primary, &mut leaf_hint, decode)?
        } else {
            BTree::get_with(pager, entry.root_page_id, &primary, decode)?
        };
        batch.rows[at] = row.flatten().ok_or_else(|| StorageError::CorruptPage {
            page_id: entry.root_page_id,
            reason: format!(
                "index of '{}' points to a missing primary row",
                entry.schema.name
            ),
        })?;
        left_out |= batch.rows[at].is_empty();
    }
    if left_out {
        let mut kept = batch.rows.iter().map(|row| !row.is_empty());
        batch.keys.retain(|_| kept.next().unwrap_or(true));
        batch.rows.retain(|row| !row.is_empty());
    }
    Ok(batch)
}

impl PersistentStore {
    /// Reads rows of `table_name` in index order, as the transaction of `overlay` sees them.
    pub(crate) fn read_index_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        read: &IndexRead<'_>,
    ) -> Result<IndexBatch, StorageError> {
        let missing = || StorageError::CorruptPage {
            page_id: 0,
            reason: format!("missing catalog entry for table '{table_name}'"),
        };
        match overlay {
            Some(ov) => {
                let entry = ov.staged_entries.get(table_name).ok_or_else(missing)?;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                read_pages(&mut reader, entry, read)
            }
            None => {
                let entry = self.entries.get(table_name).ok_or_else(missing)?;
                read_pages(&mut self.pager, entry, read)
            }
        }
    }

    /// Number of rows in the primary tree, counted by leaf.
    pub(crate) fn primary_entries_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<u64, StorageError> {
        let Some(root) = self
            .get_entry_in_tx(overlay, table_name)
            .map(|e| e.root_page_id)
        else {
            return Ok(0);
        };
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::count_range(&mut reader, root, None, true, None, true)
            }
            None => BTree::count_range(&mut self.pager, root, None, true, None, true),
        }
    }
}

/// The entries of `tree` within the bounds, in scan order.
fn entries_between<'t, V>(
    tree: &'t BTreeMap<Vec<u8>, V>,
    lower: &Bound<Vec<u8>>,
    upper: &Bound<Vec<u8>>,
    reverse: bool,
) -> impl Iterator<Item = (&'t Vec<u8>, &'t V)> {
    // `BTreeMap::range` panics on a range that ends before it starts.
    let empty = match (lower, upper) {
        (Bound::Included(l), Bound::Included(u)) => l > u,
        (Bound::Included(l) | Bound::Excluded(l), Bound::Included(u) | Bound::Excluded(u)) => {
            l >= u
        }
        _ => false,
    };
    let range: Option<btree_map::Range<'t, Vec<u8>, V>> =
        (!empty).then(|| tree.range((lower.clone(), upper.clone())));
    let mut range = range.into_iter().flatten();
    std::iter::from_fn(move || {
        if reverse {
            range.next_back()
        } else {
            range.next()
        }
    })
}

/// Walks an in-memory tree as [`BTree::scan_ordered`] walks a tree of pages. Returns the number
/// of entries skipped.
fn walk_memory<V>(
    tree: &BTreeMap<Vec<u8>, V>,
    read: &IndexRead<'_>,
    mut visit: impl FnMut(&[u8], &V) -> Result<ScanStep, StorageError>,
) -> Result<u64, StorageError> {
    let bound = |key: Option<&[u8]>, inclusive: bool| match key {
        None => Bound::Unbounded,
        Some(key) if inclusive => Bound::Included(key.to_vec()),
        Some(key) => Bound::Excluded(key.to_vec()),
    };
    let mut lower = bound(read.bounds.lower, read.bounds.lower_inclusive);
    let mut upper = bound(read.bounds.upper, read.bounds.upper_inclusive);
    let mut skipped = 0;
    let mut left = read.limit;
    loop {
        let mut seek = None;
        for (key, value) in entries_between(tree, &lower, &upper, read.reverse) {
            if left == Some(0) {
                break;
            }
            if skipped < read.skip {
                skipped += 1;
                continue;
            }
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            match visit(key, value)? {
                ScanStep::Next => {}
                ScanStep::Stop => break,
                ScanStep::Seek(target) => {
                    seek = Some(target);
                    break;
                }
            }
        }
        match seek {
            Some(target) if read.reverse => upper = Bound::Excluded(target),
            Some(target) => lower = Bound::Included(target),
            None => return Ok(skipped),
        }
    }
}

/// [`PersistentStore::read_index_in_tx`] for an in-memory table.
pub(crate) fn read_index_in_memory(
    table: &Table,
    read: &IndexRead<'_>,
) -> Result<IndexBatch, StorageError> {
    let shape = KeyShape {
        schema: &table.schema,
        layout_mode: table.layout_mode,
        index: read.index.map(|i| &table.schema.indexes[i]),
        covering: read.covering,
    };
    let fetch = |primary: &[u8]| {
        table
            .rows
            .get(primary)
            .cloned()
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "index of '{}' points to a missing primary row",
                    table.schema.name
                ),
            })
    };
    let long = LongTexts::of(shape.schema, shape.layout_mode, shape.index);
    let mut batch = IndexBatch::default();
    let take = |batch: &mut IndexBatch, key: &[u8], row: Vec<Value>| {
        batch.rows.push(row);
        batch.note_key(key, read.keep_keys, long.as_ref())?;
        shape.distinct_step(key, read.distinct_cols, read.reverse)
    };
    let take_entry = |batch: &mut IndexBatch, key: &[u8], map_value: &[u8]| {
        let row = match shape.resolve(key, map_value)? {
            Entry::Row(row) => row,
            Entry::Fetch(primary) => fetch(&primary)?,
        };
        take(batch, key, row)
    };
    batch.skipped = match (read.index, &table.pk_map) {
        (Some(i), _) => {
            // Only plain indexes are read in order, and those are B-trees.
            let Some(tree) = table.secondary_indexes[i].as_btree() else {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: "ordered read of an index that is not a B-tree".to_owned(),
                });
            };
            walk_memory(tree, read, |key, ()| take_entry(&mut batch, key, &[]))?
        }
        (None, Some(pk_map)) => {
            walk_memory(pk_map, read, |key, rid| take_entry(&mut batch, key, rid))?
        }
        (None, None) => walk_memory(&table.rows, read, |key, row| {
            take(&mut batch, key, row.clone())
        })?,
    };
    Ok(batch)
}
