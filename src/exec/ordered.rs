//! `ORDER BY`, `OFFSET`, `MIN`, `MAX` and `DISTINCT` answered from an index, reading only the
//! entries the result needs.

use std::collections::VecDeque;

use super::*;
use crate::storage::btree::ScanBounds;
use crate::storage::ordered::{IndexBatch, IndexRead, read_index_in_memory};

/// A key bound and whether the key itself belongs to the range.
type Bound = Option<(Vec<u8>, bool)>;

/// What to read, in primary key order (`index: None`) or in the order of a secondary index.
struct CursorSpec {
    table: String,
    index: Option<usize>,
    lower: Bound,
    upper: Bound,
    reverse: bool,
    covering: bool,
    needed_mask: Option<u64>,
    /// `Some(n)`: one row per distinct value of the first `n` key columns.
    distinct_cols: Option<usize>,
    /// Rows to pass over first.
    skip: u64,
}

/// A read of one table in index order, in the statement's own view of the table: committed rows,
/// overlaid with the versions its snapshot sees and with its own uncommitted writes.
struct IndexCursor {
    spec: CursorSpec,
    /// Every entry of the range has been read from the store.
    done: bool,
    merge: Option<Box<Merge>>,
}

struct Merge {
    schema: TableSchema,
    /// Canonical keys of the rows whose committed version the statement must not see.
    hidden: HashSet<Vec<u8>>,
    /// The rows it sees instead, with their index keys, in scan order.
    added: VecDeque<(Vec<u8>, Vec<Value>)>,
    /// Committed rows read ahead.
    committed: VecDeque<(Vec<u8>, Vec<Value>)>,
}

impl QueryStore<'_> {
    fn read_index(&mut self, table: &str, read: &IndexRead<'_>) -> Result<IndexBatch, SqlError> {
        match self {
            Self::Persistent { store, overlay, .. } => store
                .read_index_in_tx(*overlay, table, read)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let table = tables
                    .get(table)
                    .ok_or_else(|| SqlError::unknown_table(table, None))?;
                read_index_in_memory(table, read).map_err(SqlError::from)
            }
        }
    }

    /// Number of rows of `table`, cheaply enough to bound how much of an index is worth reading.
    fn primary_entries(&mut self, table: &str) -> Result<u64, SqlError> {
        match self {
            Self::Persistent { store, overlay, .. } => store
                .primary_entries_in_tx(*overlay, table)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                Ok(tables.get(table).map_or(0, |t| t.rows.len() as u64))
            }
        }
    }
}

impl IndexCursor {
    /// `None` when the statement's view of the table cannot be read in index order.
    fn open(store: &mut QueryStore<'_>, mut spec: CursorSpec) -> Result<Option<Self>, SqlError> {
        let changes = store.snapshot_change_flags(&spec.table)?;
        let Some((table_id, has_local, has_history, snap)) =
            changes.filter(|&(_, local, history, _)| local || history)
        else {
            return Ok(Some(Self {
                spec,
                done: false,
                merge: None,
            }));
        };
        // Skipping from one value to the next cannot tell whether the row behind an entry is
        // visible, and the committed rows are only read without a transaction's staged pages.
        if spec.distinct_cols.is_some()
            || matches!(
                store,
                QueryStore::Persistent {
                    overlay: Some(_),
                    ..
                }
            )
        {
            return Ok(None);
        }
        let Some((_, schema, layout_mode, _)) = store.snapshot_table_meta(&spec.table)? else {
            return Ok(None);
        };

        // The canonical key of a committed row is computed from the row.
        if let Some(mask) = spec.needed_mask.as_mut() {
            for &col in schema.pk_cols() {
                *mask |= 1 << col;
            }
        }
        if layout_mode == TableLayoutMode::RowId && schema.has_pk() && spec.index.is_some() {
            spec.covering = false;
        }

        let local = snap.write_buf.filter(|_| has_local);
        let mut hidden = HashSet::new();
        let mut rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        if has_history {
            for (ck, row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                if local.is_some_and(|wb| wb.get_mutation(table_id, &ck).is_some()) {
                    continue;
                }
                hidden.insert(ck.clone());
                rows.extend(row.map(|row| (ck, row)));
            }
        }
        for (ck, mutation) in local
            .and_then(|wb| wb.table_mutations(table_id))
            .into_iter()
            .flatten()
        {
            hidden.insert(ck.clone());
            if let RowMutation::Upsert { row, .. } = mutation {
                rows.push((ck.clone(), row.clone()));
            }
        }

        let mut added = Vec::with_capacity(rows.len());
        for (ck, row) in rows {
            let key = match spec.index {
                Some(i) => {
                    // A RowID is not part of the canonical key of a table with a primary key. It
                    // only orders rows with equal index values, so any stand-in will do.
                    let row_id = (layout_mode == TableLayoutMode::RowId).then(|| {
                        <[u8; 8]>::try_from(ck.as_slice())
                            .ok()
                            .filter(|_| !schema.has_pk())
                            .map_or(u64::MAX, u64::from_be_bytes)
                    });
                    let cols = &schema.indexes[i].columns;
                    build_secondary_index_key(layout_mode, &schema, cols, &row, row_id)
                        .map_err(SqlError::from)?
                        .0
                }
                None => match encode_raw_pk(&schema, &row).map_err(SqlError::from)? {
                    Some(pk) => pk,
                    None => ck,
                },
            };
            let lower = spec.lower.as_ref();
            let upper = spec.upper.as_ref();
            if key_in_bounds(
                &key,
                lower.map(|(k, _)| k.as_slice()),
                lower.is_some_and(|&(_, inclusive)| inclusive),
                upper.map(|(k, _)| k.as_slice()),
                upper.is_some_and(|&(_, inclusive)| inclusive),
            ) {
                added.push((key, row));
            }
        }
        added.sort_by(|a, b| a.0.cmp(&b.0));
        if spec.reverse {
            added.reverse();
        }

        Ok(Some(Self {
            spec,
            done: false,
            merge: Some(Box::new(Merge {
                schema,
                hidden,
                added: added.into(),
                committed: VecDeque::new(),
            })),
        }))
    }

    /// One read of the store from where the last one ended.
    fn read(
        &mut self,
        store: &mut QueryStore<'_>,
        limit: Option<u64>,
        skip: u64,
        keep_keys: bool,
    ) -> Result<IndexBatch, SqlError> {
        let spec = &mut self.spec;
        let lower = spec.lower.as_ref();
        let upper = spec.upper.as_ref();
        let batch = store.read_index(
            &spec.table,
            &IndexRead {
                index: spec.index,
                bounds: ScanBounds {
                    lower: lower.map(|(k, _)| k.as_slice()),
                    lower_inclusive: lower.is_some_and(|&(_, inclusive)| inclusive),
                    upper: upper.map(|(k, _)| k.as_slice()),
                    upper_inclusive: upper.is_some_and(|&(_, inclusive)| inclusive),
                },
                reverse: spec.reverse,
                skip,
                limit,
                covering: spec.covering,
                needed_mask: spec.needed_mask,
                distinct_cols: spec.distinct_cols,
                keep_keys,
            },
        )?;
        // A read of distinct values is not resumed: the next one would repeat the last value.
        self.done = spec.distinct_cols.is_some()
            || limit.is_none_or(|limit| (batch.rows.len() as u64) < limit);
        if let Some(last) = &batch.last_key {
            let after = Some((last.clone(), false));
            if spec.reverse {
                spec.upper = after;
            } else {
                spec.lower = after;
            }
        }
        Ok(batch)
    }

    /// The next rows in index order: at most `want` of them, or all of them for `None`. Fewer
    /// than `want` means the range is used up.
    fn next_rows(
        &mut self,
        store: &mut QueryStore<'_>,
        want: Option<u64>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        if self.merge.is_none() {
            if self.done {
                return Ok(Vec::new());
            }
            let skip = std::mem::take(&mut self.spec.skip);
            return Ok(self.read(store, want, skip, false)?.rows);
        }

        let want = want.unwrap_or(u64::MAX);
        let mut out = Vec::new();
        while (out.len() as u64) < want {
            if !self.done && self.merge.as_ref().is_some_and(|m| m.committed.is_empty()) {
                let batch = self.read(store, Some(want.clamp(64, 1024)), 0, true)?;
                let merge = self.merge.as_mut().expect("merged read");
                for (key, row) in batch.keys.into_iter().zip(batch.rows) {
                    // Without a primary key a row is known by its RowID, the end of every key.
                    let ck = match encode_raw_pk(&merge.schema, &row).map_err(SqlError::from)? {
                        Some(pk) => pk,
                        None => key[key.len().saturating_sub(8)..].to_vec(),
                    };
                    if !merge.hidden.contains(&ck) {
                        merge.committed.push_back((key, row));
                    }
                }
                continue;
            }
            let reverse = self.spec.reverse;
            let merge = self.merge.as_mut().expect("merged read");
            let from_added = match (merge.committed.front(), merge.added.front()) {
                (Some(committed), Some(added)) => {
                    if reverse {
                        added.0 > committed.0
                    } else {
                        added.0 < committed.0
                    }
                }
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => break,
            };
            let queue = if from_added {
                &mut merge.added
            } else {
                &mut merge.committed
            };
            let (_, row) = queue.pop_front().expect("a front row");
            if self.spec.skip > 0 {
                self.spec.skip -= 1;
            } else {
                out.push(row);
            }
        }
        Ok(out)
    }
}
