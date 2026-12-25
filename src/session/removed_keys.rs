//! Entries of unique indexes that an open transaction has taken away.
//!
//! Until it ends nobody can tell whether their values are free. A write of such a value waits,
//! because it locks the entry before it looks for a duplicate, and the transaction that took the
//! entry away has it locked.

use super::*;

/// A statement that takes away more entries than this keeps no locks on the others. Whoever
/// writes one of those values gets a duplicate key error at once, as if the statement had not run.
const MAX_ENTRIES: usize = 100_000;

/// Rows looked up at a time with the catalog locked.
const BATCH: usize = 256;

/// A table with unique indexes besides its primary key.
#[derive(Debug)]
pub(super) struct UniqueTable {
    storage_key: String,
    schema: TableSchema,
}

/// Locks the entries of the rows that the open transaction `tx` has changed or removed since
/// `mark`, or since it began. Never waits: who has an entry locked is about to look at the row.
pub(super) fn lock_removed_entries(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    mark: Option<usize>,
) -> Result<(), SqlError> {
    let table_ids: Vec<u32> = tx.write_buf.tables().keys().copied().collect();
    let mut room = MAX_ENTRIES;
    for table_id in table_ids {
        let Some(table) = unique_table(tx, sc, table_id) else {
            continue;
        };
        let changed = tx.write_buf.first_changes(table_id, mark);
        for keys in changed.chunks(BATCH) {
            for entry in removed_entries(tx, sc, table_id, &table, keys)? {
                if room == 0 {
                    return Ok(());
                }
                room -= 1;
                try_acquire_tx_lock_mode(tx, sc, entry, LockMode::Exclusive)?;
            }
        }
    }
    Ok(())
}

/// The table, if it has unique indexes besides its primary key. Its definition stays as it is
/// while the transaction is open.
fn unique_table(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
) -> Option<Arc<UniqueTable>> {
    if let Some(known) = tx.unique_tables.get(&table_id) {
        return known.clone();
    }
    let has_unique = |schema: &TableSchema| schema.indexes.iter().any(|index| index.unique);
    let cat = sc.lock();
    let found = match cat.persistent_store() {
        Some(store) => (store.table_names())
            .filter_map(|name| Some((name, store.get_latest_entry(name)?)))
            .find(|(_, entry)| entry.table_id == table_id)
            .map(|(name, entry)| (name, entry.schema.as_ref())),
        None => (cat.in_memory_tables().into_iter().flatten())
            .find(|(_, table)| table.table_id == table_id)
            .map(|(name, table)| (name.as_str(), &table.schema)),
    };
    let table = found
        .filter(|(_, schema)| has_unique(schema))
        .map(|(name, schema)| {
            Arc::new(UniqueTable {
                storage_key: name.to_owned(),
                schema: schema.clone(),
            })
        });
    tx.unique_tables.insert(table_id, table.clone());
    table
}

/// The unique index entries that the committed rows `keys` have and the changed ones have not.
fn removed_entries(
    tx: &ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    table: &UniqueTable,
    keys: &[Vec<u8>],
) -> Result<Vec<LockKey>, SqlError> {
    let UniqueTable {
        storage_key,
        schema,
    } = table;
    let mut entries = Vec::new();
    let mut cat = None;
    for key in keys {
        let (new, replaced) = match tx.write_buf.get_mutation(table_id, key) {
            Some(RowMutation::Upsert { row, replaces, .. }) => (Some(row), replaces.as_ref()),
            Some(RowMutation::Delete) => (None, None),
            None => continue,
        };
        let found;
        let old = match replaced {
            Some(row) => row,
            None => {
                let cat = cat.get_or_insert_with(|| sc.lock());
                match get_latest_row_by_canonical_key(cat, storage_key, schema, key)? {
                    Some(row) => {
                        found = row;
                        &found
                    }
                    None => continue,
                }
            }
        };
        for (index_id, index) in schema.indexes.iter().enumerate() {
            if !index.unique {
                continue;
            }
            let prefix = |row| encode_index_prefix_for_def(schema, index, row);
            let (before, is_null) = prefix(old).map_err(SqlError::from)?;
            if is_null {
                continue;
            }
            if let Some(new) = new {
                let (after, _) = prefix(new).map_err(SqlError::from)?;
                if before == after {
                    continue;
                }
            }
            entries.push(LockKey::UniqueKey {
                table_id,
                index_id: index_id as u32,
                key: before.into(),
            });
        }
    }
    Ok(entries)
}
