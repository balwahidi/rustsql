//! The locks of a change of a row, see "Writes" in docs/LOCKING.md. The lock manager is asked for
//! them before the change is buffered. Also here is what a duplicate and an undone statement leave
//! locked.

use std::ops::Bound;

use super::new_rows::{ConcurrentNewRows, NewRowChecks, Probe};
use super::*;
use crate::storage::btree::ScanBounds;
use crate::storage::lock_mgr::{
    Gap, Key, LockIndex, LockWait, NewRow as NewRowKey, RowWrite, Taken, WriteStage, prefix_end,
};

/// The entries of one prefix that are looked through for the neighbour of one of them, where the
/// index does not keep them in the order of their canonical keys.
const MAX_GROUP: usize = 256;

/// What the writes of rows have to know about their table.
#[derive(Clone, Copy)]
pub(super) struct WriteTable<'a> {
    pub table_id: u32,
    pub storage_key: &'a str,
    pub schema: &'a TableSchema,
    pub layout_mode: TableLayoutMode,
}

/// A table by its number, for changes that reach it from another one.
pub(super) struct FoundTable {
    table_id: u32,
    storage_key: String,
    schema: Arc<TableSchema>,
    layout_mode: TableLayoutMode,
}

impl FoundTable {
    pub(super) fn get(cat: &Catalog, table_id: u32) -> Option<Self> {
        let found = match cat.persistent_store() {
            Some(store) => (store.table_names())
                .filter_map(|name| Some((name, store.get_latest_entry(name)?)))
                .find(|(_, entry)| entry.table_id == table_id)
                .map(|(name, entry)| (name, Arc::clone(&entry.schema), entry.layout_mode)),
            None => (cat.in_memory_tables().into_iter().flatten())
                .find(|(_, table)| table.table_id == table_id)
                .map(|(name, table)| {
                    let layout = crate::storage::select_layout_mode(&table.schema);
                    (name.as_str(), Arc::new(table.schema.clone()), layout)
                }),
        };
        found.map(|(name, schema, layout_mode)| Self {
            table_id,
            storage_key: name.to_owned(),
            schema,
            layout_mode,
        })
    }

    pub(super) fn table(&self) -> WriteTable<'_> {
        WriteTable {
            table_id: self.table_id,
            storage_key: &self.storage_key,
            schema: &self.schema,
            layout_mode: self.layout_mode,
        }
    }
}

/// What the lock manager calls the row that the write buffer keys with `key`. That is its canonical
/// key, but a new row of a table without a primary key gets one that only this transaction has.
pub(super) fn lock_key_of(tx_id: u64, key: &[u8]) -> Key {
    match synthetic_heap_seq(key) {
        Some(seq) => {
            let tag = &key[..key.len() - 8];
            [tag, &tx_id.to_be_bytes(), &seq.to_be_bytes()]
                .concat()
                .into()
        }
        None => key.into(),
    }
}

/// The key in the write buffer of `key`, which [`lock_key_of`] has made.
fn buffer_key_of(key: &[u8]) -> Cow<'_, [u8]> {
    if let Some(at) = key.len().checked_sub(16)
        && at > 0
    {
        let own = [&key[..at], &key[at + 8..]].concat();
        if is_synthetic_heap_key(&own) {
            return Cow::Owned(own);
        }
    }
    Cow::Borrowed(key)
}

/// The row write that takes a row from `old` to `new`, each with its key in the write buffer. Only
/// the indexes in which the entry of the row changes have a part in it.
pub(super) fn row_write(
    table: &WriteTable<'_>,
    tx_id: u64,
    old: Option<(&[u8], &[Value])>,
    new: Option<(&[u8], &[Value])>,
) -> Result<RowWrite, SqlError> {
    let schema = table.schema;
    let old = old.map(|(key, row)| (lock_key_of(tx_id, key), row));
    let new = new.map(|(key, row)| (lock_key_of(tx_id, key), row));
    let moved = match (&old, &new) {
        (Some((from, _)), Some((to, _))) => from != to,
        _ => true,
    };
    let mut write = RowWrite {
        table_id: table.table_id,
        old_row: old.as_ref().map(|(key, _)| key.clone()),
        new_row: (new.as_ref().filter(|_| moved)).map(|(key, _)| NewRowKey {
            key: key.clone(),
            implicit: !schema.has_pk(),
        }),
        ..RowWrite::default()
    };
    for (position, index) in schema.indexes.iter().enumerate() {
        if index.is_fulltext() {
            continue;
        }
        if !moved
            && let (Some((_, old)), Some((_, new))) = (&old, &new)
            && update_keeps_index_entry(table.layout_mode, schema, index, old, new)
        {
            continue;
        }
        let columns = |row| encode_index_prefix_for_def(schema, index, row);
        let before = match &old {
            Some((_, row)) => Some(columns(row).map_err(SqlError::from)?),
            None => None,
        };
        let after = match &new {
            Some((_, row)) => Some(columns(row).map_err(SqlError::from)?),
            None => None,
        };
        if !moved && before == after {
            continue;
        }
        let id = position as u32;
        let is_new_value = before.as_ref().map(|(value, _)| value)
            != after.as_ref().map(|(value, _)| value)
            || moved;
        if let (Some((mut name, _)), Some((key, _))) = (before, &old) {
            name.extend_from_slice(key);
            write.removed.push((id, name.into()));
        }
        if let (Some((mut name, has_null)), Some((key, _))) = (after, &new) {
            if index.unique && !has_null && is_new_value {
                write.unique.push((id, name.as_slice().into()));
            }
            name.extend_from_slice(key);
            write.added.push((id, name.into()));
        }
    }
    Ok(write)
}

/// A key that a statement has added to an index.
#[derive(Debug)]
pub(super) struct AddedKey {
    table_id: u32,
    index: LockIndex,
    /// The entry, or the canonical key.
    name: Key,
    /// The length of the columns in the entry.
    columns: usize,
}

impl AddedKey {
    fn of(write: &RowWrite) -> impl Iterator<Item = Self> + '_ {
        let table_id = write.table_id;
        // All entries that a row gets end with its canonical key.
        let row = (write.new_row.as_ref().map(|new| &new.key)).or(write.old_row.as_ref());
        let row_len = row.map_or(0, |key| key.len());
        let new_row = write.new_row.iter().map(move |new| Self {
            table_id,
            index: LockIndex::Clustered,
            name: new.key.clone(),
            columns: 0,
        });
        new_row.chain(write.added.iter().map(move |(index, name)| Self {
            table_id,
            index: LockIndex::Secondary(*index),
            name: name.clone(),
            columns: name.len().saturating_sub(row_len),
        }))
    }
}

/// Where the writes of a statement, or those after a savepoint, begin.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct StmtMark {
    stmt: u32,
    added: usize,
}

impl ConcurrentTx {
    /// Gives what is written from here on a number of its own.
    pub(super) fn mark(&mut self) -> StmtMark {
        self.stmt += 1;
        StmtMark {
            stmt: self.stmt,
            added: self.added.len(),
        }
    }

    pub(super) fn begin_statement(&mut self) -> StmtMark {
        self.write_buf.begin_statement();
        self.mark()
    }

    pub(super) fn commit_statement(&mut self, mark: StmtMark) {
        self.write_buf.commit_statement();
        // Without a savepoint nothing can undo it any more.
        if !self.write_buf.has_savepoints() {
            self.added.truncate(mark.added);
        }
    }

    pub(super) fn rollback_statement(&mut self, sc: &SharedCatalog, mark: StmtMark) {
        self.write_buf.rollback_statement();
        self.undo_locks(sc, mark);
    }

    /// Takes back the locks of what was written from `mark` on, which is undone already, as InnoDB
    /// does: the rows stay locked, and the gaps around the keys that were added.
    pub(super) fn undo_locks(&mut self, sc: &SharedCatalog, mark: StmtMark) {
        let added = self.added.split_off(mark.added.min(self.added.len()));
        let gaps = gaps_around(self, sc, added);
        sc.lock_mgr().undo_statement(self.tx_id, mark.stmt, &gaps);
    }

    /// Notes the commit that `key` was last given up by, which is to be seen from here on.
    fn see(&mut self, sc: &SharedCatalog, key: &LockKey) {
        let commit = sc.lock_mgr().released_by_commit(key);
        self.seen_commit = self.seen_commit.max(commit);
    }

    fn see_write(&mut self, sc: &SharedCatalog, write: &RowWrite) {
        let table_id = write.table_id;
        let rows = (write.new_row.iter().map(|new| &new.key)).chain(&write.old_row);
        for key in rows {
            let key = key.clone();
            self.see(sc, &LockKey::PrimaryRow { table_id, key });
        }
        for (index_id, key) in &write.unique {
            let (index_id, key) = (*index_id, key.clone());
            self.see(
                sc,
                &LockKey::UniqueKey {
                    table_id,
                    index_id,
                    key,
                },
            );
        }
        for (index_id, key) in write.added.iter().chain(&write.removed) {
            let (index_id, key) = (*index_id, key.clone());
            self.see(
                sc,
                &LockKey::Entry {
                    table_id,
                    index_id,
                    key,
                },
            );
        }
    }
}

/// Whether what an undone statement has added leaves its gaps locked. In autocommit it leaves
/// nothing locked.
fn keeps_gaps(tx: &ConcurrentTx, level: IsolationLevel) -> bool {
    !tx.is_autocommit && level == IsolationLevel::RepeatableRead
}

/// The gaps around keys that are not there any more. A key whose neighbours cannot be read is left
/// out.
fn gaps_around(tx: &ConcurrentTx, sc: &SharedCatalog, mut keys: Vec<AddedKey>) -> Vec<Gap> {
    if keys.is_empty() {
        return Vec::new();
    }
    keys.sort_by(|a, b| (a.table_id, a.index, &a.name).cmp(&(b.table_id, b.index, &b.name)));
    keys.dedup_by(|a, b| a.table_id == b.table_id && a.index == b.index && a.name == b.name);
    let mut view = sc.open_read_view();
    let mut found: Option<FoundTable> = None;
    let mut gaps: Vec<Gap> = Vec::with_capacity(keys.len());
    for key in keys {
        // Keys that are next to each other have the same neighbours.
        if let Some(last) = gaps.last()
            && last.table_id == key.table_id
            && last.index == key.index
            && match &last.to {
                Bound::Excluded(to) => key.name < *to,
                _ => true,
            }
        {
            let gap = Gap {
                around: key.name,
                ..last.clone()
            };
            gaps.push(gap);
            continue;
        }
        if found.as_ref().is_none_or(|t| t.table_id != key.table_id) {
            found = FoundTable::get(&view, key.table_id);
        }
        let Some(table) = &found else { continue };
        let read = neighbours(
            &mut view,
            &tx.write_buf,
            tx.tx_id,
            &table.table(),
            key.index,
            &key.name,
            key.columns,
        );
        let Ok((from, to)) = read else { continue };
        gaps.push(Gap {
            table_id: key.table_id,
            index: key.index,
            from,
            to,
            around: key.name,
        });
    }
    gaps
}

/// The keys next to a place in an index: the greatest below it and the smallest above it that
/// exist, committed or written by the transaction, as exclusive bounds. `at` is an entry, the
/// columns of the key first and `columns` long, or a canonical key with `columns` 0. A side without
/// a key is unbounded.
///
/// Where the index does not keep equal values in the order of their canonical keys, and there are
/// more than [`MAX_GROUP`] of them, a bound may lie beyond the nearest key.
pub(super) fn neighbours(
    cat: &mut Catalog,
    write_buf: &TxWriteBuffer,
    tx_id: u64,
    table: &WriteTable<'_>,
    index: LockIndex,
    at: &[u8],
    columns: usize,
) -> Result<(Bound<Key>, Bound<Key>), SqlError> {
    let mut side = |above: bool| -> Result<Bound<Key>, SqlError> {
        let committed = committed_neighbour(cat, table, index, at, columns, above)?;
        let position = match index {
            LockIndex::Clustered => None,
            LockIndex::Secondary(position) => Some(position as usize),
        };
        let (prefix, row) = at.split_at(columns);
        let own = write_buf
            .neighbour(
                table.table_id,
                position,
                table.schema,
                prefix,
                &buffer_key_of(row),
                above,
            )
            .map_err(SqlError::from)?
            .map(|(row, mut name)| {
                name.extend_from_slice(&lock_key_of(tx_id, &row));
                name
            });
        let nearest = match (committed, own) {
            (Some(a), Some(b)) => Some(if (a < b) == above { a } else { b }),
            (a, b) => a.or(b),
        };
        Ok(nearest.map_or(Bound::Unbounded, |key| Bound::Excluded(key.into())))
    };
    Ok((side(false)?, side(true)?))
}

/// The bounds of the keys above `key`, or below it.
fn beyond(key: &[u8], inclusive: bool, above: bool) -> ScanBounds<'_> {
    let (lower, upper) = match above {
        true => (Some(key), None),
        false => (None, Some(key)),
    };
    ScanBounds {
        lower,
        lower_inclusive: above && inclusive,
        upper,
        upper_inclusive: !above && inclusive,
    }
}

fn committed_neighbour(
    cat: &mut Catalog,
    table: &WriteTable<'_>,
    index: LockIndex,
    at: &[u8],
    columns: usize,
    above: bool,
) -> Result<Option<Vec<u8>>, SqlError> {
    let schema = table.schema;
    let position = match index {
        LockIndex::Clustered => None,
        LockIndex::Secondary(position) => Some(position as usize),
    };
    let is_beyond = |name: &[u8]| if above { name > at } else { name < at };
    let nearer = |a: &Vec<u8>, b: &Vec<u8>| if above { a.cmp(b) } else { b.cmp(a) };
    let Some(store) = cat.persistent_store_mut() else {
        let Some(rows) = cat
            .in_memory_tables()
            .and_then(|t| t.get(table.storage_key))
        else {
            return Ok(None);
        };
        let mut names = Vec::new();
        for (key, row) in rows.scan_all_keyed() {
            let key = encode_raw_pk(schema, &row)
                .map_err(SqlError::from)?
                .unwrap_or(key);
            let name = match position {
                Some(position) => {
                    let index = &schema.indexes[position];
                    let (mut name, _) =
                        encode_index_prefix_for_def(schema, index, &row).map_err(SqlError::from)?;
                    name.extend_from_slice(&key);
                    name
                }
                None => key,
            };
            names.push(name);
        }
        return Ok((names.into_iter())
            .filter(|name| is_beyond(name))
            .min_by(nearer));
    };

    let mut read = |bounds: ScanBounds<'_>, limit: usize| {
        store
            .committed_names(table.storage_key, position, bounds, !above, limit)
            .map_err(SqlError::from)
    };
    // Whether the entries are stored in the order of their names.
    let is_ordered =
        position.is_none() || table.layout_mode != TableLayoutMode::RowId || !schema.has_pk();
    let found = if is_ordered {
        // The place itself may be there.
        read(beyond(at, position.is_some() && above, above), 2)?
    } else {
        let prefix = &at[..columns];
        let end = prefix_end(prefix);
        let group = ScanBounds {
            lower: Some(prefix),
            lower_inclusive: true,
            upper: end.as_deref(),
            upper_inclusive: false,
        };
        let mut found = read(group, MAX_GROUP)?;
        let next = match above {
            true => end.as_deref().map(|end| beyond(end, true, true)),
            false => Some(beyond(prefix, false, false)),
        };
        if let Some(next) = next {
            found.extend(read(next, 1)?);
        }
        found
    };
    Ok((found.into_iter().map(|(name, _)| name))
        .filter(|name| is_beyond(name))
        .min_by(nearer))
}

/// A row that a new or changed row has met with a key in common.
pub(super) struct Met<'a> {
    /// The key: a position in `TableSchema::indexes`, or `None` for the primary key.
    pub key: Option<usize>,
    /// The key of the row in the write buffer.
    pub row: &'a [u8],
}

/// What the write of one row locks. All its waits share a deadline, and nothing that a write has
/// added is held while it waits.
pub(super) struct RowLocks<'c> {
    taken: Taken,
    wait: LockWait<'c>,
    timeout: Duration,
    cancel: Option<&'c AtomicBool>,
    level: IsolationLevel,
    /// How many keys the transaction had added before this row.
    logged: Option<usize>,
}

impl<'c> RowLocks<'c> {
    pub(super) fn new(ctx: &EvalCtx<'c>) -> Self {
        let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
        Self::with(timeout, ctx.cancel_flag, ctx.config.isolation_level)
    }

    pub(super) fn with(
        timeout: Duration,
        cancel: Option<&'c AtomicBool>,
        level: IsolationLevel,
    ) -> Self {
        Self {
            taken: Taken::default(),
            wait: LockWait::new(timeout, cancel),
            timeout,
            cancel,
            level,
            logged: None,
        }
    }

    fn timed<T>(
        &mut self,
        tx: &mut ConcurrentTx,
        request: impl FnOnce(&mut Taken, &mut LockWait<'c>) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        let before = self.wait.waited_us;
        self.wait.waited = false;
        let result = request(&mut self.taken, &mut self.wait);
        tx.lock_wait_us = tx.lock_wait_us.saturating_add(self.wait.waited_us - before);
        result
    }

    /// Takes the locks of `write`, and tells whether it had to wait. Then what was looked at before
    /// is to be looked at again.
    pub(super) fn write(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        write: &RowWrite,
        stage: WriteStage,
    ) -> Result<bool, SqlError> {
        read_locks::lock_table_for_write(tx, sc, write.table_id, self.timeout, self.cancel)?;
        let owner = lock_owner(tx);
        self.timed(tx, |taken, wait| {
            sc.lock_mgr().write_row(owner, write, stage, taken, wait)
        })?;
        tx.see_write(sc, write);
        if stage == WriteStage::All && keeps_gaps(tx, self.level) {
            self.logged.get_or_insert(tx.added.len());
            tx.added.extend(AddedKey::of(write));
        }
        Ok(self.wait.waited)
    }

    /// Locks one key, and tells whether it had to wait.
    fn lock(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        key: LockKey,
        mode: LockMode,
    ) -> Result<bool, SqlError> {
        let owner = lock_owner(tx);
        self.timed(tx, |_, wait| {
            sc.lock_mgr().lock_key(owner, key.clone(), mode, wait)
        })?;
        tx.see(sc, &key);
        Ok(self.wait.waited)
    }

    /// Gives up what the writes of this row have added, before a wait for something else or because
    /// the row is not written.
    pub(super) fn give_back(&mut self, tx: &mut ConcurrentTx, sc: &SharedCatalog) {
        sc.lock_mgr().give_back(tx.tx_id, &mut self.taken);
        if let Some(added) = self.logged.take() {
            tx.added.truncate(added);
        }
    }

    /// Locks what a duplicate has met, after [`Self::give_back`]: the row for the primary key, and
    /// `(previous entry, entry]` for another one. `REPLACE` and `ON DUPLICATE KEY UPDATE` take it
    /// exclusively, and the row as well. Returns whether it waited: then the duplicate is to be
    /// looked for again.
    pub(super) fn met(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        table: &WriteTable<'_>,
        met: &Met<'_>,
        mode: LockMode,
    ) -> Result<bool, SqlError> {
        let table_id = table.table_id;
        read_locks::lock_table_for_write(tx, sc, table_id, self.timeout, self.cancel)?;
        let row = lock_key_of(tx.tx_id, met.row);
        let row_key = LockKey::PrimaryRow {
            table_id,
            key: row.clone(),
        };
        let schema = table.schema;
        // The unique key that stands in for a primary key is where InnoDB keeps the rows.
        let entry_of = (met.key)
            .filter(|&position| schema.has_pk() || schema.clustering_key() != Some(position));
        let Some(position) = entry_of else {
            return self.lock(tx, sc, row_key, mode);
        };
        let found = {
            let mut cat = sc.lock();
            get_latest_row_overlaid(&mut cat, tx, table_id, table.storage_key, schema, met.row)?
        };
        let Some(found) = found else {
            // Whoever has taken it away has it locked.
            return self.lock(tx, sc, row_key, mode);
        };
        let index = &schema.indexes[position];
        let (mut name, _) =
            encode_index_prefix_for_def(schema, index, &found).map_err(SqlError::from)?;
        let columns = name.len();
        name.extend_from_slice(&row);
        let name: Key = name.into();
        let entry = LockKey::Entry {
            table_id,
            index_id: position as u32,
            key: name.clone(),
        };
        let mut waited = self.lock(tx, sc, entry, mode)?;
        if mode == LockMode::Exclusive {
            waited |= self.lock(tx, sc, row_key, mode)?;
        }
        // In autocommit the lock is gone before anyone could tell the gap from none.
        if !tx.is_autocommit {
            let index = LockIndex::Secondary(position as u32);
            let mut view = sc.open_read_view();
            let buf = &tx.write_buf;
            let (from, _) = neighbours(&mut view, buf, tx.tx_id, table, index, &name, columns)?;
            let gap = Gap {
                table_id,
                index,
                from,
                to: Bound::Included(name.clone()),
                around: name,
            };
            sc.lock_mgr().gap_lock(lock_owner(tx), Some(&gap), None)?;
        }
        Ok(waited)
    }
}

/// InnoDB has put a row into the indexes that come before the one in which it finds a duplicate,
/// and keeps the gaps there under `REPEATABLE READ`. `write` is the refused one.
pub(super) fn keep_gaps_before(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema: &TableSchema,
    write: &RowWrite,
    met: Option<usize>,
    ctx: &EvalCtx<'_>,
) -> Result<(), SqlError> {
    let Some(met) = met.filter(|_| keeps_gaps(tx, ctx.config.isolation_level)) else {
        return Ok(());
    };
    // MySQL keeps unique keys before the others.
    let is_earlier = |index: LockIndex| match index {
        LockIndex::Clustered => true,
        LockIndex::Secondary(position) => {
            (position as usize) < met && schema.indexes[position as usize].unique
        }
    };
    let keys = AddedKey::of(write)
        .filter(|key| is_earlier(key.index))
        .collect();
    for gap in gaps_around(tx, sc, keys) {
        sc.lock_mgr().gap_lock(lock_owner(tx), Some(&gap), None)?;
    }
    Ok(())
}

/// Locks a change that no duplicate can refuse: a row that goes away, or one whose new keys have
/// been looked at. The row itself the statement has locked already.
pub(super) fn lock_change(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table: &WriteTable<'_>,
    old: Option<(&[u8], &[Value])>,
    new: Option<(&[u8], &[Value])>,
    ctx: &EvalCtx<'_>,
) -> Result<(), SqlError> {
    let write = row_write(table, tx.tx_id, old, new)?;
    if !changes_keys(&write) {
        return Ok(());
    }
    RowLocks::new(ctx)
        .write(tx, sc, &write, WriteStage::All)
        .map(|_| ())
}

/// Whether the write has more to lock than the row that is there already.
pub(super) fn changes_keys(write: &RowWrite) -> bool {
    write.new_row.is_some()
        || !write.unique.is_empty()
        || !write.added.is_empty()
        || !write.removed.is_empty()
}

/// A change of a locked row that is known by its key only: the table, the key and the new version,
/// or `None` if the row goes away.
pub(super) type ChangeByKey<'a> = (u32, &'a [u8], Option<&'a [Value]>);

/// [`lock_change`] for rows that a statement has reached from another table.
pub(super) fn lock_changes_by_key(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    changes: &[ChangeByKey<'_>],
    ctx: &EvalCtx<'_>,
) -> Result<(), SqlError> {
    let mut tables: Vec<FoundTable> = Vec::new();
    let mut writes = Vec::with_capacity(changes.len());
    {
        let mut cat = sc.lock();
        for &(table_id, key, new) in changes {
            let at = match tables.iter().position(|t| t.table_id == table_id) {
                Some(at) => at,
                None => {
                    let table = FoundTable::get(&cat, table_id)
                        .ok_or_else(|| SqlError::storage("the table of a row is gone"))?;
                    tables.push(table);
                    tables.len() - 1
                }
            };
            let table = tables[at].table();
            let Some(old) = get_latest_row_overlaid(
                &mut cat,
                tx,
                table_id,
                table.storage_key,
                table.schema,
                key,
            )?
            else {
                continue;
            };
            let new_key = match new {
                Some(row) if table.schema.has_pk() => Some((
                    encode_raw_pk(table.schema, row)
                        .map_err(SqlError::from)?
                        .unwrap_or_else(|| key.to_vec()),
                    row,
                )),
                Some(row) => Some((key.to_vec(), row)),
                None => None,
            };
            let write = row_write(
                &table,
                tx.tx_id,
                Some((key, &old)),
                new_key.as_ref().map(|(key, row)| (key.as_slice(), *row)),
            )?;
            if changes_keys(&write) {
                writes.push(write);
            }
        }
    }
    for write in &writes {
        RowLocks::new(ctx).write(tx, sc, write, WriteStage::All)?;
    }
    Ok(())
}

/// Whether the new keys of `write` are free. `new` is the key and new version of the row, and `old`
/// its key if it is there already.
pub(super) fn check_new_keys(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table: &WriteTable<'_>,
    write: &RowWrite,
    old: &[u8],
    new: (&[u8], &[Value]),
) -> Result<(), KeyFault> {
    let (schema, table_id) = (table.schema, table.table_id);
    let excluded: HashSet<&[u8]> = HashSet::from([old]);
    if write.new_row.is_some()
        && schema.has_pk()
        && pk_exists_in_concurrent_tx(cat, tx, table_id, table.storage_key, new.0, &excluded)?
    {
        let text = primary_key_text(schema, new.1);
        return Err(KeyFault::Duplicate {
            row: 0,
            key: None,
            error: SqlError::duplicate_primary_key(&schema.name, &text),
        });
    }
    for (position, prefix) in &write.unique {
        let position = *position as usize;
        if unique_key_exists_in_concurrent_tx(
            cat,
            tx,
            table_id,
            table.storage_key,
            schema,
            position,
            prefix,
            &excluded,
        )? {
            let index = &schema.indexes[position];
            let text = index_key_text(schema, index, new.1);
            return Err(KeyFault::Duplicate {
                row: 0,
                key: Some(position),
                error: SqlError::duplicate_key(&schema.name, &index.name, &text),
            });
        }
    }
    Ok(())
}

/// The row that has the key of `row` in the primary key, or in the index at `key`.
pub(super) fn find_met(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table: &WriteTable<'_>,
    key: Option<usize>,
    raw_pk: Option<&[u8]>,
    row: &[Value],
) -> Result<Option<Vec<u8>>, SqlError> {
    let Some(position) = key else {
        return Ok(raw_pk.map(<[u8]>::to_vec));
    };
    let schema = table.schema;
    let (prefix, _) = encode_index_prefix_for_def(schema, &schema.indexes[position], row)
        .map_err(SqlError::from)?;
    find_unique_owner_in_concurrent_tx(
        cat,
        tx,
        table.table_id,
        table.storage_key,
        schema,
        position,
        &prefix,
        &HashSet::new(),
    )
}

/// The table that a statement inserts into.
pub(super) struct InsertTarget<'a, 'c> {
    pub table: WriteTable<'a>,
    pub db: &'a str,
    pub ctx: EvalCtx<'c>,
    pub view: Option<&'a ConcurrentViewCheckEnv<'a>>,
}

/// How a new row gets its `AUTO_INCREMENT` value.
pub(super) struct NewRowIds<'a> {
    pub row_num: usize,
    /// No value below this one.
    pub floor: u64,
    /// See `auto_ids::usable_id`.
    pub repeats_last: bool,
    /// A row before has the largest value there is.
    pub used_up: bool,
    /// The rows of the statement that come after this one.
    pub remaining: &'a [StagedInsertEntry],
}

/// What becomes of a new row.
pub(super) enum Placed {
    /// All its locks are held: it is to be buffered.
    Insert,
    /// What it has met is locked.
    Duplicate {
        /// The key in the write buffer of the row that has one of its keys.
        row: Vec<u8>,
        error: SqlError,
    },
    Refused(SqlError),
}

/// The row write of a new row, as far as its keys are known.
pub(super) fn new_row_write(
    table: &WriteTable<'_>,
    tx: &ConcurrentTx,
    entry: &StagedInsertEntry,
) -> Result<RowWrite, SqlError> {
    let own;
    let key = match &entry.raw_pk {
        Some(key) => key,
        None => {
            own = tx.write_buf.next_synthetic_key();
            &own
        }
    };
    let mut write = row_write(table, tx.tx_id, None, Some((key, &entry.row)))?;
    let schema = table.schema;
    if let Some(column) = (schema.auto_increment_index()).filter(|_| entry.pending_auto_inc) {
        (write.unique).retain(|(at, _)| !schema.indexes[*at as usize].columns.contains(&column));
        write.added.clear();
        if schema.pk_cols().contains(&column) {
            write.new_row = None;
        }
    }
    Ok(write)
}

/// Buffers a new row.
pub(super) fn record_new_row(
    tx: &mut ConcurrentTx,
    table_id: u32,
    raw_pk: Option<Vec<u8>>,
    row: Vec<Value>,
) -> Result<(), SqlError> {
    match raw_pk {
        Some(raw_pk) => tx.write_buf.record_upsert(table_id, raw_pk, row, false),
        None => (tx.write_buf)
            .record_synthetic_heap_insert(table_id, row)
            .map(|_| ()),
    }
}

/// Takes the locks of a new row, and looks at it until it is clear what becomes of it. A duplicate
/// leaves a lock in `mode`. With `checked` the row has been looked at already, with its new keys
/// locked by `locks`, and `write` is its row write.
#[allow(clippy::too_many_arguments)]
pub(super) fn place_new_row(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    into: &InsertTarget<'_, '_>,
    locks: &mut RowLocks<'_>,
    entry: &mut StagedInsertEntry,
    ids: &NewRowIds<'_>,
    mode: LockMode,
    mut checked: bool,
    mut write: Option<RowWrite>,
) -> Result<Placed, SqlError> {
    let InsertTarget {
        table,
        db,
        ctx,
        view,
    } = into;
    let (table, ctx, view) = (table, *ctx, *view);
    let (schema, table_id) = (table.schema, table.table_id);
    // `taken` are the rows whose keys a value made anew must not have.
    let make_id = |tx: &ConcurrentTx,
                   entry: &mut StagedInsertEntry,
                   floor: u64,
                   taken: &[StagedInsertEntry]| {
        let column = schema.auto_increment_index().expect("a value to make");
        allocate_auto_inc_row(
            tx,
            sc,
            table_id,
            schema,
            table.layout_mode,
            column,
            floor,
            ids.repeats_last,
            ids.row_num,
            &mut entry.row,
            &mut entry.auto_generated_id,
            &mut entry.raw_pk,
            taken,
        )?;
        entry.pending_auto_inc = false;
        Ok::<_, SqlError>(())
    };
    loop {
        let row_write = match write.take().filter(|_| checked && entry.raw_pk.is_some()) {
            Some(write) => write,
            None => new_row_write(table, tx, entry)?,
        };
        if !checked {
            locks.write(tx, sc, &row_write, WriteStage::NewKeys)?;
            await_for_view_checks(tx, sc, view);
            let (probe, met) = {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let new = entry.new_row();
                let mut rows = ConcurrentNewRows {
                    cat: &mut cat,
                    sc,
                    tx,
                    table_id,
                    storage_key: table.storage_key,
                    db,
                    schema,
                    ctx,
                    view,
                    pk_exists: Vec::new(),
                };
                let probe = rows.probe(ids.row_num, &new)?;
                let met = match probe {
                    Probe::Duplicate { key, .. } => {
                        let raw_pk = entry.raw_pk.as_deref();
                        find_met(&mut cat, tx, table, key, raw_pk, &entry.row)?
                    }
                    _ => None,
                };
                (probe, met)
            };
            match probe {
                Probe::LockParents(keys) => {
                    locks.give_back(tx, sc);
                    let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
                    lock_fk_references(tx, sc, keys, timeout, ctx.cancel_flag)?;
                    continue;
                }
                Probe::MakeId => {
                    let column = schema.auto_increment_index().expect("a value to make");
                    if ids.used_up && schema.columns[column].col_type == ColumnType::BigIntUnsigned
                    {
                        return Err(SqlError::auto_inc_read_failed(None));
                    }
                    make_id(tx, entry, ids.floor, &[])?;
                    continue;
                }
                Probe::ReplaceId(taken) => {
                    if taken == u64::MAX {
                        return Err(SqlError::auto_inc_read_failed(None));
                    }
                    locks.give_back(tx, sc);
                    make_id(tx, entry, taken + 1, ids.remaining)?;
                    continue;
                }
                Probe::Refused(error) => {
                    locks.give_back(tx, sc);
                    return Ok(Placed::Refused(error));
                }
                Probe::Duplicate { key, error } => {
                    locks.give_back(tx, sc);
                    let row = met.ok_or_else(|| {
                        SqlError::storage("conflicting row disappeared while holding lock")
                    })?;
                    let found = Met { key, row: &row };
                    if locks.met(tx, sc, table, &found, mode)? {
                        continue;
                    }
                    keep_gaps_before(tx, sc, schema, &row_write, key, &ctx)?;
                    return Ok(Placed::Duplicate { row, error });
                }
                Probe::Insert => {}
            }
        }
        if locks.write(tx, sc, &row_write, WriteStage::All)? {
            checked = false;
            continue;
        }
        return Ok(Placed::Insert);
    }
}

/// Gives up what rows have added.
fn give_back_rows(tx: &mut ConcurrentTx, sc: &SharedCatalog, rows: &mut [RowLocks<'_>]) {
    // Newest first, as the added keys are forgotten from their end.
    for locks in rows.iter_mut().rev() {
        locks.give_back(tx, sc);
    }
}

/// Inserts the rows of a statement that inserts all of them or none, in their order. Their new keys
/// are locked first and they are looked at together.
pub(super) fn insert_all(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    into: &InsertTarget<'_, '_>,
    mut staged: Vec<StagedInsertEntry>,
) -> Result<InsertIds, SqlError> {
    let ctx = into.ctx;
    let (table, schema) = (&into.table, into.table.schema);
    let mut locks = Vec::with_capacity(staged.len());
    let mut writes = Vec::with_capacity(staged.len());
    for entry in &staged {
        let write = new_row_write(table, tx, entry)?;
        let mut row_locks = RowLocks::new(&ctx);
        row_locks.write(tx, sc, &write, WriteStage::NewKeys)?;
        locks.push(row_locks);
        writes.push(write);
    }
    if !schema.foreign_keys.is_empty() {
        let rows: Vec<&[Value]> = staged.iter().map(|s| s.row.as_slice()).collect();
        let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
        lock_fk_parents(tx, sc, into.db, schema, &rows, ctx, timeout)?;
    }
    await_for_view_checks(tx, sc, into.view);
    // The number of rows at the start that pass.
    let passed = {
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        let raw_pks: Vec<Option<&[u8]>> = staged
            .iter()
            .map(|entry| entry.raw_pk.as_deref().filter(|_| schema.has_pk()))
            .collect();
        let pk_exists =
            pks_exist_in_concurrent_tx(&mut cat, tx, table.table_id, table.storage_key, &raw_pks)?;
        let mut rows = ConcurrentNewRows {
            cat: &mut cat,
            sc,
            tx,
            table_id: table.table_id,
            storage_key: table.storage_key,
            db: into.db,
            schema,
            ctx,
            view: into.view,
            pk_exists,
        };
        let mut checks = NewRowChecks::new(schema, into.db, ctx, &mut rows);
        let mut passed = staged.len();
        for (at, entry) in staged.iter().enumerate() {
            let new = entry.new_row();
            // What is wrong with the row is found again when it is looked at on its own.
            if checks.check(at, &new, &mut rows).is_err() {
                passed = at;
                break;
            }
            if at + 1 < staged.len() {
                checks.add(&new);
            }
        }
        passed
    };
    let mut writes = writes.into_iter();
    // The rows before this position still have their new keys locked, and have been looked at.
    let mut held = staged.len();
    let ai_column = schema.auto_increment_index();
    let mut first_auto_id = None;
    let mut last_explicit = None;
    for at in 0..staged.len() {
        // A row that may have to wait does so without the keys of the rows after it: those are
        // locked and looked at again, each when its turn comes.
        if at + 1 < held
            && (at == passed || sc.lock_mgr().has_ranges_of_others(tx.tx_id, table.table_id))
        {
            give_back_rows(tx, sc, &mut locks[at + 1..]);
            held = at + 1;
        }
        let (first, remaining) = staged.split_at_mut(at + 1);
        let entry = &mut first[at];
        let ids = NewRowIds {
            row_num: at + 1,
            floor: 0,
            repeats_last: true,
            used_up: false,
            remaining,
        };
        let placed = place_new_row(
            tx,
            sc,
            into,
            &mut locks[at],
            entry,
            &ids,
            LockMode::Shared,
            at < passed.min(held),
            writes.next(),
        );
        let error = match placed {
            Ok(Placed::Insert) => {
                first_auto_id = first_auto_id.or(entry.auto_generated_id);
                let explicit = ai_column.and_then(|c| entry.row.get(c).and_then(Value::as_u64));
                last_explicit = explicit.filter(|&v| v > 0).or(last_explicit);
                let row = std::mem::take(&mut entry.row);
                record_new_row(tx, table.table_id, entry.raw_pk.take(), row)?;
                continue;
            }
            Ok(Placed::Duplicate { error, .. } | Placed::Refused(error)) | Err(error) => error,
        };
        give_back_rows(tx, sc, &mut locks[at + 1..]);
        return Err(error);
    }
    Ok(InsertIds {
        first_auto_id,
        ok_insert_id: first_auto_id.or(last_explicit).unwrap_or(0),
    })
}

/// Locks the change of the key and version `old` of a locked row into `new`, and looks for
/// duplicates of its new keys. A duplicate leaves a shared lock, and nothing else stays locked.
pub(super) fn lock_update_row(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table: &WriteTable<'_>,
    locks: &mut RowLocks<'_>,
    old: (&[u8], &[Value]),
    new: (&[u8], &[Value]),
    ctx: &EvalCtx<'_>,
) -> Result<(), KeyFault> {
    let write = row_write(table, tx.tx_id, Some(old), Some(new))?;
    if !changes_keys(&write) {
        return Ok(());
    }
    loop {
        if write.new_row.is_some() || !write.unique.is_empty() {
            locks.write(tx, sc, &write, WriteStage::NewKeys)?;
            let (checked, met) = {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let checked = check_new_keys(&mut cat, tx, table, &write, old.0, new);
                let met = match &checked {
                    Err(KeyFault::Duplicate { key, .. }) => {
                        find_met(&mut cat, tx, table, *key, Some(new.0), new.1)?
                    }
                    _ => None,
                };
                (checked, met)
            };
            if let Err(fault) = checked {
                locks.give_back(tx, sc);
                if let KeyFault::Duplicate { key, .. } = &fault {
                    if let Some(row) = met {
                        let met = Met {
                            key: *key,
                            row: &row,
                        };
                        if locks.met(tx, sc, table, &met, LockMode::Shared)? {
                            continue;
                        }
                    }
                    keep_gaps_before(tx, sc, table.schema, &write, *key, ctx)?;
                }
                return Err(fault);
            }
        }
        if !locks.write(tx, sc, &write, WriteStage::All)? {
            return Ok(());
        }
    }
}

/// Locks the changes that foreign keys make in other rows, table by table.
pub(super) fn lock_cascaded<'a>(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    cascaded: impl IntoIterator<Item = (&'a u32, &'a Vec<PreparedConcurrentUpdate>)>,
    ctx: &EvalCtx<'_>,
) -> Result<(), SqlError> {
    for (&table_id, rows) in cascaded {
        let table = FoundTable::get(&sc.lock(), table_id)
            .ok_or_else(|| SqlError::storage("the table of a row is gone"))?;
        for row in rows.iter().filter(|row| row.changed) {
            let old = Some((row.old_ck.as_slice(), row.old_row.as_slice()));
            let new = Some((row.new_ck.as_slice(), row.new_row.as_slice()));
            lock_change(tx, sc, &table.table(), old, new, ctx)?;
        }
    }
    Ok(())
}

/// What an `UPDATE` of rows locks. Only rows whose entries or keys change have a part in it.
pub(super) struct UpdateLocks<'c> {
    /// The position of the row among those of the statement.
    rows: Vec<(usize, RowWrite, RowLocks<'c>)>,
}

impl<'c> UpdateLocks<'c> {
    pub(super) fn new(
        tx: &ConcurrentTx,
        table: &WriteTable<'_>,
        rows: &[PreparedConcurrentUpdate],
        ctx: &EvalCtx<'c>,
    ) -> Result<Self, SqlError> {
        let mut locks = Vec::new();
        for (at, row) in rows.iter().enumerate().filter(|(_, row)| row.changed) {
            let old = Some((row.old_ck.as_slice(), row.old_row.as_slice()));
            let new = Some((row.new_ck.as_slice(), row.new_row.as_slice()));
            let write = row_write(table, tx.tx_id, old, new)?;
            if changes_keys(&write) {
                locks.push((at, write, RowLocks::new(ctx)));
            }
        }
        Ok(Self { rows: locks })
    }

    pub(super) fn lock_new_keys(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
    ) -> Result<(), SqlError> {
        for (_, write, locks) in &mut self.rows {
            if write.new_row.is_some() || !write.unique.is_empty() {
                locks.write(tx, sc, write, WriteStage::NewKeys)?;
            }
        }
        Ok(())
    }

    /// Takes the rest of the locks, and tells whether any row had to wait.
    pub(super) fn lock_all(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
    ) -> Result<bool, SqlError> {
        let mut waited = false;
        for (_, write, locks) in &mut self.rows {
            waited |= locks.write(tx, sc, write, WriteStage::All)?;
        }
        Ok(waited)
    }

    /// Gives up what the rows from position `from` on have added.
    pub(super) fn give_back(&mut self, tx: &mut ConcurrentTx, sc: &SharedCatalog, from: usize) {
        // Newest first, as the added keys are forgotten from their end.
        for (at, _, locks) in self.rows.iter_mut().rev() {
            if *at >= from {
                locks.give_back(tx, sc);
            }
        }
    }

    /// Leaves locked what a row that is refused for a duplicate leaves: the rows before it are
    /// locked as if they had been changed. Returns whether it waited, and the rows are to be checked
    /// again.
    pub(super) fn refused(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        table: &WriteTable<'_>,
        rows: &[PreparedConcurrentUpdate],
        fault: &KeyFault,
        ctx: &EvalCtx<'_>,
    ) -> Result<bool, SqlError> {
        let KeyFault::Duplicate { row, key, .. } = fault else {
            self.give_back(tx, sc, 0);
            return Ok(false);
        };
        self.give_back(tx, sc, *row);
        let new = &rows[*row];
        let met = find_met(
            &mut sc.lock(),
            tx,
            table,
            *key,
            Some(&new.new_ck),
            &new.new_row,
        )?;
        let mut locks = RowLocks::new(ctx);
        if let Some(met) = met {
            let met = Met {
                key: *key,
                row: &met,
            };
            if locks.met(tx, sc, table, &met, LockMode::Shared)? {
                return Ok(true);
            }
        }
        for (at, write, locks) in &mut self.rows {
            if *at < *row {
                locks.write(tx, sc, write, WriteStage::All)?;
            } else if *at == *row {
                keep_gaps_before(tx, sc, table.schema, write, *key, ctx)?;
            }
        }
        Ok(false)
    }
}

/// How the rows of a table are stored.
pub(super) fn layout_of(
    sc: &SharedCatalog,
    storage_key: &str,
    schema: &TableSchema,
) -> TableLayoutMode {
    let cat = sc.lock();
    let entry = cat
        .persistent_store()
        .and_then(|store| store.get_latest_entry(storage_key));
    entry.map_or_else(
        || crate::storage::select_layout_mode(schema),
        |entry| entry.layout_mode,
    )
}

/// The first unique index in which both rows have the same key.
pub(super) fn shared_unique_key(
    schema: &TableSchema,
    a: &[Value],
    b: &[Value],
) -> Result<Option<usize>, SqlError> {
    for (position, index) in schema.indexes.iter().enumerate() {
        if !index.unique {
            continue;
        }
        let key = |row| encode_index_prefix_for_def(schema, index, row).map_err(SqlError::from);
        let (first, is_null) = key(a)?;
        if !is_null && first == key(b)?.0 {
            return Ok(Some(position));
        }
    }
    Ok(None)
}
