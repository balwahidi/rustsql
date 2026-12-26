use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use crate::catalog::TableSchema;
use crate::error::SqlError;
use crate::exec::RowSettings;
use crate::memory::Charge;
use crate::stmt_env;
use crate::storage::format::{StorageError, decode_u64_key};
use crate::storage::lock_mgr::{LockKey, RowLockManager};
use crate::storage::{
    TableLayoutMode, build_secondary_index_key_for_def, encode_index_prefix_for_def,
};
use crate::types::Value;

/// How often a waiter for a publication looks whether the log is halted.
const LOOK_FOR_HALT: Duration = Duration::from_millis(20);

/// Default upper bound on retained in-memory MVCC undo history (`512 MiB`, `--max-undo-bytes`).
pub const DEFAULT_MAX_UNDO_BYTES: usize = 512 * 1024 * 1024;

/// Default upper bound on a single transaction's logical write buffer (`512 MiB`).
pub const DEFAULT_MAX_WRITE_BUF_BYTES: usize =
    crate::storage::tx::DEFAULT_MAX_TRANSACTION_BYTES / 2;

/// Supported MySQL transaction isolation levels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IsolationLevel {
    /// MySQL default: capture a consistent `ReadView` lazily on the first read of a transaction.
    #[default]
    RepeatableRead,
    /// Capture a fresh `ReadView` at the start of every statement.
    ReadCommitted,
}

impl IsolationLevel {
    /// MySQL `@@transaction_isolation` display value.
    pub const fn sysvar_str(self) -> &'static str {
        match self {
            Self::RepeatableRead => "REPEATABLE-READ",
            Self::ReadCommitted => "READ-COMMITTED",
        }
    }
}

/// Row image captured right before applying a logical write during commit materialization.
#[derive(Clone, Debug)]
pub struct BeforeImage {
    pub table_id: u32,
    pub key: Vec<u8>,
    /// `None` if the row did not exist prior to this commit (an `INSERT`).
    pub prev_row: Option<Vec<Value>>,
}

/// The keys of rows that one commit added to a table, where they are too many for a
/// [`BeforeImage`] each. They come in ascending order.
#[derive(Clone, Debug, Default)]
pub struct AddedRows {
    pub table_id: u32,
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

impl AddedRows {
    pub fn new(table_id: u32) -> Self {
        Self {
            table_id,
            ..Self::default()
        }
    }

    pub fn push(&mut self, key: &[u8]) {
        debug_assert!(self.ends.is_empty() || self.get(self.ends.len() - 1) < key);
        self.bytes.extend_from_slice(key);
        self.ends.push(self.bytes.len());
    }

    fn get(&self, i: usize) -> &[u8] {
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.bytes[start..self.ends[i]]
    }

    fn contains(&self, key: &[u8]) -> bool {
        let (mut from, mut to) = (0, self.ends.len());
        while from < to {
            let middle = from.midpoint(to);
            match self.get(middle).cmp(key) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => from = middle + 1,
                std::cmp::Ordering::Greater => to = middle,
            }
        }
        false
    }

    pub fn approx_bytes(&self) -> usize {
        self.bytes.len() + self.ends.len() * size_of::<usize>()
    }
}

/// Out-of-line in-memory historical row version stored exclusively in RAM (zero on-disk bloat).
#[derive(Clone, Debug)]
pub struct UndoEntry {
    pub prev_commit_seq: u64,
    pub prev_row: Option<Vec<Value>>,
    pub replaced_at_seq: u64,
    pub wal_commit_lsn: u64,
    pub approx_bytes: usize,
}

#[derive(Clone, Debug)]
struct RowVersionChain {
    /// Commit sequence of the latest staged or committed version of this row.
    latest_commit_seq: u64,
    /// Strictly ascending by `replaced_at_seq` (oldest at front -> newest at back).
    undo: VecDeque<UndoEntry>,
}

#[derive(Debug)]
struct StagedCommitRecord {
    wal_commit_lsn: u64,
    commit_seq: u64,
    rows: StagedRows,
    touched_tables: Vec<u32>,
}

/// The rows that a staged commit has changed or deleted.
#[derive(Debug)]
enum StagedRows {
    /// The versions that it replaces, as one block. This is only while no snapshot is open: if
    /// none is opened either until the commit is published, the block is dropped as a whole.
    Unindexed {
        before_images: Vec<BeforeImage>,
        bytes: usize,
    },
    /// Table and canonical key of each row. The versions are in [`MvccState::chains`].
    Indexed(Vec<(u32, Arc<[u8]>)>),
}

/// Result of resolving a row at `snap_seq` inside `MvccVersionStore`.
#[derive(Clone, Debug)]
pub enum VersionLookup {
    /// No mutation occurred after `snap_seq`; caller should read the current committed row.
    UseCurrent,
    /// Exact historical row state visible at `snap_seq` (`None` => row did not exist yet).
    Historical(Option<Vec<Value>>),
}

/// Live MVCC snapshot & undo memory reclamation diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MvccMetrics {
    pub visible_seq: u64,
    pub next_commit_seq: u64,
    pub active_snapshots: usize,
    pub retained_chains: usize,
    pub retained_undo_entries: usize,
    pub retained_undo_bytes: usize,
    pub max_undo_bytes: usize,
    pub staged_commits: usize,
}

/// The open snapshots that share one sequence number.
#[derive(Debug, Default)]
struct OpenSnapshot {
    readers: usize,
    /// Set when their versions were given up to make room.
    expired: Arc<AtomicBool>,
}

#[derive(Debug)]
struct MvccState {
    /// Highest durably WAL-synced (or immediately committed in-memory) sequence visible to new snapshots.
    visible_seq: u64,
    /// Next commit sequence assigned during staging/commit (may lead `visible_seq` while WAL sync is in flight).
    next_commit_seq: u64,
    /// Sparse map of rows with retained historical undo entries or in-flight staged versions, by
    /// table and canonical key. No table is kept without rows. Versions of the newest staged
    /// commits can still be missing, see [`StagedRows::Unindexed`]: [`Self::index_staged`] adds
    /// them before anybody reads here.
    /// Empties completely back to 0 entries & 0 bytes once all old snapshots close and WAL syncs!
    chains: HashMap<u32, HashMap<Arc<[u8]>, RowVersionChain>>,
    /// Rows that commits of many rows added, with the sequence of the commit. No row was there
    /// just before its commit.
    added: Vec<(u64, AddedRows)>,
    /// Highest *published* (`<= visible_seq`) commit sequence that modified each table.
    /// Enables O(1) zero-overhead fast path when `snap_seq >= table_published_seq[table_id]`.
    table_published_seq: HashMap<u32, u64>,
    /// Ref-counted active snapshot sequences (`snap_seq -> readers`) for O(1) oldest watermark.
    active_snapshots: BTreeMap<u64, OpenSnapshot>,
    /// FIFO queue of staged-but-not-yet-WAL-synced commits for atomic `Publish` / `AbortDiskFull` transitions.
    staged_undo_queue: VecDeque<StagedCommitRecord>,
    /// How many of the staged commits are [`StagedRows::Unindexed`]. None is while a snapshot is
    /// open.
    unindexed: usize,
    retained_undo_entries: usize,
    retained_undo_bytes: usize,
    max_undo_bytes: usize,
    /// `retained_undo_bytes` as the last [`compact_history`] left it.
    compacted_bytes: usize,
}

impl MvccState {
    fn new(max_undo_bytes: usize) -> Self {
        Self {
            visible_seq: 0,
            next_commit_seq: 1,
            chains: HashMap::new(),
            added: Vec::new(),
            table_published_seq: HashMap::new(),
            active_snapshots: BTreeMap::new(),
            staged_undo_queue: VecDeque::new(),
            unindexed: 0,
            retained_undo_entries: 0,
            retained_undo_bytes: 0,
            max_undo_bytes: max_undo_bytes.max(1024),
            compacted_bytes: 0,
        }
    }

    fn watermark(&self) -> u64 {
        self.active_snapshots
            .keys()
            .next()
            .copied()
            .unwrap_or(self.visible_seq)
            .min(self.visible_seq)
    }

    /// Forgets the added rows of commits for which `done` says so.
    fn forget_added(&mut self, done: impl Fn(u64, &AddedRows) -> bool) {
        let (mut entries, mut bytes) = (0, 0);
        self.added.retain(|(commit_seq, rows)| {
            let done = done(*commit_seq, rows);
            if done {
                entries += rows.ends.len();
                bytes += rows.approx_bytes();
            }
            !done
        });
        self.retained_undo_entries = self.retained_undo_entries.saturating_sub(entries);
        self.retained_undo_bytes = self.retained_undo_bytes.saturating_sub(bytes);
    }

    /// The row `key` as a snapshot at `snap_seq` sees it. `chain` has its versions, if any.
    fn resolve_at(
        &self,
        table_id: u32,
        key: &[u8],
        chain: Option<&RowVersionChain>,
        snap_seq: u64,
    ) -> VersionLookup {
        let changed_at = chain.and_then(|chain| {
            let next = chain
                .undo
                .partition_point(|e| e.replaced_at_seq <= snap_seq);
            chain.undo.get(next).map(|e| e.replaced_at_seq)
        });
        let was_added = self.added.iter().any(|(commit_seq, rows)| {
            rows.table_id == table_id
                && *commit_seq > snap_seq
                && changed_at.is_none_or(|changed| changed > *commit_seq)
                && rows.contains(key)
        });
        match chain {
            _ if was_added => VersionLookup::Historical(None),
            Some(chain) => resolve_chain_at(chain, snap_seq),
            None => VersionLookup::UseCurrent,
        }
    }

    /// Puts the versions of all staged commits into [`Self::chains`], oldest first.
    fn index_staged(&mut self) {
        if self.unindexed == 0 {
            return;
        }
        let mut queue = std::mem::take(&mut self.staged_undo_queue);
        for record in &mut queue {
            if let StagedRows::Unindexed {
                before_images,
                bytes,
            } = &mut record.rows
            {
                // The block was counted when it was staged, each version is counted again.
                self.retained_undo_entries -= before_images.len();
                self.retained_undo_bytes -= *bytes;
                let images = std::mem::take(before_images);
                let keys = self.retain_versions(images, record.commit_seq, record.wal_commit_lsn);
                record.rows = StagedRows::Indexed(keys);
            }
        }
        self.staged_undo_queue = queue;
        self.unindexed = 0;
    }

    /// Keeps the versions that commit `commit_seq` replaces. Returns the keys of its rows.
    fn retain_versions(
        &mut self,
        before_images: Vec<BeforeImage>,
        commit_seq: u64,
        wal_commit_lsn: u64,
    ) -> Vec<(u32, Arc<[u8]>)> {
        let mut keys = Vec::with_capacity(before_images.len());
        let mut images = before_images.into_iter().peekable();
        // The rows of a table come together.
        while let Some(table_id) = images.peek().map(|image| image.table_id) {
            let rows = self.chains.entry(table_id).or_default();
            rows.reserve(images.len());
            while let Some(before) = images.next_if(|image| image.table_id == table_id) {
                let approx_bytes = estimate_undo_entry_bytes(before.key.len(), &before.prev_row);
                let key: Arc<[u8]> = before.key.into();
                let chain = rows
                    .entry(Arc::clone(&key))
                    .or_insert_with(|| RowVersionChain {
                        latest_commit_seq: 0,
                        undo: VecDeque::with_capacity(1),
                    });
                chain.undo.push_back(UndoEntry {
                    prev_commit_seq: chain.latest_commit_seq,
                    replaced_at_seq: commit_seq,
                    wal_commit_lsn,
                    prev_row: before.prev_row,
                    approx_bytes,
                });
                chain.latest_commit_seq = commit_seq;
                self.retained_undo_entries += 1;
                self.retained_undo_bytes += approx_bytes;
                keys.push((table_id, key));
            }
        }
        keys
    }
}

/// Estimates heap memory retained by one `Value` vector (always non-zero for an `UndoEntry`).
pub fn estimate_row_bytes(row: &[Value]) -> usize {
    let mut total = std::mem::size_of_val(row);
    for v in row {
        match v {
            Value::Text(s) => total += s.len(),
            Value::Json(s) => total += s.len(),
            Value::Bytes(b) => total += b.len(),
            _ => {}
        }
    }
    total
}

fn estimate_undo_entry_bytes(key_len: usize, prev_row: &Option<Vec<Value>>) -> usize {
    std::mem::size_of::<UndoEntry>()
        + key_len
        + prev_row.as_ref().map_or(0, |r| estimate_row_bytes(r))
}

/// Level 2.5 leaf lock: In-memory MVCC undo chain store, `ReadView` snapshot registry,
/// Early Lock Release visibility fence (`visible_seq`), and oldest-snapshot memory reclamation.
#[derive(Debug)]
pub struct MvccVersionStore {
    state: RwLock<MvccState>,
    /// Woken after staged commits were published or given up. The mutex guards no data; it is
    /// never held while `L2` is taken.
    publish_lock: Mutex<()>,
    published: Condvar,
}

impl Default for MvccVersionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MvccVersionStore {
    pub fn new() -> Self {
        Self::with_max_undo_bytes(DEFAULT_MAX_UNDO_BYTES)
    }

    pub fn with_max_undo_bytes(max_undo_bytes: usize) -> Self {
        Self {
            state: RwLock::new(MvccState::new(max_undo_bytes)),
            publish_lock: Mutex::new(()),
            published: Condvar::new(),
        }
    }

    /// Returns the highest durably published commit sequence.
    pub fn visible_seq(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .visible_seq
    }

    /// Sequence of the newest commit, which may still wait for its log sync.
    pub fn staged_seq(&self) -> u64 {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        st.next_commit_seq - 1
    }

    /// Waits until new snapshots contain every commit up to `seq`, or none is staged any more
    /// because they were given up. The thread that publishes needs `L2`, so never call this with
    /// `L2` held.
    pub fn wait_published(&self, seq: u64) {
        self.wait_published_unless(seq, || false);
    }

    /// [`Self::wait_published`], which also ends when `halted` says that the log is halted: nothing
    /// is published any more then, and nobody may wake the waiters.
    pub(crate) fn wait_published_unless(&self, seq: u64, halted: impl Fn() -> bool) {
        let settled = || {
            let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
            st.visible_seq >= seq || st.staged_undo_queue.is_empty()
        };
        if !settled() {
            while !self.await_publication(LOOK_FOR_HALT, || settled() || halted()) {}
        }
    }

    /// Waits until `done`, which is looked at again after every publication. Returns `false` if
    /// `limit` passed without one and `done` is still not.
    pub(crate) fn await_publication(&self, limit: Duration, done: impl Fn() -> bool) -> bool {
        let mut guard = self
            .publish_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !done() {
            let (next, waited) = self
                .published
                .wait_timeout(guard, limit)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
            if waited.timed_out() {
                return done();
            }
        }
        true
    }

    fn wake_publish_waiters(&self) {
        // Taken so that no waiter is between its check and its wait.
        drop(
            self.publish_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.published.notify_all();
    }

    /// Returns `true` when there are neither active undo chains nor in-flight staged ELR commits,
    /// meaning `Pager` directly holds the exact committed state at `visible_seq`.
    pub fn has_no_retained_versions(&self) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        st.chains.is_empty() && st.added.is_empty() && st.staged_undo_queue.is_empty()
    }

    /// Returns live MVCC snapshot and undo-reclamation metrics.
    pub fn metrics(&self) -> MvccMetrics {
        self.read_versions(|st| {
            let active_snapshots: usize = st.active_snapshots.values().map(|s| s.readers).sum();
            MvccMetrics {
                visible_seq: st.visible_seq,
                next_commit_seq: st.next_commit_seq,
                active_snapshots,
                retained_chains: st.chains.values().map(HashMap::len).sum(),
                retained_undo_entries: st.retained_undo_entries,
                retained_undo_bytes: st.retained_undo_bytes,
                max_undo_bytes: st.max_undo_bytes,
                staged_commits: st.staged_undo_queue.len(),
            }
        })
    }

    /// Calls `read` with all retained versions in place.
    fn read_versions<R>(&self, read: impl FnOnce(&MvccState) -> R) -> R {
        {
            let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
            if st.unindexed == 0 {
                return read(&st);
            }
        }
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.index_staged();
        read(&st)
    }

    /// Changes the bound on retained history (`--max-undo-bytes`).
    pub fn set_max_undo_bytes(&self, max_undo_bytes: usize) {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .max_undo_bytes = max_undo_bytes.max(1024);
    }

    /// Makes room for the history of a commit about to be recorded. Versions that no snapshot
    /// can see are dropped first. When that is not enough the oldest snapshots are given up, so
    /// that it is a reader that fails and never a writer.
    pub fn make_undo_room(&self, before_images: &[BeforeImage]) {
        self.make_undo_room_for(
            before_images
                .iter()
                .map(|b| estimate_undo_entry_bytes(b.key.len(), &b.prev_row))
                .fold(0, usize::saturating_add),
        );
    }

    /// [`Self::make_undo_room`] for `incoming` bytes.
    pub fn make_undo_room_for(&self, incoming: usize) {
        {
            let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
            if st.retained_undo_bytes.saturating_add(incoming) <= st.max_undo_bytes / 4 {
                return;
            }
        }
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let max = st.max_undo_bytes;
        // Looking for versions in between visits all of history, so it waits for some growth.
        let last = st.compacted_bytes.min(st.retained_undo_bytes);
        if st.retained_undo_bytes.saturating_add(incoming) > (max / 4).max(last + max / 16) {
            compact_history(&mut st);
            st.compacted_bytes = st.retained_undo_bytes;
        }
        while st.retained_undo_bytes.saturating_add(incoming) > max {
            let Some((_, oldest)) = st.active_snapshots.pop_first() else {
                break;
            };
            oldest.expired.store(true, Ordering::Release);
            purge_locked(&mut st, None);
        }
    }

    /// Registers a new consistent `ReadView` pinned at the current `visible_seq`.
    /// Dropping the returned `ReadViewGuard` automatically unregisters the snapshot and triggers
    /// reclamation of any now-unreferenced undo entries.
    pub fn register_snapshot(self: &Arc<Self>) -> ReadViewGuard {
        let (snap_seq, expired) = {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            // A snapshot can need what staged commits replace.
            st.index_staged();
            let seq = st.visible_seq;
            let open = st.active_snapshots.entry(seq).or_default();
            open.readers += 1;
            (seq, Arc::clone(&open.expired))
        };
        ReadViewGuard {
            snap_seq,
            expired,
            mvcc: Arc::clone(self),
        }
    }

    fn unregister_snapshot(&self, snap_seq: u64, expired: &AtomicBool) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if expired.load(Ordering::Acquire) {
            // Already gone; a newer snapshot may be registered under the same number.
            return;
        }
        let was_oldest = st
            .active_snapshots
            .keys()
            .next()
            .is_some_and(|&oldest| oldest == snap_seq);
        if let Some(open) = st.active_snapshots.get_mut(&snap_seq) {
            open.readers = open.readers.saturating_sub(1);
            if open.readers == 0 {
                st.active_snapshots.remove(&snap_seq);
            }
        }
        if st.active_snapshots.is_empty() || was_oldest {
            purge_locked(&mut st, None);
        }
    }

    /// Records staged pre-commit row images under `L2 -> L2.5` BEFORE WAL `sync_data()`.
    ///
    /// Does NOT advance `visible_seq`, guaranteeing zero dirty reads even when Early Lock Release
    /// hands off row locks prior to `wal.sync_data()`.
    pub fn stage_commit(&self, wal_commit_lsn: u64, before_images: Vec<BeforeImage>) -> u64 {
        self.stage_commit_adding(wal_commit_lsn, before_images, None)
    }

    /// [`Self::stage_commit`] of a commit that also added the rows `added`.
    pub fn stage_commit_adding(
        &self,
        wal_commit_lsn: u64,
        before_images: Vec<BeforeImage>,
        added: Option<AddedRows>,
    ) -> u64 {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let commit_seq = st.next_commit_seq;
        st.next_commit_seq += 1;

        // The rows of a table come together.
        let mut touched_tables: Vec<u32> = Vec::new();
        for table_id in (before_images.iter().map(|image| image.table_id))
            .chain(added.as_ref().map(|rows| rows.table_id))
        {
            if touched_tables.last() != Some(&table_id) {
                touched_tables.push(table_id);
            }
        }
        if let Some(rows) = added {
            st.retained_undo_entries += rows.ends.len();
            st.retained_undo_bytes += rows.approx_bytes();
            st.added.push((commit_seq, rows));
        }
        let rows = if st.active_snapshots.is_empty() && !before_images.is_empty() {
            let bytes = before_images
                .iter()
                .map(|b| estimate_undo_entry_bytes(b.key.len(), &b.prev_row))
                .sum();
            st.retained_undo_entries += before_images.len();
            st.retained_undo_bytes += bytes;
            st.unindexed += 1;
            StagedRows::Unindexed {
                before_images,
                bytes,
            }
        } else {
            st.index_staged();
            StagedRows::Indexed(st.retain_versions(before_images, commit_seq, wal_commit_lsn))
        };
        st.staged_undo_queue.push_back(StagedCommitRecord {
            wal_commit_lsn,
            commit_seq,
            rows,
            touched_tables,
        });
        commit_seq
    }

    /// Publishes WAL-synced commits under `L2 -> L2.5`, advancing `visible_seq` atomically with
    /// `Pager::apply_committed_batch()` and purging expired undo history.
    pub fn publish_synced_lsns(&self, commit_lsns: &[u64]) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        // Blocks that no snapshot will need, freed outside of this lock.
        let mut dropped = Vec::new();
        for &lsn in commit_lsns {
            while st
                .staged_undo_queue
                .front()
                .is_some_and(|rec| rec.wal_commit_lsn == lsn)
            {
                let rec = st.staged_undo_queue.pop_front().expect("checked front");
                st.visible_seq = st.visible_seq.max(rec.commit_seq);
                for tid in rec.touched_tables {
                    let entry = st.table_published_seq.entry(tid).or_insert(0);
                    *entry = (*entry).max(rec.commit_seq);
                }
                if let StagedRows::Unindexed {
                    before_images,
                    bytes,
                } = rec.rows
                {
                    // No snapshot is open, and those to come see the commit.
                    debug_assert!(st.active_snapshots.is_empty());
                    st.unindexed -= 1;
                    st.retained_undo_entries -= before_images.len();
                    st.retained_undo_bytes -= bytes;
                    dropped.push(before_images);
                }
            }
        }
        // When no active snapshots remain, reclaim all newly-published undo immediately -> 0 bytes!
        let budget = if st.active_snapshots.is_empty() {
            None
        } else {
            Some(64)
        };
        purge_locked(&mut st, budget);
        drop(st);
        drop(dropped);
        self.wake_publish_waiters();
    }

    /// Atomically unwinds EVERY un-synced staged commit on `AbortDiskFull` or `Halt` under `L2 -> L2.5`.
    pub fn rollback_all_staged(&self) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let visible_seq = st.visible_seq;
        while let Some(rec) = st.staged_undo_queue.pop_back() {
            let keys = match rec.rows {
                StagedRows::Indexed(keys) => keys,
                StagedRows::Unindexed {
                    before_images,
                    bytes,
                } => {
                    st.unindexed -= 1;
                    st.retained_undo_entries -= before_images.len();
                    st.retained_undo_bytes -= bytes;
                    continue;
                }
            };
            for (table_id, key) in keys {
                let Some(rows) = st.chains.get_mut(&table_id) else {
                    continue;
                };
                let mut freed_entries = 0usize;
                let mut freed_bytes = 0usize;
                if let Some(chain) = rows.get_mut(&key) {
                    while chain
                        .undo
                        .back()
                        .is_some_and(|e| e.replaced_at_seq == rec.commit_seq)
                    {
                        let popped = chain.undo.pop_back().expect("checked back");
                        freed_entries += 1;
                        freed_bytes += popped.approx_bytes;
                        chain.latest_commit_seq = popped.prev_commit_seq;
                    }
                    if chain.undo.is_empty() && chain.latest_commit_seq <= visible_seq {
                        rows.remove(&key);
                    }
                }
                if rows.is_empty() {
                    st.chains.remove(&table_id);
                }
                st.retained_undo_entries = st.retained_undo_entries.saturating_sub(freed_entries);
                st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(freed_bytes);
            }
        }
        st.forget_added(|commit_seq, _| commit_seq > visible_seq);
        st.next_commit_seq = st.visible_seq + 1;
        drop(st);
        self.wake_publish_waiters();
    }

    /// Drops per-table published-sequence metadata after `DROP TABLE` completes under exclusive
    /// schema lock so long-lived servers dropping tables never accumulate stale map entries.
    pub fn remove_table_metadata(&self, table_id: u32) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.index_staged();
        st.table_published_seq.remove(&table_id);
        st.forget_added(|_, rows| rows.table_id == table_id);
        for chain in st.chains.remove(&table_id).into_iter().flatten() {
            let freed_bytes: usize = chain.1.undo.iter().map(|e| e.approx_bytes).sum();
            st.retained_undo_entries = st.retained_undo_entries.saturating_sub(chain.1.undo.len());
            st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(freed_bytes);
        }
    }

    /// Assigns a commit sequence to a finished DDL statement so that older snapshots are
    /// distinguishable from newer ones. Returns `(ddl_seq, oldest open snapshot)`.
    /// Called under exclusive `L0`: no commit is staged or in flight.
    pub fn advance_for_ddl(&self) -> (u64, u64) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let seq = st.next_commit_seq.max(st.visible_seq + 1);
        st.next_commit_seq = seq + 1;
        st.visible_seq = seq;
        let oldest = st.active_snapshots.keys().next().copied().unwrap_or(seq);
        (seq, oldest)
    }

    /// Commits row before-images immediately (used for in-memory `SharedCatalog` where there is no
    /// async WAL sync). When no active snapshots exist, pushes zero undo entries!
    pub fn commit_immediate(&self, before_images: Vec<BeforeImage>) -> u64 {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let commit_seq = st.next_commit_seq;
        st.next_commit_seq += 1;

        st.index_staged();
        let need_undo = !st.active_snapshots.is_empty();
        for bi in &before_images {
            let entry = st.table_published_seq.entry(bi.table_id).or_insert(0);
            *entry = (*entry).max(commit_seq);
        }
        if need_undo {
            st.retain_versions(before_images, commit_seq, 0);
        }

        st.visible_seq = st.visible_seq.max(commit_seq);
        if !need_undo {
            purge_locked(&mut st, None);
        } else {
            purge_locked(&mut st, Some(64));
        }
        commit_seq
    }

    /// Returns `true` iff any published commit after `snap_seq` has mutated `table_id`.
    ///
    /// When `false`, the current committed `Pager` / `Table` state is bit-identical to `snap_seq`
    /// and readers take the O(1) zero-overhead Stage 5 fast path!
    pub fn table_has_changes_after(&self, table_id: u32, snap_seq: u64) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        st.table_published_seq
            .get(&table_id)
            .is_some_and(|&seq| seq > snap_seq)
    }

    /// Whether a commit after `seq` has changed rows of `table_id`, or one that is not published yet.
    /// When not, the latest rows are the ones that a view at `seq` shows.
    pub fn table_may_have_changed_since(&self, table_id: u32, seq: u64) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        st.table_published_seq
            .get(&table_id)
            .is_some_and(|&published| published > seq)
            || st
                .staged_undo_queue
                .iter()
                .any(|commit| commit.touched_tables.contains(&table_id))
    }

    /// Resolves a single row `(table_id, key)` at `snap_seq` in `O(log(chain_len))` time.
    ///
    /// Returns `VersionLookup::Historical(opt_row)` if any commit after `snap_seq` mutated this row,
    /// or `VersionLookup::UseCurrent` if the committed B+ tree row is already exact for `snap_seq`.
    pub fn resolve_version(&self, table_id: u32, key: &[u8], snap_seq: u64) -> VersionLookup {
        self.read_versions(|st| {
            let chain = st.chains.get(&table_id).and_then(|rows| rows.get(key));
            st.resolve_at(table_id, key, chain, snap_seq)
        })
    }

    /// Returns the sparse set of `(canonical_key, historical_opt_row)` deltas for every row in
    /// `table_id` modified by any commit strictly after `snap_seq`.
    ///
    /// Overlaying these deltas onto the committed `Pager` / `Table` (at `visible_seq`) produces the
    /// exact consistent snapshot at `snap_seq` (handling updates, inserts, deletes, and PK shifts!).
    pub fn historical_table_delta(
        &self,
        table_id: u32,
        snap_seq: u64,
    ) -> Vec<(Vec<u8>, Option<Vec<Value>>)> {
        self.read_versions(|st| {
            let chains = st.chains.get(&table_id);
            let changed = chains.into_iter().flatten().filter_map(|(key, chain)| {
                match st.resolve_at(table_id, key, Some(chain), snap_seq) {
                    VersionLookup::Historical(row) => Some((key.to_vec(), row)),
                    VersionLookup::UseCurrent => None,
                }
            });
            let added = st
                .added
                .iter()
                .filter(|(commit_seq, rows)| rows.table_id == table_id && *commit_seq > snap_seq)
                .flat_map(|(_, rows)| (0..rows.ends.len()).map(|i| rows.get(i)))
                .filter(|&key| chains.is_none_or(|chains| !chains.contains_key(key)))
                .map(|key| (key.to_vec(), None));
            changed.chain(added).collect()
        })
    }

    /// Runs an unbounded purge reclaiming all undo entries no longer needed by any active snapshot.
    pub fn purge_all(&self) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        purge_locked(&mut st, None);
    }

    /// Clears all retained MVCC state (used by `SharedCatalog::clear()`).
    pub fn clear(&self) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.chains.clear();
        st.added.clear();
        st.table_published_seq.clear();
        st.staged_undo_queue.clear();
        st.unindexed = 0;
        st.retained_undo_entries = 0;
        st.retained_undo_bytes = 0;
        drop(st);
        self.wake_publish_waiters();
    }
}

fn resolve_chain_at(chain: &RowVersionChain, snap_seq: u64) -> VersionLookup {
    if chain.latest_commit_seq <= snap_seq {
        return VersionLookup::UseCurrent;
    }
    // `chain.undo` is strictly ascending by `replaced_at_seq`.
    // The first entry with `replaced_at_seq > snap_seq` holds the exact row alive at `snap_seq`!
    let idx = chain
        .undo
        .partition_point(|e| e.replaced_at_seq <= snap_seq);
    if idx < chain.undo.len() {
        VersionLookup::Historical(chain.undo[idx].prev_row.clone())
    } else {
        VersionLookup::UseCurrent
    }
}

/// Drops the versions that no snapshot from the oldest on can see, of up to `budget` rows.
fn purge_locked(st: &mut MvccState, budget: Option<usize>) {
    let watermark = st.watermark();
    st.forget_added(|commit_seq, _| commit_seq <= watermark);
    if st.chains.is_empty() {
        return;
    }
    let visible_seq = st.visible_seq;
    let (mut freed_entries, mut freed_bytes) = (0, 0);
    // Whether anything is left of the row.
    let mut purge = |chain: &mut RowVersionChain| {
        while let Some(oldest) = chain.undo.front()
            && oldest.replaced_at_seq <= watermark
        {
            freed_entries += 1;
            freed_bytes += oldest.approx_bytes;
            chain.undo.pop_front();
        }
        !chain.undo.is_empty() || chain.latest_commit_seq > visible_seq
    };
    match budget {
        None => {
            st.chains.retain(|_, rows| {
                rows.retain(|_, chain| purge(chain));
                !rows.is_empty()
            });
        }
        Some(limit) => {
            let visited: Vec<(u32, Arc<[u8]>)> = st
                .chains
                .iter()
                .flat_map(|(&table_id, rows)| rows.keys().map(move |k| (table_id, Arc::clone(k))))
                .take(limit)
                .collect();
            for (table_id, key) in visited {
                let Some(rows) = st.chains.get_mut(&table_id) else {
                    continue;
                };
                if rows.get_mut(&key).is_some_and(|chain| !purge(chain)) {
                    rows.remove(&key);
                }
                if rows.is_empty() {
                    st.chains.remove(&table_id);
                }
            }
        }
    }
    st.retained_undo_entries = st.retained_undo_entries.saturating_sub(freed_entries);
    st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(freed_bytes);
}

/// Drops the versions that no open snapshot can see, also those newer than the oldest snapshot.
fn compact_history(st: &mut MvccState) {
    let visible_seq = st.visible_seq;
    let snapshots = &st.active_snapshots;
    let (mut entries, mut bytes) = (0, 0);
    for chain in st.chains.values_mut().flat_map(HashMap::values_mut) {
        chain.undo.retain(|e| {
            // A version that is not published yet may still be seen by a snapshot to come.
            let needed = e.replaced_at_seq > visible_seq
                || snapshots
                    .range(e.prev_commit_seq..e.replaced_at_seq)
                    .next()
                    .is_some();
            if !needed {
                entries += 1;
                bytes += e.approx_bytes;
            }
            needed
        });
    }
    st.retained_undo_entries = st.retained_undo_entries.saturating_sub(entries);
    st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(bytes);
    // Added rows are needed by any snapshot from before their commit, so the purge drops them.
    purge_locked(st, None);
}

/// Owned RAII snapshot handle registered in `MvccVersionStore::active_snapshots`.
#[derive(Debug)]
pub struct ReadViewGuard {
    snap_seq: u64,
    expired: Arc<AtomicBool>,
    mvcc: Arc<MvccVersionStore>,
}

impl ReadViewGuard {
    pub fn snap_seq(&self) -> u64 {
        self.snap_seq
    }

    /// True once the history this snapshot needs was given up to make room.
    pub fn is_expired(&self) -> bool {
        self.expired.load(Ordering::Acquire)
    }

    /// The flag behind [`Self::is_expired`], for a reader that does not hold the guard.
    pub fn expiry_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.expired)
    }
}

impl Drop for ReadViewGuard {
    fn drop(&mut self) {
        self.mvcc.unregister_snapshot(self.snap_seq, &self.expired);
    }
}

// ============================================================================
// Private Per-Transaction Logical Write Buffer (`TxWriteBuffer`) & Savepoints
// ============================================================================

/// Logical row-level change buffered inside an active concurrent transaction.
#[derive(Clone, Debug)]
pub enum RowMutation {
    /// Insert or overwrite row at canonical key.
    /// `is_synthetic_heap` is `true` only for newly-inserted rows in heap (PK-less) tables whose
    /// real 8-byte RowID will be allocated at `COMMIT` time.
    Upsert {
        row: Vec<Value>,
        is_synthetic_heap: bool,
        /// The committed row that this one replaces, where that is known. No other transaction has
        /// changed it since, as this one has it locked.
        replaces: Option<Vec<Value>>,
    },
    /// Logical delete of an existing committed/staged row.
    Delete,
}

impl RowMutation {
    fn approx_bytes(&self, key_len: usize) -> usize {
        match self {
            Self::Upsert { row, .. } => 32 + key_len + estimate_row_bytes(row),
            Self::Delete => 32 + key_len,
        }
    }
}

#[derive(Debug)]
struct LogicalStatementSavepoint {
    journal_len: usize,
    prev_approx_bytes: usize,
    prev_next_heap_seq: u64,
    /// Nothing was buffered or marked before. Then the way back needs no journal.
    was_empty: bool,
    /// Row/unique locks newly acquired ONLY during this statement (released if statement errors!).
    stmt_acquired_locks: Vec<LockKey>,
}

/// Mark in the journal of a `TxWriteBuffer`, taken for SQL `SAVEPOINT`.
#[derive(Debug, Clone)]
pub struct WriteBufferSavepoint {
    journal_len: usize,
    next_heap_seq: u64,
    approx_bytes: usize,
    /// While this is held the buffer keeps what it takes to come back here.
    _keeps_journal: Arc<()>,
}

/// What a buffered row was before a change.
#[derive(Debug)]
struct JournalEntry {
    table_id: u32,
    key: Vec<u8>,
    prev: Option<RowMutation>,
}

impl WriteBufferSavepoint {
    /// Where the changes after it begin, for [`TxWriteBuffer::first_changes`].
    pub fn mark(&self) -> usize {
        self.journal_len
    }
}

impl JournalEntry {
    fn approx_bytes(&self) -> usize {
        self.prev
            .as_ref()
            .map_or(32 + self.key.len(), |m| m.approx_bytes(self.key.len()))
    }
}

/// A key range as the index scans take it.
#[derive(Clone, Copy, Debug)]
pub struct KeyBounds<'a> {
    pub start: Option<&'a [u8]>,
    pub start_inc: bool,
    pub end: Option<&'a [u8]>,
    pub end_inc: bool,
}

impl KeyBounds<'_> {
    fn contains(&self, key: &[u8]) -> bool {
        self.start
            .is_none_or(|s| key > s || (self.start_inc && key == s))
            && !self.is_past(key)
    }

    fn is_past(&self, key: &[u8]) -> bool {
        self.end
            .is_some_and(|e| key > e || (!self.end_inc && key == e))
    }
}

/// `(table_id, index position, whether its keys carry the row's place)`.
type IndexId = (u32, usize, bool);

/// Buffered rows looked through one by one before an index is kept for them.
const SCANNED_BUFFER_ROWS: usize = 64;

/// The buffered rows of one table in the order of one of its indexes, kept in step with the
/// writes. Without it a transaction slows down with every row it has written.
#[derive(Debug)]
struct BufferedIndex {
    schema: Arc<TableSchema>,
    /// `None` for an index of the indexed columns alone, without the row's place behind them.
    layout_mode: Option<TableLayoutMode>,
    /// `(index key, row key)`.
    keys: BTreeSet<(Vec<u8>, Vec<u8>)>,
}

fn buffered_index_key(
    schema: &TableSchema,
    layout_mode: Option<TableLayoutMode>,
    idx_pos: usize,
    row_key: &[u8],
    row: &[Value],
) -> Result<Vec<u8>, StorageError> {
    let idx = &schema.indexes[idx_pos];
    let Some(layout_mode) = layout_mode else {
        return encode_index_prefix_for_def(schema, idx, row).map(|(prefix, _)| prefix);
    };
    // Rows that have no row id yet all sort as row 0.
    let row_id = (layout_mode == TableLayoutMode::RowId).then(|| match row_key.len() {
        8 => decode_u64_key(row_key).unwrap_or(0),
        _ => 0,
    });
    build_secondary_index_key_for_def(layout_mode, schema, idx, row, row_id).map(|(key, _, _)| key)
}

/// Private per-transaction logical row overlay enabling concurrent multi-statement transactions
/// without holding global storage locks or 8 KiB page buffers across TCP round-trips.
#[derive(Debug)]
pub struct TxWriteBuffer {
    tables: BTreeMap<u32, BTreeMap<Vec<u8>, RowMutation>>,
    next_heap_seq: u64,
    pub approx_bytes: usize,
    pub max_bytes: usize,
    savepoint: Option<LogicalStatementSavepoint>,
    /// Changes to undo, for the open statement and for SQL savepoints.
    journal: Vec<JournalEntry>,
    journal_bytes: usize,
    /// Cloned into every live [`WriteBufferSavepoint`].
    journal_users: Arc<()>,
    /// Built when first asked for.
    indexes: Mutex<HashMap<IndexId, BufferedIndex>>,
    /// Size of all rows kept for [`RowMutation::Upsert::replaces`]. It does not count for `max_bytes`.
    replaced_bytes: usize,
    /// The rows are values of the session, seen with these settings.
    settings: RowSettings,
    memory: Charge,
}

/// Largest total size of the replaced rows that a transaction keeps, to not read them again.
const MAX_REPLACED_ROW_BYTES: usize = 8 << 20;

impl Default for TxWriteBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_WRITE_BUF_BYTES)
    }
}

impl TxWriteBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            tables: BTreeMap::new(),
            next_heap_seq: 1,
            approx_bytes: 0,
            max_bytes: max_bytes.max(1024),
            savepoint: None,
            journal: Vec::new(),
            journal_bytes: 0,
            journal_users: Arc::new(()),
            indexes: Mutex::new(HashMap::new()),
            replaced_bytes: 0,
            memory: crate::memory::server_charge(),
            settings: RowSettings::of(stmt_env::get()),
        }
    }

    /// Whether the rows were written with other settings than those of the running statement.
    pub(crate) fn has_other_settings(&mut self) -> bool {
        let current = RowSettings::of(stmt_env::get());
        if self.tables.is_empty() && self.journal.is_empty() {
            self.settings = current;
        }
        self.settings != current
    }

    /// Makes the rows what the running statement sees, as its settings are other ones than those
    /// they were written with. On an error they stay as they were.
    pub(crate) fn follow_settings<'a>(
        &mut self,
        schema_of: impl Fn(u32) -> Option<&'a TableSchema>,
    ) -> Result<(), StorageError> {
        let from = self.settings;
        let convert = |table_id: u32, row: &[Value]| {
            let schema = schema_of(table_id).ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table_id {table_id}"),
            })?;
            from.convert(schema, row)
        };
        let mut converted = Vec::new();
        for (table_id, mutation) in self.mutations() {
            if let RowMutation::Upsert { row, .. } = mutation {
                converted.push(convert(table_id, row)?);
            }
        }

        let buffered = self.tables.values_mut().flat_map(BTreeMap::values_mut);
        let kept = self.journal.iter_mut().filter_map(|e| e.prev.as_mut());
        let mut converted = converted.into_iter();
        for mutation in buffered.chain(kept) {
            if let RowMutation::Upsert { row, replaces, .. } = mutation
                && let Some(new) = converted.next()
            {
                *row = new;
                // It is in stored form, which the new values may not be. The commit reads it again.
                *replaces = None;
            }
        }
        self.replaced_bytes = 0;
        self.indexes
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.settings = RowSettings::of(stmt_env::get());
        Ok(())
    }

    /// The buffered rows, then those that the journal keeps, with their tables.
    fn mutations(&self) -> impl Iterator<Item = (u32, &RowMutation)> {
        let buffered = self
            .tables
            .iter()
            .flat_map(|(&t, rows)| rows.values().map(move |m| (t, m)));
        let kept = self
            .journal
            .iter()
            .filter_map(|e| Some((e.table_id, e.prev.as_ref()?)));
        buffered.chain(kept)
    }

    pub fn is_empty(&self) -> bool {
        self.tables.values().all(BTreeMap::is_empty)
    }

    /// Captures a reusable snapshot of all buffered writes for SQL `SAVEPOINT`.
    pub fn capture_savepoint(&self) -> WriteBufferSavepoint {
        WriteBufferSavepoint {
            journal_len: self.journal.len(),
            next_heap_seq: self.next_heap_seq,
            approx_bytes: self.approx_bytes,
            _keeps_journal: Arc::clone(&self.journal_users),
        }
    }

    /// Restores buffered writes to a previously captured SQL `SAVEPOINT`.
    pub fn restore_savepoint(&mut self, sp: &WriteBufferSavepoint) {
        self.undo_to(sp.journal_len);
        self.next_heap_seq = sp.next_heap_seq;
        self.approx_bytes = sp.approx_bytes;
        self.savepoint = None;
    }

    fn has_savepoints(&self) -> bool {
        Arc::strong_count(&self.journal_users) > 1
    }

    /// Takes back every change after the first `journal_len`, newest first.
    fn undo_to(&mut self, journal_len: usize) {
        while self.journal.len() > journal_len {
            let Some(entry) = self.journal.pop() else {
                break;
            };
            self.journal_bytes = self.journal_bytes.saturating_sub(entry.approx_bytes());
            self.put(entry.table_id, entry.key, entry.prev);
        }
    }

    fn forget_journal_if_unused(&mut self) {
        if !self.has_savepoints() {
            self.journal = Vec::new();
            self.journal_bytes = 0;
        }
    }

    /// Sets or removes a buffered row, keeping the indexes in step. Returns what was there.
    fn put(
        &mut self,
        table_id: u32,
        key: Vec<u8>,
        new: Option<RowMutation>,
    ) -> Option<RowMutation> {
        let indexes = self
            .indexes
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let indexed = indexes.keys().any(|&(t, ..)| t == table_id);
        let index_key = indexed.then(|| key.clone());
        let prev = match new {
            Some(m) => self.tables.entry(table_id).or_default().insert(key, m),
            None => {
                let table = self.tables.get_mut(&table_id);
                let removed = table.and_then(|t| t.remove(&key));
                if self.tables.get(&table_id).is_some_and(BTreeMap::is_empty) {
                    self.tables.remove(&table_id);
                }
                removed
            }
        };
        if let Some(key) = index_key {
            let new = self.tables.get(&table_id).and_then(|t| t.get(&key));
            // An index that cannot follow is dropped, and rebuilt when next needed.
            indexes.retain(|&(t, idx_pos, _), index| {
                if t != table_id {
                    return true;
                }
                let key_of = |row: &[Value]| {
                    buffered_index_key(&index.schema, index.layout_mode, idx_pos, &key, row)
                };
                if let Some(RowMutation::Upsert { row, .. }) = &prev {
                    let Ok(old) = key_of(row) else { return false };
                    index.keys.remove(&(old, key.clone()));
                }
                if let Some(RowMutation::Upsert { row, .. }) = new {
                    let Ok(added) = key_of(row) else { return false };
                    index.keys.insert((added, key.clone()));
                }
                true
            });
        }
        prev
    }

    /// Keys of the buffered rows whose indexed columns encode to exactly `prefix`.
    pub fn keys_with_prefix(
        &self,
        table_id: u32,
        idx_pos: usize,
        schema: &TableSchema,
        prefix: &[u8],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let exactly = KeyBounds {
            start: Some(prefix),
            start_inc: true,
            end: Some(prefix),
            end_inc: true,
        };
        self.keys_in_bounds(table_id, Some(idx_pos), schema, None, exactly)
    }

    /// Keys of the buffered rows of a table that fall in `bounds`: of index `idx_pos`, or of the
    /// primary key when there is none. Deleted rows are not listed.
    pub fn keys_in_bounds(
        &self,
        table_id: u32,
        idx_pos: Option<usize>,
        schema: &TableSchema,
        layout_mode: Option<TableLayoutMode>,
        bounds: KeyBounds<'_>,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let Some(rows) = self.tables.get(&table_id) else {
            return Ok(Vec::new());
        };
        let Some(idx_pos) = idx_pos else {
            let from = bounds.start.map_or(Bound::Unbounded, Bound::Included);
            return Ok(rows
                .range::<[u8], _>((from, Bound::Unbounded))
                .take_while(|(key, _)| !bounds.is_past(key))
                .filter(|(key, m)| bounds.contains(key) && matches!(m, RowMutation::Upsert { .. }))
                .map(|(key, _)| key.clone())
                .collect());
        };
        let upserts = || {
            rows.iter().filter_map(|(key, m)| match m {
                RowMutation::Upsert { row, .. } => Some((key, row)),
                RowMutation::Delete => None,
            })
        };
        let key_of =
            |key: &[u8], row: &[Value]| buffered_index_key(schema, layout_mode, idx_pos, key, row);
        if rows.len() <= SCANNED_BUFFER_ROWS {
            let mut found = Vec::new();
            for (key, row) in upserts() {
                if bounds.contains(&key_of(key, row)?) {
                    found.push(key.clone());
                }
            }
            return Ok(found);
        }
        let mut indexes = self.indexes.lock().unwrap_or_else(PoisonError::into_inner);
        let index = match indexes.entry((table_id, idx_pos, layout_mode.is_some())) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let mut keys = BTreeSet::new();
                for (key, row) in upserts() {
                    keys.insert((key_of(key, row)?, key.clone()));
                }
                entry.insert(BufferedIndex {
                    schema: Arc::new(schema.clone()),
                    layout_mode,
                    keys,
                })
            }
        };
        let from = (bounds.start.unwrap_or_default().to_vec(), Vec::new());
        Ok(index
            .keys
            .range(from..)
            .take_while(|(index_key, _)| !bounds.is_past(index_key))
            .filter(|(index_key, _)| bounds.contains(index_key))
            .map(|(_, key)| key.clone())
            .collect())
    }

    pub fn has_table_writes(&self, table_id: u32) -> bool {
        self.tables.get(&table_id).is_some_and(|m| !m.is_empty())
    }

    pub fn table_mutations(&self, table_id: u32) -> Option<&BTreeMap<Vec<u8>, RowMutation>> {
        self.tables.get(&table_id)
    }

    pub fn tables(&self) -> &BTreeMap<u32, BTreeMap<Vec<u8>, RowMutation>> {
        &self.tables
    }

    /// Gives up the buffer for its rows.
    pub fn into_tables(self) -> BTreeMap<u32, BTreeMap<Vec<u8>, RowMutation>> {
        self.tables
    }

    pub fn get_mutation(&self, table_id: u32, key: &[u8]) -> Option<&RowMutation> {
        let rows = self.tables.get(&table_id)?;
        // Statements mostly come to the rows in the order of their keys.
        let (last, mutation) = rows.last_key_value()?;
        match key.cmp(last) {
            std::cmp::Ordering::Greater => None,
            std::cmp::Ordering::Equal => Some(mutation),
            std::cmp::Ordering::Less => rows.get(key),
        }
    }

    /// Starts an O(touched-rows) statement savepoint for atomic statement-level rollback.
    pub fn begin_statement(&mut self) {
        self.savepoint = Some(LogicalStatementSavepoint {
            journal_len: self.journal.len(),
            prev_approx_bytes: self.approx_bytes,
            prev_next_heap_seq: self.next_heap_seq,
            was_empty: self.is_empty() && !self.has_savepoints(),
            stmt_acquired_locks: Vec::new(),
        });
    }

    /// Records a lock newly acquired during the active statement so statement rollback releases it.
    pub fn record_stmt_lock(&mut self, key: LockKey) {
        if let Some(sp) = &mut self.savepoint {
            sp.stmt_acquired_locks.push(key);
        }
    }

    /// Removes a previously recorded statement lock after it has been explicitly released early.
    pub fn unrecord_stmt_lock(&mut self, key: &LockKey) {
        if let Some(sp) = &mut self.savepoint
            && let Some(pos) = sp.stmt_acquired_locks.iter().rposition(|k| k == key)
        {
            sp.stmt_acquired_locks.swap_remove(pos);
        }
    }

    /// Finalizes the active statement savepoint (locks remain held until tx COMMIT/ROLLBACK).
    pub fn commit_statement(&mut self) {
        self.savepoint = None;
        self.forget_journal_if_unused();
    }

    /// Where the changes of the active statement begin, for [`Self::first_changes`].
    pub fn statement_mark(&self) -> Option<usize> {
        let savepoint = self.savepoint.as_ref()?;
        (!savepoint.was_empty).then_some(savepoint.journal_len)
    }

    /// Keys of the rows of a table that were as committed at `mark`, or at the start of the
    /// transaction, and are not any more.
    pub fn first_changes(&self, table_id: u32, mark: Option<usize>) -> Vec<Vec<u8>> {
        let committed = |key: &&Vec<u8>| !is_synthetic_heap_key(key);
        match mark {
            Some(mark) => (self.journal.iter().skip(mark))
                .filter(|entry| entry.table_id == table_id && entry.prev.is_none())
                .map(|entry| &entry.key)
                .filter(committed)
                .cloned()
                .collect(),
            None => (self.tables.get(&table_id).into_iter())
                .flat_map(BTreeMap::keys)
                .filter(committed)
                .cloned()
                .collect(),
        }
    }

    /// Undoes the changes of the active statement so that it can run again. It keeps its locks.
    pub fn restart_statement(&mut self) {
        if let Some(sp) = self.savepoint.take() {
            self.undo_statement(&sp);
            self.savepoint = Some(sp);
        }
    }

    fn undo_statement(&mut self, sp: &LogicalStatementSavepoint) {
        if sp.was_empty {
            self.tables.clear();
            self.indexes
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            self.journal.clear();
            self.journal_bytes = 0;
        } else {
            self.undo_to(sp.journal_len);
        }
        self.approx_bytes = sp.prev_approx_bytes;
        self.next_heap_seq = sp.prev_next_heap_seq;
    }

    /// Rolls back ONLY the changes and newly-acquired locks of the failing statement, keeping all
    /// earlier statements in the same transaction completely intact.
    pub fn rollback_statement(&mut self, tx_id: u64, lock_mgr: &RowLockManager) {
        let Some(sp) = self.savepoint.take() else {
            return;
        };
        self.undo_statement(&sp);
        self.forget_journal_if_unused();
        for lk in sp.stmt_acquired_locks.iter().rev() {
            lock_mgr.release_key(tx_id, lk);
        }
    }

    /// Buffers an `Upsert` for `(table_id, key)`.
    pub fn record_upsert(
        &mut self,
        table_id: u32,
        key: Vec<u8>,
        row: Vec<Value>,
        is_synthetic_heap: bool,
    ) -> Result<(), SqlError> {
        let new_mut = RowMutation::Upsert {
            row,
            is_synthetic_heap,
            replaces: None,
        };
        self.apply_mutation(table_id, key, Some(new_mut))
    }

    /// Buffers the update of a row that is in the table, or already buffered. The transaction has
    /// held the exclusive lock on it since `old_row` was read, and `old_row` is in stored form.
    pub fn record_update(
        &mut self,
        table_id: u32,
        key: Vec<u8>,
        old_row: Vec<Value>,
        row: Vec<Value>,
    ) -> Result<(), SqlError> {
        let is_synthetic_heap = is_synthetic_heap_key(&key);
        let replaces = match self.get_mutation(table_id, &key) {
            Some(_) => None,
            None => self.keep_replaced(old_row),
        };
        let new_mut = RowMutation::Upsert {
            row,
            is_synthetic_heap,
            replaces,
        };
        self.apply_mutation(table_id, key, Some(new_mut))
    }

    /// `old_row`, to be kept for [`RowMutation::Upsert::replaces`], unless that takes too much.
    fn keep_replaced(&mut self, old_row: Vec<Value>) -> Option<Vec<Value>> {
        let bytes = self.replaced_bytes + estimate_row_bytes(&old_row);
        (bytes <= MAX_REPLACED_ROW_BYTES).then(|| {
            self.replaced_bytes = bytes;
            old_row
        })
    }

    /// Buffers many rows of a table, each with a key of its own: with the row that it replaces as
    /// [`Self::record_update`] takes it, or without one as [`Self::record_upsert`] does. Where
    /// none of the table is buffered yet and nothing has to be kept to take the rows back, their
    /// tree is built at once, which takes much less than to put them in one by one.
    pub fn record_rows(
        &mut self,
        table_id: u32,
        rows: impl IntoIterator<Item = (Vec<u8>, Vec<Value>, Option<Vec<Value>>)>,
    ) -> Result<(), SqlError> {
        let indexes = self
            .indexes
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let indexed = indexes.keys().any(|&(t, ..)| t == table_id);
        if indexed || self.tables.contains_key(&table_id) || self.keeps_journal() {
            for (key, row, old_row) in rows {
                match old_row {
                    Some(old_row) => self.record_update(table_id, key, old_row, row)?,
                    None => {
                        let is_synthetic_heap = is_synthetic_heap_key(&key);
                        self.record_upsert(table_id, key, row, is_synthetic_heap)?;
                    }
                }
            }
            return Ok(());
        }
        let mut counted = Ok(());
        let buffered: BTreeMap<Vec<u8>, RowMutation> = rows
            .into_iter()
            .map_while(|(key, row, old_row)| {
                let mutation = RowMutation::Upsert {
                    row,
                    is_synthetic_heap: is_synthetic_heap_key(&key),
                    replaces: old_row.and_then(|old| self.keep_replaced(old)),
                };
                let projected = self
                    .approx_bytes
                    .saturating_add(mutation.approx_bytes(key.len()));
                counted = self.count_bytes(projected);
                counted.is_ok().then(|| {
                    self.approx_bytes = projected;
                    (key, mutation)
                })
            })
            .collect();
        if !buffered.is_empty() {
            self.tables.insert(table_id, buffered);
        }
        counted
    }

    /// Whether a change has to be noted in the journal, to be taken back.
    fn keeps_journal(&self) -> bool {
        let can_fail = self.savepoint.as_ref().is_some_and(|sp| !sp.was_empty);
        can_fail || self.has_savepoints()
    }

    /// Counts the buffer as `projected` bytes of rows against the limits.
    fn count_bytes(&mut self, projected: usize) -> Result<(), SqlError> {
        // What SQL savepoints keep alive counts too.
        let kept = if self.has_savepoints() {
            self.journal_bytes
        } else {
            0
        };
        // For the server, with what the maps and the allocator add, and the replaced rows.
        let held = projected.saturating_add(kept);
        self.memory
            .grow_to(held.saturating_add(held / 4 + self.replaced_bytes))?;
        if projected.saturating_add(kept) > self.max_bytes {
            return Err(SqlError::from(StorageError::TransactionTooLarge {
                dirty_pages: projected.div_ceil(8192),
                max_pages: self.max_bytes.div_ceil(8192),
            }));
        }
        Ok(())
    }

    /// Allocates a tx-local synthetic key (see [`synthetic_heap_seq`]) for an uncommitted heap-table
    /// `INSERT` and buffers it.
    pub fn record_synthetic_heap_insert(
        &mut self,
        table_id: u32,
        row: Vec<Value>,
    ) -> Result<Vec<u8>, SqlError> {
        let seq = self.next_heap_seq;
        self.next_heap_seq = self.next_heap_seq.saturating_add(1);
        let tag = synthetic_key_tag();
        let mut key = Vec::with_capacity(tag.len() + 8);
        key.extend_from_slice(tag);
        key.extend_from_slice(&seq.to_be_bytes());
        self.record_upsert(table_id, key.clone(), row, true)?;
        Ok(key)
    }

    /// Buffers a `Delete` for `(table_id, key)`. For synthetic heap keys inserted in the same tx,
    /// removes the pending synthetic insert outright instead of recording a tombstone.
    pub fn record_delete(&mut self, table_id: u32, key: Vec<u8>) -> Result<(), SqlError> {
        let is_synthetic = matches!(
            self.get_mutation(table_id, &key),
            Some(RowMutation::Upsert {
                is_synthetic_heap: true,
                ..
            })
        );
        if is_synthetic {
            self.apply_mutation(table_id, key, None)
        } else {
            self.apply_mutation(table_id, key, Some(RowMutation::Delete))
        }
    }

    fn apply_mutation(
        &mut self,
        table_id: u32,
        key: Vec<u8>,
        new_val: Option<RowMutation>,
    ) -> Result<(), SqlError> {
        let new_bytes = new_val.as_ref().map_or(0, |m| m.approx_bytes(key.len()));
        let old_bytes = self
            .get_mutation(table_id, &key)
            .map_or(0, |m| m.approx_bytes(key.len()));
        let projected = self
            .approx_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        self.count_bytes(projected)?;

        if self.keeps_journal() {
            let prev = self.put(table_id, key.clone(), new_val);
            let entry = JournalEntry {
                table_id,
                key,
                prev,
            };
            self.journal_bytes += entry.approx_bytes();
            self.journal.push(entry);
        } else {
            self.put(table_id, key, new_val);
        }
        self.approx_bytes = projected;
        Ok(())
    }
}

/// Starts the synthetic keys, behind all row ids. A primary key can be any bytes, so no value of one
/// may be known to look like this.
fn synthetic_key_tag() -> &'static [u8; 17] {
    static TAG: OnceLock<[u8; 17]> = OnceLock::new();
    TAG.get_or_init(|| {
        let mut tag = [0xFF; 17];
        for half in tag[1..].as_chunks_mut::<8>().0 {
            half.copy_from_slice(&RandomState::new().hash_one(0u8).to_be_bytes());
        }
        tag
    })
}

/// The number of a row that the transaction has added to a table without a primary key, from its
/// synthetic key. It gets its row id at commit.
pub fn synthetic_heap_seq(key: &[u8]) -> Option<u64> {
    let seq = key.strip_prefix(synthetic_key_tag())?;
    seq.try_into().map(u64::from_be_bytes).ok()
}

/// Whether `key` is that of a new row that has no row id yet.
pub fn is_synthetic_heap_key(key: &[u8]) -> bool {
    synthetic_heap_seq(key).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: i32, qty: i32) -> Vec<Value> {
        vec![Value::Int(id), Value::Int(qty)]
    }

    #[test]
    fn snapshot_resolution_and_full_reclamation_to_zero_bytes() {
        let mvcc = Arc::new(MvccVersionStore::new());
        let k1 = 1i32.to_be_bytes().to_vec();

        // Commit seq 1: insert row (1, 100)
        mvcc.stage_commit(
            10,
            vec![BeforeImage {
                table_id: 1,
                key: k1.clone(),
                prev_row: None,
            }],
        );
        mvcc.publish_synced_lsns(&[10]);
        assert_eq!(mvcc.visible_seq(), 1);
        assert_eq!(mvcc.metrics().retained_undo_entries, 0);
        assert_eq!(mvcc.metrics().retained_undo_bytes, 0);

        // Pin old snapshot at seq 1 (sees qty = 100)
        let snap1 = mvcc.register_snapshot();
        assert_eq!(snap1.snap_seq(), 1);

        // Run 50 updates under pinned snapshot
        for i in 0..50i32 {
            let lsn = 20 + i as u64;
            mvcc.stage_commit(
                lsn,
                vec![BeforeImage {
                    table_id: 1,
                    key: k1.clone(),
                    prev_row: Some(row(1, 100 - i)),
                }],
            );
            mvcc.publish_synced_lsns(&[lsn]);
        }

        let m = mvcc.metrics();
        assert_eq!(m.active_snapshots, 1);
        assert_eq!(m.retained_undo_entries, 50);
        assert!(m.retained_undo_bytes > 0);

        // snap1 still resolves to exact initial row (1, 100)!
        match mvcc.resolve_version(1, &k1, snap1.snap_seq()) {
            VersionLookup::Historical(Some(r)) => assert_eq!(r, row(1, 100)),
            other => panic!("expected Historical(Some(100)), got {other:?}"),
        }

        // Fresh snapshot sees UseCurrent (latest committed = 50)
        let snap_now = mvcc.register_snapshot();
        assert!(!mvcc.table_has_changes_after(1, snap_now.snap_seq()));
        assert!(matches!(
            mvcc.resolve_version(1, &k1, snap_now.snap_seq()),
            VersionLookup::UseCurrent
        ));

        // Drop old snapshot -> immediate full reclamation!
        drop(snap1);
        drop(snap_now);
        let m_after = mvcc.metrics();
        assert_eq!(m_after.active_snapshots, 0);
        assert_eq!(m_after.retained_chains, 0);
        assert_eq!(m_after.retained_undo_entries, 0);
        assert_eq!(m_after.retained_undo_bytes, 0);
    }

    #[test]
    fn rows_added_together_are_hidden_from_older_snapshots() {
        let mvcc = Arc::new(MvccVersionStore::new());
        let image = |key: &[u8], prev_row| BeforeImage {
            table_id: 1,
            key: key.to_vec(),
            prev_row,
        };
        let lookup = |key: &[u8], seq| match mvcc.resolve_version(1, key, seq) {
            VersionLookup::UseCurrent => "current".to_owned(),
            VersionLookup::Historical(row) => format!("{row:?}"),
        };
        let gone = format!("{:?}", None::<Vec<Value>>);
        let before = mvcc.register_snapshot();
        // Row `b` was there, and is deleted before it is added again.
        mvcc.commit_immediate(vec![image(b"b", Some(row(2, 2)))]);
        let deleted = mvcc.register_snapshot();
        let mut added = AddedRows::new(1);
        for key in [&b"a"[..], b"b", b"cc"] {
            added.push(key);
        }
        mvcc.stage_commit_adding(9, Vec::new(), Some(added));
        assert_eq!(lookup(b"a", deleted.snap_seq()), gone);
        // Nobody sees it before it is published.
        assert_eq!(mvcc.visible_seq(), deleted.snap_seq());
        mvcc.publish_synced_lsns(&[9]);
        let after = mvcc.register_snapshot();
        mvcc.commit_immediate(vec![image(b"a", Some(row(1, 1)))]);
        assert_eq!(lookup(b"a", before.snap_seq()), gone);
        assert_eq!(
            lookup(b"b", before.snap_seq()),
            format!("{:?}", Some(row(2, 2)))
        );
        assert_eq!(lookup(b"b", deleted.snap_seq()), gone);
        assert_eq!(
            lookup(b"a", after.snap_seq()),
            format!("{:?}", Some(row(1, 1)))
        );
        assert_eq!(lookup(b"b", after.snap_seq()), "current");
        assert_eq!(lookup(b"c", before.snap_seq()), "current");
        let mut delta = mvcc.historical_table_delta(1, deleted.snap_seq());
        delta.sort_by(|a, b| a.0.cmp(&b.0));
        let keys: Vec<_> = delta
            .iter()
            .map(|(key, row)| (key.as_slice(), row))
            .collect();
        assert_eq!(keys, [(&b"a"[..], &None), (b"b", &None), (b"cc", &None)]);
        drop((before, deleted, after));
        assert_eq!(mvcc.metrics().retained_undo_bytes, 0);
        assert_eq!(mvcc.metrics().retained_undo_entries, 0);
        assert!(mvcc.has_no_retained_versions());

        // A commit that is given up leaves nothing.
        let mut added = AddedRows::new(1);
        added.push(b"x");
        mvcc.stage_commit_adding(10, Vec::new(), Some(added));
        mvcc.rollback_all_staged();
        assert!(mvcc.has_no_retained_versions());
        assert_eq!(mvcc.metrics().retained_undo_bytes, 0);
    }

    #[test]
    fn elr_staged_commit_invisible_until_publish_and_unwinds_on_disk_full() {
        let mvcc = Arc::new(MvccVersionStore::new());
        let k1 = 1i32.to_be_bytes().to_vec();

        // Base published state at seq 1
        mvcc.stage_commit(
            10,
            vec![BeforeImage {
                table_id: 1,
                key: k1.clone(),
                prev_row: None,
            }],
        );
        mvcc.publish_synced_lsns(&[10]);

        // Stage two ELR commits (lsn 20 & lsn 30) WITHOUT publishing!
        mvcc.stage_commit(
            20,
            vec![BeforeImage {
                table_id: 1,
                key: k1.clone(),
                prev_row: Some(row(1, 100)),
            }],
        );
        mvcc.stage_commit(
            30,
            vec![BeforeImage {
                table_id: 1,
                key: k1.clone(),
                prev_row: Some(row(1, 90)),
            }],
        );

        // visible_seq MUST remain 1 (zero dirty reads!)
        assert_eq!(mvcc.visible_seq(), 1);
        assert!(!mvcc.table_has_changes_after(1, 1));
        assert_eq!(mvcc.metrics().staged_commits, 2);

        // AbortDiskFull unwinds BOTH staged commits cleanly!
        mvcc.rollback_all_staged();
        assert_eq!(mvcc.visible_seq(), 1);
        assert_eq!(mvcc.metrics().staged_commits, 0);
        assert_eq!(mvcc.metrics().retained_undo_entries, 0);
        assert_eq!(mvcc.metrics().retained_undo_bytes, 0);
        assert_eq!(mvcc.metrics().max_undo_bytes, DEFAULT_MAX_UNDO_BYTES);

        let custom = MvccVersionStore::with_max_undo_bytes(16_384);
        assert_eq!(custom.metrics().max_undo_bytes, 16_384);
    }

    fn replaced(key: &[u8], qty: i32) -> BeforeImage {
        BeforeImage {
            table_id: 1,
            key: key.to_vec(),
            prev_row: Some(row(1, qty)),
        }
    }

    /// The quantity of row `key` in `seq`, or `None` if that is the latest one.
    fn qty_at(mvcc: &MvccVersionStore, key: &[u8], seq: u64) -> Option<i32> {
        match mvcc.resolve_version(1, key, seq) {
            VersionLookup::UseCurrent => None,
            VersionLookup::Historical(Some(row)) => match row[1] {
                Value::Int(qty) => Some(qty),
                ref other => panic!("{other:?}"),
            },
            VersionLookup::Historical(None) => panic!("the row was there"),
        }
    }

    fn assert_no_versions(mvcc: &MvccVersionStore) {
        assert!(mvcc.has_no_retained_versions());
        let m = mvcc.metrics();
        assert_eq!(
            (
                m.retained_chains,
                m.retained_undo_entries,
                m.retained_undo_bytes
            ),
            (0, 0, 0)
        );
    }

    // `metrics` and every lookup index the blocks, so the tests ask for neither before the point
    // that they are about.
    #[test]
    fn a_snapshot_opened_before_publishing_sees_what_unindexed_commits_replace() {
        let mvcc = Arc::new(MvccVersionStore::new());
        mvcc.stage_commit(10, vec![replaced(b"a", 1)]);
        mvcc.stage_commit(20, vec![replaced(b"a", 2), replaced(b"b", 3)]);
        mvcc.stage_commit(30, vec![replaced(b"a", 4)]);
        mvcc.publish_synced_lsns(&[10]);
        // Nothing is read before the next publish: a read would index the blocks by itself.
        let first = mvcc.register_snapshot();
        mvcc.publish_synced_lsns(&[20, 30]);
        assert_eq!(qty_at(&mvcc, b"a", first.snap_seq()), Some(2));
        assert_eq!(qty_at(&mvcc, b"b", first.snap_seq()), Some(3));
        let last = mvcc.register_snapshot();
        assert_eq!(qty_at(&mvcc, b"a", last.snap_seq()), None);
        drop((first, last));
        assert_no_versions(&mvcc);

        // Published before anybody asked for them: nothing is left.
        mvcc.stage_commit(40, vec![replaced(b"a", 5)]);
        mvcc.publish_synced_lsns(&[40]);
        assert_no_versions(&mvcc);
    }

    #[test]
    fn a_read_without_a_snapshot_finds_what_unindexed_commits_replace() {
        let mvcc = Arc::new(MvccVersionStore::new());
        mvcc.stage_commit(10, vec![replaced(b"a", 1)]);
        mvcc.stage_commit(20, vec![replaced(b"a", 2)]);
        mvcc.publish_synced_lsns(&[10]);
        assert_eq!(qty_at(&mvcc, b"a", mvcc.visible_seq()), Some(2));
        mvcc.publish_synced_lsns(&[20]);
        assert_no_versions(&mvcc);
    }

    #[test]
    fn a_delta_counts_the_bytes_of_unindexed_commits_once() {
        let mvcc = Arc::new(MvccVersionStore::new());
        mvcc.stage_commit(10, vec![replaced(b"a", 1), replaced(b"b", 2)]);
        let mut delta = mvcc.historical_table_delta(1, 0);
        delta.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            delta,
            [
                (b"a".to_vec(), Some(row(1, 1))),
                (b"b".to_vec(), Some(row(1, 2)))
            ]
        );
        let m = mvcc.metrics();
        assert_eq!((m.retained_chains, m.retained_undo_entries), (2, 2));
        let one = estimate_undo_entry_bytes(1, &Some(row(1, 1)));
        assert_eq!(m.retained_undo_bytes, 2 * one);
        mvcc.publish_synced_lsns(&[10]);
        assert_no_versions(&mvcc);
    }

    #[test]
    fn giving_up_staged_commits_leaves_nothing_of_unindexed_ones() {
        let mvcc = Arc::new(MvccVersionStore::new());
        mvcc.stage_commit(10, vec![replaced(b"a", 1)]);
        mvcc.stage_commit(20, vec![replaced(b"a", 2)]);
        mvcc.rollback_all_staged();
        assert_no_versions(&mvcc);
        assert_eq!(mvcc.staged_seq(), 0);

        // Indexed and unindexed commits together.
        mvcc.stage_commit(30, vec![replaced(b"a", 1)]);
        let snapshot = mvcc.register_snapshot();
        mvcc.stage_commit(40, vec![replaced(b"a", 2)]);
        drop(snapshot);
        mvcc.stage_commit(50, vec![replaced(b"a", 3), replaced(b"b", 4)]);
        mvcc.publish_synced_lsns(&[30]);
        mvcc.rollback_all_staged();
        assert_eq!(mvcc.visible_seq(), 1);
        assert_no_versions(&mvcc);

        // The next commit takes the sequence of the first one that was given up.
        let snapshot = mvcc.register_snapshot();
        mvcc.stage_commit(60, vec![replaced(b"a", 5)]);
        mvcc.publish_synced_lsns(&[60]);
        assert_eq!(qty_at(&mvcc, b"a", snapshot.snap_seq()), Some(5));
        drop(snapshot);
        assert_no_versions(&mvcc);
    }

    #[test]
    fn rows_recorded_together_are_buffered_like_one_by_one() {
        let key = |i: i32| i.to_be_bytes().to_vec();
        let updates = || (1..=50).map(|i| (key(i), row(i, i + 1), Some(row(i, i))));
        let inserts = || (51..=60).map(|i| (key(i), row(i, i), None));
        let mut together = TxWriteBuffer::default();
        let mut one_by_one = TxWriteBuffer::default();
        for buffer in [&mut together, &mut one_by_one] {
            buffer.begin_statement();
        }
        together.record_rows(1, updates()).unwrap();
        together.record_rows(2, inserts()).unwrap();
        for (key, new, old) in updates() {
            one_by_one.record_update(1, key, old.unwrap(), new).unwrap();
        }
        for (key, new, _) in inserts() {
            one_by_one.record_upsert(2, key, new, false).unwrap();
        }
        let seen =
            |b: &TxWriteBuffer| (format!("{:?}", b.tables), b.approx_bytes, b.replaced_bytes);
        assert_eq!(seen(&together), seen(&one_by_one));

        // The next statement has to be able to take its rows back.
        together.commit_statement();
        together.begin_statement();
        let before = seen(&together);
        together
            .record_rows(1, (1..=3).map(|i| (key(i), row(i, 0), Some(row(i, i + 1)))))
            .unwrap();
        together
            .record_rows(3, (1..=3).map(|i| (key(i), row(i, 0), None)))
            .unwrap();
        together.restart_statement();
        assert_eq!(seen(&together), before);

        // A limit stops at the same row, and the rows before it are there.
        let one = RowMutation::Upsert {
            row: row(1, 1),
            is_synthetic_heap: false,
            replaces: None,
        }
        .approx_bytes(4);
        let mut small = TxWriteBuffer::new(1024);
        let error = small
            .record_rows(1, inserts().cycle().take(100))
            .unwrap_err();
        assert_eq!(error.errno, 1197);
        let mut same = TxWriteBuffer::new(1024);
        let mut kept = 0;
        for (i, (_, new, _)) in inserts().cycle().take(100).enumerate() {
            if same.record_upsert(1, key(i as i32), new, false).is_err() {
                break;
            }
            kept += 1;
        }
        assert_eq!(kept, 1024 / one);
        assert_eq!(small.approx_bytes, same.approx_bytes);
    }

    #[test]
    fn a_waiter_goes_on_once_its_commit_is_published_or_given_up() {
        for give_up in [false, true] {
            let mvcc = Arc::new(MvccVersionStore::new());
            assert_eq!(mvcc.stage_commit(10, Vec::new()), 1);
            assert_eq!(mvcc.stage_commit(20, Vec::new()), 2);
            assert_eq!(mvcc.staged_seq(), 2);
            mvcc.wait_published(0);
            let waiter = {
                let mvcc = Arc::clone(&mvcc);
                std::thread::spawn(move || mvcc.wait_published(2))
            };
            mvcc.publish_synced_lsns(&[10]);
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!waiter.is_finished());
            if give_up {
                mvcc.rollback_all_staged();
            } else {
                mvcc.publish_synced_lsns(&[20]);
            }
            waiter.join().unwrap();
        }
    }
}
