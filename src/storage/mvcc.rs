use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use crate::error::SqlError;
use crate::storage::format::StorageError;
use crate::storage::lock_mgr::{LockKey, RowLockManager};
use crate::types::Value;

/// Default upper bound on retained in-memory MVCC undo history (`512 MiB`, `--max-undo-bytes`).
pub const DEFAULT_MAX_UNDO_BYTES: usize = 512 * 1024 * 1024;

/// Default upper bound on a single transaction's logical write buffer (`8 MiB`).
pub const DEFAULT_MAX_WRITE_BUF_BYTES: usize = 8 * 1024 * 1024;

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

/// Canonical row version key inside `MvccVersionStore`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionKey {
    pub table_id: u32,
    pub key: Vec<u8>,
}

/// Row image captured right before applying a logical write during commit materialization.
#[derive(Clone, Debug)]
pub struct BeforeImage {
    pub table_id: u32,
    pub key: Vec<u8>,
    /// `None` if the row did not exist prior to this commit (an `INSERT`).
    pub prev_row: Option<Vec<Value>>,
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
    keys: Vec<VersionKey>,
    touched_tables: Vec<u32>,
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
    /// Sparse map of rows with retained historical undo entries or in-flight staged versions.
    /// Empties completely back to 0 entries & 0 bytes once all old snapshots close and WAL syncs!
    chains: HashMap<VersionKey, RowVersionChain>,
    /// Per-table set of keys currently present in `chains`, avoiding cross-table scans.
    table_keys: HashMap<u32, HashSet<Vec<u8>>>,
    /// Highest *published* (`<= visible_seq`) commit sequence that modified each table.
    /// Enables O(1) zero-overhead fast path when `snap_seq >= table_published_seq[table_id]`.
    table_published_seq: HashMap<u32, u64>,
    /// Ref-counted active snapshot sequences (`snap_seq -> readers`) for O(1) oldest watermark.
    active_snapshots: BTreeMap<u64, OpenSnapshot>,
    /// FIFO queue of staged-but-not-yet-WAL-synced commits for atomic `Publish` / `AbortDiskFull` transitions.
    staged_undo_queue: VecDeque<StagedCommitRecord>,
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
            table_keys: HashMap::new(),
            table_published_seq: HashMap::new(),
            active_snapshots: BTreeMap::new(),
            staged_undo_queue: VecDeque::new(),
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

    /// Records the row of `before` as commit `commit_seq` found it, and returns its key.
    fn retain_version(
        &mut self,
        before: BeforeImage,
        commit_seq: u64,
        wal_commit_lsn: u64,
    ) -> VersionKey {
        let approx_bytes = estimate_undo_entry_bytes(before.key.len(), &before.prev_row);
        let vk = VersionKey {
            table_id: before.table_id,
            key: before.key,
        };
        self.table_keys
            .entry(vk.table_id)
            .or_default()
            .insert(vk.key.clone());
        let chain = self
            .chains
            .entry(vk.clone())
            .or_insert_with(|| RowVersionChain {
                latest_commit_seq: 0,
                undo: VecDeque::new(),
            });
        chain.undo.push_back(UndoEntry {
            prev_commit_seq: chain.latest_commit_seq,
            prev_row: before.prev_row,
            replaced_at_seq: commit_seq,
            wal_commit_lsn,
            approx_bytes,
        });
        chain.latest_commit_seq = commit_seq;
        self.retained_undo_entries += 1;
        self.retained_undo_bytes += approx_bytes;
        vk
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
        }
    }

    /// Returns the highest durably published commit sequence.
    pub fn visible_seq(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .visible_seq
    }

    /// Returns `true` when there are neither active undo chains nor in-flight staged ELR commits,
    /// meaning `Pager` directly holds the exact committed state at `visible_seq`.
    pub fn has_no_retained_versions(&self) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        st.chains.is_empty() && st.staged_undo_queue.is_empty()
    }

    /// Returns live MVCC snapshot and undo-reclamation metrics.
    pub fn metrics(&self) -> MvccMetrics {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let active_snapshots: usize = st.active_snapshots.values().map(|s| s.readers).sum();
        MvccMetrics {
            visible_seq: st.visible_seq,
            next_commit_seq: st.next_commit_seq,
            active_snapshots,
            retained_chains: st.chains.len(),
            retained_undo_entries: st.retained_undo_entries,
            retained_undo_bytes: st.retained_undo_bytes,
            max_undo_bytes: st.max_undo_bytes,
            staged_commits: st.staged_undo_queue.len(),
        }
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
        let incoming: usize = before_images
            .iter()
            .map(|b| estimate_undo_entry_bytes(b.key.len(), &b.prev_row))
            .fold(0, usize::saturating_add);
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
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let commit_seq = st.next_commit_seq;
        st.next_commit_seq += 1;

        let mut keys = Vec::with_capacity(before_images.len());
        let mut touched_set: HashSet<u32> = HashSet::new();

        for bi in before_images {
            touched_set.insert(bi.table_id);
            keys.push(st.retain_version(bi, commit_seq, wal_commit_lsn));
        }

        let touched_tables: Vec<u32> = touched_set.into_iter().collect();
        st.staged_undo_queue.push_back(StagedCommitRecord {
            wal_commit_lsn,
            commit_seq,
            keys,
            touched_tables,
        });
        commit_seq
    }

    /// Publishes WAL-synced commits under `L2 -> L2.5`, advancing `visible_seq` atomically with
    /// `Pager::apply_committed_batch()` and purging expired undo history.
    pub fn publish_synced_lsns(&self, commit_lsns: &[u64]) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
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
            }
        }
        // When no active snapshots remain, reclaim all newly-published undo immediately -> 0 bytes!
        let budget = if st.active_snapshots.is_empty() {
            None
        } else {
            Some(64)
        };
        purge_locked(&mut st, budget);
    }

    /// Atomically unwinds EVERY un-synced staged commit on `AbortDiskFull` or `Halt` under `L2 -> L2.5`.
    pub fn rollback_all_staged(&self) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let visible_seq = st.visible_seq;
        while let Some(rec) = st.staged_undo_queue.pop_back() {
            for vk in rec.keys {
                let mut remove_chain = false;
                let mut freed_entries = 0usize;
                let mut freed_bytes = 0usize;
                if let Some(chain) = st.chains.get_mut(&vk) {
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
                        remove_chain = true;
                    }
                }
                st.retained_undo_entries = st.retained_undo_entries.saturating_sub(freed_entries);
                st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(freed_bytes);
                if remove_chain {
                    st.chains.remove(&vk);
                    remove_table_key(&mut st.table_keys, vk.table_id, &vk.key);
                }
            }
        }
        st.next_commit_seq = st.visible_seq + 1;
    }

    /// Drops per-table published-sequence metadata after `DROP TABLE` completes under exclusive
    /// schema lock so long-lived servers dropping tables never accumulate stale map entries.
    pub fn remove_table_metadata(&self, table_id: u32) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.table_published_seq.remove(&table_id);
        if let Some(keys) = st.table_keys.remove(&table_id) {
            for key in keys {
                let vk = VersionKey { table_id, key };
                if let Some(chain) = st.chains.remove(&vk) {
                    let freed_bytes: usize = chain.undo.iter().map(|e| e.approx_bytes).sum();
                    st.retained_undo_entries =
                        st.retained_undo_entries.saturating_sub(chain.undo.len());
                    st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(freed_bytes);
                }
            }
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

        let need_undo = !st.active_snapshots.is_empty();
        for bi in before_images {
            let entry = st.table_published_seq.entry(bi.table_id).or_insert(0);
            *entry = (*entry).max(commit_seq);

            if need_undo {
                st.retain_version(bi, commit_seq, 0);
            }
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

    /// Resolves a single row `(table_id, key)` at `snap_seq` in `O(log(chain_len))` time.
    ///
    /// Returns `VersionLookup::Historical(opt_row)` if any commit after `snap_seq` mutated this row,
    /// or `VersionLookup::UseCurrent` if the committed B+ tree row is already exact for `snap_seq`.
    pub fn resolve_version(&self, table_id: u32, key: &[u8], snap_seq: u64) -> VersionLookup {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if st.chains.is_empty() {
            return VersionLookup::UseCurrent;
        }
        let vk = VersionKey {
            table_id,
            key: key.to_vec(),
        };
        let Some(chain) = st.chains.get(&vk) else {
            return VersionLookup::UseCurrent;
        };
        resolve_chain_at(chain, snap_seq)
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
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let Some(keys) = st.table_keys.get(&table_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for key in keys {
            let vk = VersionKey {
                table_id,
                key: key.clone(),
            };
            if let Some(chain) = st.chains.get(&vk)
                && let VersionLookup::Historical(opt_row) = resolve_chain_at(chain, snap_seq)
            {
                out.push((vk.key, opt_row));
            }
        }
        out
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
        st.table_keys.clear();
        st.table_published_seq.clear();
        st.staged_undo_queue.clear();
        st.retained_undo_entries = 0;
        st.retained_undo_bytes = 0;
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

fn remove_table_key(table_keys: &mut HashMap<u32, HashSet<Vec<u8>>>, table_id: u32, key: &[u8]) {
    let mut empty = false;
    if let Some(set) = table_keys.get_mut(&table_id) {
        set.remove(key);
        empty = set.is_empty();
    }
    if empty {
        table_keys.remove(&table_id);
    }
}

fn purge_locked(st: &mut MvccState, budget: Option<usize>) {
    if st.chains.is_empty() {
        return;
    }
    let watermark = st.watermark();
    let visible_seq = st.visible_seq;

    let keys_to_visit: Vec<VersionKey> = match budget {
        Some(limit) => st.chains.keys().take(limit).cloned().collect(),
        None => st.chains.keys().cloned().collect(),
    };

    for vk in keys_to_visit {
        let mut remove_chain = false;
        if let Some(chain) = st.chains.get_mut(&vk) {
            while chain
                .undo
                .front()
                .is_some_and(|e| e.replaced_at_seq <= watermark)
            {
                let popped = chain.undo.pop_front().expect("checked front");
                st.retained_undo_entries = st.retained_undo_entries.saturating_sub(1);
                st.retained_undo_bytes = st.retained_undo_bytes.saturating_sub(popped.approx_bytes);
            }
            if chain.undo.is_empty() && chain.latest_commit_seq <= visible_seq {
                remove_chain = true;
            }
        }
        if remove_chain {
            st.chains.remove(&vk);
            remove_table_key(&mut st.table_keys, vk.table_id, &vk.key);
        }
    }
}

/// Drops the versions that no open snapshot can see, also those newer than the oldest snapshot.
fn compact_history(st: &mut MvccState) {
    let visible_seq = st.visible_seq;
    let snapshots = &st.active_snapshots;
    let (mut entries, mut bytes) = (0, 0);
    for chain in st.chains.values_mut() {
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
    prev_mutations: Vec<(u32, Vec<u8>, Option<RowMutation>)>,
    prev_approx_bytes: usize,
    prev_next_heap_seq: u64,
    /// Row/unique locks newly acquired ONLY during this statement (released if statement errors!).
    stmt_acquired_locks: Vec<LockKey>,
}

/// Reusable snapshot of `TxWriteBuffer` captured for SQL `SAVEPOINT`.
#[derive(Debug, Clone)]
pub struct WriteBufferSavepoint {
    tables: BTreeMap<u32, BTreeMap<Vec<u8>, RowMutation>>,
    next_heap_seq: u64,
    approx_bytes: usize,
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
}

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
        }
    }

    pub fn is_empty(&self) -> bool {
        self.tables.values().all(BTreeMap::is_empty)
    }

    /// Captures a reusable snapshot of all buffered writes for SQL `SAVEPOINT`.
    pub fn capture_savepoint(&self) -> WriteBufferSavepoint {
        WriteBufferSavepoint {
            tables: self.tables.clone(),
            next_heap_seq: self.next_heap_seq,
            approx_bytes: self.approx_bytes,
        }
    }

    /// Restores buffered writes to a previously captured SQL `SAVEPOINT`.
    pub fn restore_savepoint(&mut self, sp: &WriteBufferSavepoint) {
        self.tables = sp.tables.clone();
        self.next_heap_seq = sp.next_heap_seq;
        self.approx_bytes = sp.approx_bytes;
        self.savepoint = None;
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

    pub fn get_mutation(&self, table_id: u32, key: &[u8]) -> Option<&RowMutation> {
        self.tables.get(&table_id)?.get(key)
    }

    /// Starts an O(touched-rows) statement savepoint for atomic statement-level rollback.
    pub fn begin_statement(&mut self) {
        self.savepoint = Some(LogicalStatementSavepoint {
            prev_mutations: Vec::new(),
            prev_approx_bytes: self.approx_bytes,
            prev_next_heap_seq: self.next_heap_seq,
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
    }

    /// Rolls back ONLY the changes and newly-acquired locks of the failing statement, keeping all
    /// earlier statements in the same transaction completely intact.
    pub fn rollback_statement(&mut self, tx_id: u64, lock_mgr: &RowLockManager) {
        let Some(sp) = self.savepoint.take() else {
            return;
        };
        for (table_id, key, prev) in sp.prev_mutations.into_iter().rev() {
            match prev {
                Some(old_mut) => {
                    self.tables
                        .entry(table_id)
                        .or_default()
                        .insert(key, old_mut);
                }
                None => {
                    if let Some(tbl) = self.tables.get_mut(&table_id) {
                        tbl.remove(&key);
                        if tbl.is_empty() {
                            self.tables.remove(&table_id);
                        }
                    }
                }
            }
        }
        self.approx_bytes = sp.prev_approx_bytes;
        self.next_heap_seq = sp.prev_next_heap_seq;
        for lk in sp.stmt_acquired_locks {
            lock_mgr.release_key(tx_id, &lk);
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
        };
        self.apply_mutation(table_id, key, Some(new_mut))
    }

    /// Allocates a tx-local synthetic 9-byte key `[0xFF, seq_u64_be]` (never colliding with 8-byte
    /// real RowIDs) for an uncommitted heap-table `INSERT` and buffers it.
    pub fn record_synthetic_heap_insert(
        &mut self,
        table_id: u32,
        row: Vec<Value>,
    ) -> Result<Vec<u8>, SqlError> {
        let seq = self.next_heap_seq;
        self.next_heap_seq = self.next_heap_seq.saturating_add(1);
        let mut key = Vec::with_capacity(9);
        key.push(0xFF);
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
            .tables
            .get(&table_id)
            .and_then(|t| t.get(&key))
            .map_or(0, |m| m.approx_bytes(key.len()));
        let projected = self
            .approx_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        if projected > self.max_bytes {
            return Err(SqlError::from(StorageError::TransactionTooLarge {
                dirty_pages: projected.div_ceil(8192),
                max_pages: self.max_bytes.div_ceil(8192),
            }));
        }

        let prev = match new_val {
            Some(m) => self
                .tables
                .entry(table_id)
                .or_default()
                .insert(key.clone(), m),
            None => {
                let removed = self.tables.get_mut(&table_id).and_then(|t| t.remove(&key));
                if self.tables.get(&table_id).is_some_and(BTreeMap::is_empty) {
                    self.tables.remove(&table_id);
                }
                removed
            }
        };

        if let Some(sp) = &mut self.savepoint {
            sp.prev_mutations.push((table_id, key, prev));
        }
        self.approx_bytes = projected;
        Ok(())
    }
}

/// Returns `true` if `key` is a 9-byte synthetic heap insert key.
pub fn is_synthetic_heap_key(key: &[u8]) -> bool {
    key.len() == 9 && key[0] == 0xFF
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
}
