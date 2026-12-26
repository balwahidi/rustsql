use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::error::{ErrorCategory, SqlError};
use crate::fast_hash::{FastMap, FastState};

/// Default lock wait timeout (`5000 ms`, configurable via `SessionConfig::lock_wait_timeout_ms`
/// or `SET SESSION innodb_lock_wait_timeout = <seconds>`).
pub const DEFAULT_LOCK_WAIT_TIMEOUT_MS: u64 = 5_000;

/// Maximum concurrent row/unique locks held by a single transaction before failing closed (`1206`).
pub const DEFAULT_MAX_LOCKS_PER_TX: usize = 4_000_000;

// ============================================================================
// Level 0 / Level 1.5 Owned Writer-Preferring RwLock (`SchemaLock`)
// ============================================================================

#[derive(Debug, Default)]
struct SchemaLockState {
    readers: usize,
    writer_active: bool,
    waiting_writers: usize,
    /// Non-blocking/timed writers (e.g. replica applier) waiting for `readers == 0` without
    /// incrementing `waiting_writers` so idle explicit `BEGIN` readers never starve autocommit reads.
    waiting_pollers: usize,
}

/// Owned writer-preferring reader-writer lock supporting RAII guards that can live inside
/// `Session` state without self-referential lifetimes.
///
/// Used at:
/// - `L0` (`SchemaLock`): shared for concurrent DML/SELECT transactions; exclusive for DDL.
/// - `L1.5` (`CheckpointGate`): shared for short `COMMIT` staging; exclusive for checkpoints.
#[derive(Debug, Default)]
pub struct SchemaLock {
    state: Mutex<SchemaLockState>,
    cvar: Condvar,
    /// How often a writer came or went: odd while one is active.
    writers_seen: AtomicU64,
}

impl SchemaLock {
    pub fn new() -> Self {
        Self::default()
    }

    /// A number that changes with every writer, or `None` while one is active.
    pub fn generation(&self) -> Option<u64> {
        let seen = self.writers_seen.load(Ordering::Acquire);
        seen.is_multiple_of(2).then_some(seen)
    }

    /// Acquires shared read access (blocks only if a writer is active or queued).
    pub fn read(self: &Arc<Self>) -> SchemaReadGuard {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while st.writer_active || st.waiting_writers > 0 {
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        st.readers += 1;
        SchemaReadGuard {
            lock: Arc::clone(self),
        }
    }

    /// [`Self::read`] for a transaction that other readers may be waiting for: it goes before the
    /// writers that are queued.
    pub fn read_before_writers(self: &Arc<Self>) -> SchemaReadGuard {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while st.writer_active {
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        st.readers += 1;
        SchemaReadGuard {
            lock: Arc::clone(self),
        }
    }

    /// [`Self::read`] without waiting: `None` while a writer is active or queued.
    pub fn try_read(self: &Arc<Self>) -> Option<SchemaReadGuard> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.writer_active || st.waiting_writers > 0 {
            return None;
        }
        st.readers += 1;
        Some(SchemaReadGuard {
            lock: Arc::clone(self),
        })
    }

    /// Acquires exclusive write access (drains active readers and blocks new readers until done).
    pub fn write(self: &Arc<Self>) -> SchemaWriteGuard {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.waiting_writers += 1;
        while st.writer_active || st.readers > 0 {
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        st.waiting_writers -= 1;
        st.writer_active = true;
        self.writers_seen.fetch_add(1, Ordering::AcqRel);
        SchemaWriteGuard {
            lock: Arc::clone(self),
        }
    }

    /// Tries to acquire exclusive access for at most `window`, blocking new readers meanwhile.
    ///
    /// Readers are let through again when the window ends, so a long-running reader delays only
    /// the caller. Callers retry with a pause in between.
    pub fn write_within(self: &Arc<Self>, window: Duration) -> Option<SchemaWriteGuard> {
        let deadline = Instant::now() + window;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.waiting_writers += 1;
        while st.writer_active || st.readers > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                st.waiting_writers -= 1;
                drop(st);
                self.cvar.notify_all();
                return None;
            }
            st = self
                .cvar
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        st.waiting_writers -= 1;
        st.writer_active = true;
        self.writers_seen.fetch_add(1, Ordering::AcqRel);
        Some(SchemaWriteGuard {
            lock: Arc::clone(self),
        })
    }

    /// Attempts to acquire exclusive write access within `timeout` WITHOUT setting
    /// `waiting_writers`, preventing an idle explicit `BEGIN` reader from starving incoming
    /// autocommit readers while the caller retries.
    pub fn try_write_timeout(self: &Arc<Self>, timeout: Duration) -> Option<SchemaWriteGuard> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.writer_active && st.readers == 0 {
            st.writer_active = true;
            self.writers_seen.fetch_add(1, Ordering::AcqRel);
            return Some(SchemaWriteGuard {
                lock: Arc::clone(self),
            });
        }
        st.waiting_pollers += 1;
        loop {
            let now = Instant::now();
            if now >= deadline {
                st.waiting_pollers = st.waiting_pollers.saturating_sub(1);
                return None;
            }
            let rem = deadline.saturating_duration_since(now);
            let (next_st, _) = self
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(PoisonError::into_inner);
            st = next_st;
            if !st.writer_active && st.readers == 0 {
                st.waiting_pollers = st.waiting_pollers.saturating_sub(1);
                st.writer_active = true;
                self.writers_seen.fetch_add(1, Ordering::AcqRel);
                return Some(SchemaWriteGuard {
                    lock: Arc::clone(self),
                });
            }
        }
    }

    /// Waits (without setting `waiting_writers`) until no reader or writer holds the lock, or
    /// `timeout` elapses. Used by DDL after temporarily releasing `L_table` so active MVCC
    /// transactions holding `L0::read` can complete without `L_table <-> L0` deadlocks.
    pub fn wait_idle_timeout(&self, timeout: Duration) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.writer_active && st.readers == 0 {
            return;
        }
        st.waiting_pollers += 1;
        let (mut next_st, _) = self
            .cvar
            .wait_timeout(st, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        next_st.waiting_pollers = next_st.waiting_pollers.saturating_sub(1);
    }
}

/// Owned shared read guard on a `SchemaLock`.
#[derive(Debug)]
pub struct SchemaReadGuard {
    lock: Arc<SchemaLock>,
}

impl Drop for SchemaReadGuard {
    fn drop(&mut self) {
        let mut st = self
            .lock
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.readers = st.readers.saturating_sub(1);
        if st.readers == 0 && (st.waiting_writers > 0 || st.waiting_pollers > 0) {
            self.lock.cvar.notify_all();
        }
    }
}

/// Owned exclusive write guard on a `SchemaLock`.
#[derive(Debug)]
pub struct SchemaWriteGuard {
    lock: Arc<SchemaLock>,
}

impl Drop for SchemaWriteGuard {
    fn drop(&mut self) {
        let mut st = self
            .lock
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.writer_active = false;
        self.lock.writers_seen.fetch_add(1, Ordering::AcqRel);
        self.lock.cvar.notify_all();
    }
}

// ============================================================================
// Table Metadata Locks (taken before L0)
// ============================================================================

/// How often a blocked metadata lock request looks for `KILL` and timeouts.
const METADATA_LOCK_POLL: Duration = Duration::from_millis(50);

#[derive(Debug, Default)]
struct MetadataLockEntry {
    /// The sessions whose open transaction used the table, and how often each holds it.
    shared: HashMap<u64, usize>,
    /// DDL statement currently changing the table.
    exclusive: bool,
    /// DDL statements waiting for `shared` to drain.
    waiting_exclusive: usize,
    /// Commit sequence of the last DDL on the table that an open snapshot may predate.
    changed_at: u64,
}

impl MetadataLockEntry {
    fn is_unused(&self) -> bool {
        self.shared.is_empty() && !self.exclusive && self.waiting_exclusive == 0
    }
}

#[derive(Debug, Default)]
struct MetadataLockState {
    tables: HashMap<String, MetadataLockEntry>,
    /// The DDL statements that wait, with the tables that each needs.
    waiting_ddl: Vec<Arc<MetadataWaiter>>,
    /// The transactions that wait.
    waiting_shared: Vec<Arc<MetadataWaiter>>,
    waiters: usize,
}

/// A session that waits for metadata locks.
#[derive(Debug)]
struct MetadataWaiter {
    owner_id: u64,
    names: Vec<String>,
    /// What its transaction holds already.
    held: Vec<String>,
}

impl MetadataLockState {
    /// Whether DDL that waits for `name` goes first. It may be waiting for a transaction that uses
    /// one of its tables, so such a transaction may not wait for it.
    fn ddl_goes_first(&self, name: &str, held: &HashMap<String, u64>) -> bool {
        self.tables
            .get(name)
            .is_some_and(|entry| entry.waiting_exclusive > 0)
            && self.waiting_ddl.iter().any(|ddl| {
                ddl.names.iter().any(|table| table == name)
                    && !ddl.names.iter().any(|table| held.contains_key(table))
            })
    }

    /// Who waits for whom: a DDL statement for the transactions that used its tables, and a
    /// transaction for the DDL that goes first.
    fn add_waits_to(&self, graph: &mut WaitGraph) {
        for ddl in &self.waiting_ddl {
            let holders = (ddl.names.iter())
                .filter_map(|name| self.tables.get(name))
                .flat_map(|entry| entry.shared.keys().copied());
            graph.add(ddl.owner_id, holders, false);
        }
        for waiter in &self.waiting_shared {
            let first = (self.waiting_ddl.iter()).filter(|ddl| {
                !ddl.names.iter().any(|table| waiter.held.contains(table))
                    && ddl.names.iter().any(|table| waiter.names.contains(table))
            });
            graph.add(waiter.owner_id, first.map(|ddl| ddl.owner_id), true);
        }
    }
}

/// The waits of sessions for each other, over table locks, metadata locks and DDL. Waits for rows
/// are not in it: MySQL does not see circles between the two either, they end by timeout.
#[derive(Default)]
struct WaitGraph {
    waits_for: HashMap<u64, Vec<u64>>,
    /// The sessions that wait for a statement or in a transaction, rather than for `LOCK TABLES`
    /// or DDL. In a circle, one of these gives up.
    giving_way: HashSet<u64>,
}

impl WaitGraph {
    fn add(&mut self, waiter: u64, others: impl Iterator<Item = u64>, gives_way: bool) {
        let waits_for = self.waits_for.entry(waiter).or_default();
        waits_for.extend(others.filter(|other| *other != waiter));
        if gives_way {
            self.giving_way.insert(waiter);
        }
    }

    /// Everyone that `owner_id` waits for, directly or through others.
    fn awaited_by(&self, owner_id: u64) -> HashSet<u64> {
        let mut seen = HashSet::new();
        let mut next = self.waits_for.get(&owner_id).cloned().unwrap_or_default();
        while let Some(other) = next.pop() {
            if seen.insert(other) {
                next.extend(self.waits_for.get(&other).into_iter().flatten());
            }
        }
        seen
    }

    /// Whether `owner_id` has to give up: it waits for itself, and it is one that gives way, or
    /// nobody in the circle is.
    fn must_give_up(&self, owner_id: u64) -> bool {
        let awaited = self.awaited_by(owner_id);
        awaited.contains(&owner_id)
            && (self.giving_way.contains(&owner_id)
                || !(awaited.iter()).any(|other| {
                    self.giving_way.contains(other) && self.awaited_by(*other).contains(&owner_id)
                }))
    }
}

/// Per-table metadata locks: an open transaction keeps the definition of every table it used
/// (`shared`), and DDL waits for those transactions (`exclusive`). Unrelated tables never wait.
///
/// Lock order: metadata locks -> `L0`. A DDL statement holds its locks only while it runs, and
/// gives up and retries when it cannot get all of them within a short window. Circles through these
/// locks and table locks are found by [`TableLockManager`].
#[derive(Debug, Default)]
pub struct MetadataLocks {
    state: Mutex<MetadataLockState>,
    cvar: Condvar,
}

impl MetadataLocks {
    fn lock(&self) -> MutexGuard<'_, MetadataLockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes shared locks on `names` for a transaction that holds `held`, and returns the last DDL
    /// commit sequence of each. DDL that already waits goes first, so that it gets its turn.
    fn acquire_shared(
        &self,
        owner_id: u64,
        names: &[String],
        held: &HashMap<String, u64>,
        interrupted: &dyn Fn() -> Result<(), SqlError>,
    ) -> Result<Vec<u64>, SqlError> {
        let mut st = self.lock();
        let mut waiting: Option<Arc<MetadataWaiter>> = None;
        let outcome = loop {
            let blocked = names.iter().any(|n| {
                st.tables.get(n).is_some_and(|entry| entry.exclusive) || st.ddl_goes_first(n, held)
            });
            if !blocked {
                break Ok(());
            }
            if waiting.is_none() {
                let waiter = Arc::new(MetadataWaiter {
                    owner_id,
                    names: names.to_vec(),
                    held: held.keys().cloned().collect(),
                });
                st.waiting_shared.push(Arc::clone(&waiter));
                waiting = Some(waiter);
            }
            // It may look at the other waiters.
            drop(st);
            let stop = interrupted();
            st = self.lock();
            if let Err(err) = stop {
                break Err(err);
            }
            st.waiters += 1;
            st = self
                .cvar
                .wait_timeout(st, METADATA_LOCK_POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            st.waiters -= 1;
        };
        if let Some(waiter) = &waiting {
            st.waiting_shared
                .retain(|other| !Arc::ptr_eq(other, waiter));
        }
        outcome?;
        Ok(names
            .iter()
            .map(|n| {
                if !st.tables.contains_key(n) {
                    st.tables.insert(n.clone(), MetadataLockEntry::default());
                }
                let entry = st.tables.get_mut(n).expect("inserted above");
                *entry.shared.entry(owner_id).or_default() += 1;
                entry.changed_at
            })
            .collect())
    }

    fn release_shared<'a>(&self, owner_id: u64, names: impl Iterator<Item = &'a String>) {
        let mut st = self.lock();
        for n in names {
            if let Some(entry) = st.tables.get_mut(n) {
                if let Some(count) = entry.shared.get_mut(&owner_id) {
                    *count -= 1;
                    if *count == 0 {
                        entry.shared.remove(&owner_id);
                    }
                }
                if entry.is_unused() && entry.changed_at == 0 {
                    st.tables.remove(n);
                }
            }
        }
        let wake = st.waiters > 0;
        drop(st);
        if wake {
            self.cvar.notify_all();
        }
    }

    /// Takes exclusive locks on all of `names` at once, or returns `None` when that is not
    /// possible within `window`. Transactions that use none of these tables yet wait for it during
    /// the window, so one that it waits for in turn gets on when the window ends.
    pub fn try_exclusive(
        self: &Arc<Self>,
        owner_id: u64,
        names: Vec<String>,
        window: Duration,
        interrupted: &dyn Fn() -> Result<(), SqlError>,
    ) -> Result<Option<MetadataWriteGuard>, SqlError> {
        let deadline = Instant::now() + window;
        let waiting = Arc::new(MetadataWaiter {
            owner_id,
            names: names.clone(),
            held: Vec::new(),
        });
        let mut st = self.lock();
        for n in &names {
            st.tables.entry(n.clone()).or_default().waiting_exclusive += 1;
        }
        st.waiting_ddl.push(Arc::clone(&waiting));
        let outcome = loop {
            let free = names.iter().all(|n| {
                st.tables
                    .get(n)
                    .is_none_or(|e| e.shared.is_empty() && !e.exclusive)
            });
            if free {
                break Ok(true);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Ok(false);
            }
            if let Err(err) = interrupted() {
                break Err(err);
            }
            st.waiters += 1;
            st = self
                .cvar
                .wait_timeout(st, left.min(METADATA_LOCK_POLL))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            st.waiters -= 1;
        };
        let granted = matches!(outcome, Ok(true));
        st.waiting_ddl.retain(|other| !Arc::ptr_eq(other, &waiting));
        for n in &names {
            if let Some(entry) = st.tables.get_mut(n) {
                entry.waiting_exclusive = entry.waiting_exclusive.saturating_sub(1);
                entry.exclusive |= granted;
                if entry.is_unused() && entry.changed_at == 0 {
                    st.tables.remove(n);
                }
            }
        }
        if !granted && st.waiters > 0 {
            self.cvar.notify_all();
        }
        drop(st);
        outcome.map(|ok| {
            ok.then(|| MetadataWriteGuard {
                locks: Arc::clone(self),
                names,
                changed_at: None,
                oldest_snapshot: 0,
            })
        })
    }

    /// How many DDL statements wait for their locks right now.
    pub fn waiting_ddl(&self) -> usize {
        self.lock().waiting_ddl.len()
    }

    /// Number of tables with a metadata lock that is held or waited for.
    pub fn locked_tables(&self) -> usize {
        self.lock()
            .tables
            .values()
            .filter(|e| !e.is_unused())
            .count()
    }
}

/// Exclusive metadata locks of one running DDL statement.
#[derive(Debug)]
pub struct MetadataWriteGuard {
    locks: Arc<MetadataLocks>,
    names: Vec<String>,
    changed_at: Option<u64>,
    oldest_snapshot: u64,
}

impl MetadataWriteGuard {
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Records that the tables changed at commit sequence `seq`. Snapshots older than `seq` can no
    /// longer read them; entries that no open snapshot predates are forgotten.
    pub fn mark_changed(&mut self, seq: u64, oldest_snapshot: u64) {
        self.changed_at = Some(seq);
        self.oldest_snapshot = oldest_snapshot;
    }
}

impl Drop for MetadataWriteGuard {
    fn drop(&mut self) {
        let mut st = self.locks.lock();
        for n in &self.names {
            if let Some(entry) = st.tables.get_mut(n) {
                entry.exclusive = false;
                if let Some(seq) = self.changed_at {
                    entry.changed_at = entry.changed_at.max(seq);
                }
            }
        }
        let oldest = self.oldest_snapshot;
        if self.changed_at.is_some() {
            for entry in st.tables.values_mut() {
                if entry.changed_at <= oldest {
                    entry.changed_at = 0;
                }
            }
        }
        st.tables
            .retain(|_, e| !(e.is_unused() && e.changed_at == 0));
        drop(st);
        self.locks.cvar.notify_all();
    }
}

/// Shared metadata locks held by one transaction until it ends.
#[derive(Debug)]
pub struct TxMetadataLocks {
    locks: Arc<MetadataLocks>,
    /// The session, once it holds a lock.
    owner_id: u64,
    /// Table -> commit sequence of its last DDL when the lock was taken.
    held: HashMap<String, u64>,
}

impl TxMetadataLocks {
    pub fn new(locks: Arc<MetadataLocks>) -> Self {
        Self {
            locks,
            owner_id: 0,
            held: HashMap::new(),
        }
    }

    /// The names of the tables that are locked.
    pub fn names(&self) -> Vec<String> {
        self.held.keys().cloned().collect()
    }

    /// Gives back the locks on all tables but `keep`.
    pub fn release_except(&mut self, keep: &[String]) {
        let given_up: Vec<String> = (self.held.keys())
            .filter(|name| !keep.contains(name))
            .cloned()
            .collect();
        self.locks.release_shared(self.owner_id, given_up.iter());
        for name in &given_up {
            self.held.remove(name);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn holds_all(&self, names: &[String]) -> bool {
        names.iter().all(|n| self.held.contains_key(n))
    }

    /// Locks every table of `names` that this transaction does not hold yet.
    pub fn lock(
        &mut self,
        owner_id: u64,
        names: &[String],
        interrupted: &dyn Fn() -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !self.held.contains_key(*n))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        self.owner_id = owner_id;
        let changed = self
            .locks
            .acquire_shared(owner_id, &missing, &self.held, interrupted)?;
        self.held.extend(missing.into_iter().zip(changed));
        Ok(())
    }

    /// Returns `true` if DDL changed one of `names` after the snapshot `snap_seq` was taken.
    pub fn changed_since(&self, names: &[String], snap_seq: u64) -> bool {
        names
            .iter()
            .any(|n| self.held.get(n).is_some_and(|&seq| seq > snap_seq))
    }

    pub fn release(&mut self) {
        if !self.held.is_empty() {
            let held = std::mem::take(&mut self.held);
            self.locks.release_shared(self.owner_id, held.keys());
        }
    }
}

impl Drop for TxMetadataLocks {
    fn drop(&mut self) {
        self.release();
    }
}

// ============================================================================
// Level 1: Per-Row & Unique-Key Lock Manager + Wait-For Graph Deadlock Detector
// ============================================================================

/// Canonical lock target in `RowLockManager`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockKey {
    /// Exclusive write lock on a primary row `(table_id, canonical_key)`.
    /// `canonical_key` is `raw_pk` for any table with a PK (Clustered or RowId wide-PK)
    /// and 8-byte `row_id` for heap tables.
    PrimaryRow { table_id: u32, key: Arc<[u8]> },
    /// Exclusive lock on a non-null unique secondary index key `(table_id, index_id, prefix)`
    /// serializing concurrent inserts/updates that target the same unique value (`1062`).
    UniqueKey {
        table_id: u32,
        index_id: u32,
        key: Arc<[u8]>,
    },
    /// A whole table: `Shared` for a statement that writes what it read in all of its rows,
    /// `IntentExclusive` for everyone who locks a row of it exclusively or adds one.
    Table { table_id: u32 },
    /// The keys of a table that nobody has locked: while a transaction holds this exclusively, no
    /// other gets a lock on a row or a unique key that it does not hold yet. See
    /// [`RowLockManager::claim_table`].
    NewKeys { table_id: u32 },
}

/// Row lock compatibility mode (`FOR SHARE` / `LOCK IN SHARE MODE` vs `FOR UPDATE` / DML).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    Shared,
    Exclusive,
    /// Only for [`LockKey::Table`]. Whoever has this and `Shared` has `Exclusive`.
    IntentExclusive,
}

impl LockKey {
    /// The table of which this is a row, or an entry of a unique index.
    pub fn table_of_row(&self) -> Option<u32> {
        match *self {
            Self::PrimaryRow { table_id, .. } | Self::UniqueKey { table_id, .. } => Some(table_id),
            Self::Table { .. } | Self::NewKeys { .. } => None,
        }
    }
}

impl LockMode {
    fn conflicts_with(self, other: Self) -> bool {
        self != other || self == Self::Exclusive
    }

    /// The mode that has the rights of both.
    fn with(self, other: Self) -> Self {
        if self == other { self } else { Self::Exclusive }
    }

    pub(crate) fn covers(self, other: Self) -> bool {
        self.with(other) == self
    }
}

/// Outcome of a blocking lock acquisition (`acquire_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireResult {
    /// Lock was not previously held by this transaction and has now been acquired.
    NewlyAcquired,
    /// Lock was previously held in `Shared` mode by this transaction and upgraded to `Exclusive`.
    Upgraded,
    /// Lock was already held by this transaction in an equal or stronger mode.
    AlreadyHeld,
}

/// Outcome of a non-blocking lock attempt (`try_acquire_lock`, used by `NOWAIT` and `SKIP LOCKED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryLockResult {
    /// Lock was not previously held by this transaction and has now been acquired.
    NewlyAcquired,
    /// Lock was previously held in `Shared` mode by this transaction and upgraded to `Exclusive`.
    Upgraded,
    /// Lock was already held by this transaction in an equal or stronger mode.
    AlreadyHeld,
    /// Lock is currently held in a conflicting mode (or blocked by queued incompatible waiters).
    Contended,
}

/// Live lock manager diagnostics counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockManagerMetrics {
    /// Keys that are locked. A table that is only announced to be written is not one.
    pub active_locks: usize,
    pub active_waiters: usize,
    pub deadlocks_detected: u64,
    pub lock_wait_timeouts: u64,
    pub total_lock_waits: u64,
    /// Block O: cumulative microseconds transactions spent blocked on row locks.
    pub total_lock_wait_us: u64,
    /// Block O: worst single lock wait in microseconds.
    pub max_lock_wait_us: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitOutcome {
    Waiting,
    Granted,
    DeadlockVictim,
    Aborted,
}

#[derive(Debug)]
struct WaiterSlot {
    tx_id: u64,
    mode: LockMode,
    is_upgrade: bool,
    outcome: Mutex<WaitOutcome>,
    cvar: Condvar,
}

impl WaiterSlot {
    fn new(tx_id: u64, mode: LockMode, is_upgrade: bool) -> Self {
        Self {
            tx_id,
            mode,
            is_upgrade,
            outcome: Mutex::new(WaitOutcome::Waiting),
            cvar: Condvar::new(),
        }
    }

    /// Transitions `outcome` from `Waiting` to `new_outcome` (caller holds `LockManagerState`).
    /// Caller MUST call `notify_one()` AFTER releasing `LockManagerState`.
    fn set_outcome(&self, new_outcome: WaitOutcome) -> bool {
        let mut st = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        if *st == WaitOutcome::Waiting {
            *st = new_outcome;
            true
        } else {
            false
        }
    }
}

/// The holders of one row lock. Nearly all have a single one, which needs no memory of its own.
#[derive(Debug)]
struct Holders {
    first: Option<(u64, LockMode)>,
    more: BTreeMap<u64, LockMode>,
}

impl Holders {
    fn get(&self, tx_id: &u64) -> Option<&LockMode> {
        match &self.first {
            Some((id, mode)) if id == tx_id => Some(mode),
            _ => self.more.get(tx_id),
        }
    }

    fn contains_key(&self, tx_id: &u64) -> bool {
        self.get(tx_id).is_some()
    }

    fn insert(&mut self, tx_id: u64, mode: LockMode) {
        match &mut self.first {
            Some((id, held)) if *id == tx_id => *held = mode,
            None if !self.more.contains_key(&tx_id) => self.first = Some((tx_id, mode)),
            _ => {
                self.more.insert(tx_id, mode);
            }
        }
    }

    fn remove(&mut self, tx_id: &u64) -> Option<LockMode> {
        match self.first {
            Some((id, mode)) if id == *tx_id => {
                self.first = None;
                Some(mode)
            }
            _ => self.more.remove(tx_id),
        }
    }

    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.more.len()
    }

    fn is_empty(&self) -> bool {
        self.first.is_none() && self.more.is_empty()
    }

    fn iter(&self) -> impl Iterator<Item = (&u64, &LockMode)> {
        let first = self.first.iter().map(|(id, mode)| (id, mode));
        first.chain(&self.more)
    }

    fn values(&self) -> impl Iterator<Item = &LockMode> {
        self.iter().map(|(_, mode)| mode)
    }
}

#[derive(Debug)]
struct RowLockEntry {
    /// Active holders of this lock (`tx_id -> LockMode`).
    /// Invariants:
    /// - Never empty while the entry is present in `LockManagerState::locks`.
    /// - If any holder has `LockMode::Exclusive`, `holders.len() == 1`.
    holders: Holders,
    waiters: VecDeque<Arc<WaiterSlot>>,
}

impl RowLockEntry {
    fn single(tx_id: u64, mode: LockMode) -> Self {
        Self {
            holders: Holders {
                first: Some((tx_id, mode)),
                more: BTreeMap::new(),
            },
            waiters: VecDeque::new(),
        }
    }

    /// Whether nobody holds this in a mode that conflicts with `mode`.
    fn admits(&self, mode: LockMode) -> bool {
        self.holders.values().all(|m| !m.conflicts_with(mode))
    }

    /// Whether this only says that rows of the table are being written.
    fn is_announcement(&self) -> bool {
        (self.holders.values()).all(|m| *m == LockMode::IntentExclusive)
    }
}

#[derive(Debug, Default)]
struct LockManagerState {
    locks: FastMap<LockKey, RowLockEntry>,
    held_by: FastMap<u64, Vec<LockKey>>,
    /// Keys of `held_by` that do not count against `max_locks_per_tx`: the shared locks a child row
    /// takes on what its foreign keys refer to.
    reference_keys: HashMap<u64, HashSet<LockKey>>,
    waiting_for: HashMap<u64, LockKey>,
    waiter_slots: HashMap<u64, Arc<WaiterSlot>>,
    /// Who holds [`LockKey::NewKeys`] of a table exclusively.
    claimed_tables: HashMap<u32, u64>,
    deadlocks_detected: u64,
    lock_wait_timeouts: u64,
    total_lock_waits: u64,
    /// Block O: cumulative blocked microseconds across all transactions.
    total_lock_wait_us: u64,
    max_lock_wait_us: u64,
}

impl LockManagerState {
    fn counted_locks(&self, tx_id: u64) -> usize {
        let held = self.held_by.get(&tx_id).map_or(0, Vec::len);
        held.saturating_sub(self.reference_keys.get(&tx_id).map_or(0, HashSet::len))
    }

    fn holds(&self, tx_id: u64, key: &LockKey, mode: LockMode) -> bool {
        self.locks
            .get(key)
            .and_then(|entry| entry.holders.get(&tx_id))
            .is_some_and(|held| held.covers(mode))
    }

    /// Whether another transaction's claim of the table keeps `tx_id` from a new lock on `key`.
    fn is_claimed_by_other(&self, tx_id: u64, key: &LockKey) -> bool {
        !self.claimed_tables.is_empty()
            && (key.table_of_row())
                .and_then(|table_id| self.claimed_tables.get(&table_id))
                .is_some_and(|&holder| holder != tx_id)
            && !self.holds(tx_id, key, LockMode::Shared)
    }

    fn forget_reference(&mut self, tx_id: u64, key: &LockKey) {
        if let Some(keys) = self.reference_keys.get_mut(&tx_id) {
            keys.remove(key);
            if keys.is_empty() {
                self.reference_keys.remove(&tx_id);
            }
        }
    }
}

/// Block O: bounded point-in-time row for `performance_schema.data_locks`.
#[derive(Debug, Clone)]
pub struct ActiveLockSnapshot {
    pub tx_id: u64,
    pub table_id: u32,
    /// Hex-encoded canonical key bytes (prefixed with `idx=<id>:` for unique keys), truncated to <= 128 chars.
    pub pk_display: String,
    /// The lock is on the table, not on one of its rows.
    pub of_table: bool,
    pub mode: LockMode,
    pub status: &'static str, // "GRANTED" or "WAITING"
}

/// Block O: bounded point-in-time row for `performance_schema.data_lock_waits`.
#[derive(Debug, Clone)]
pub struct LockWaitSnapshot {
    pub requesting_tx_id: u64,
    pub blocking_tx_id: u64,
    pub table_id: u32,
    pub pk_display: String,
}

fn lock_key_display(key: &LockKey) -> (u32, String) {
    const MAX_DISPLAY_LEN: usize = 128;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let (table_id, raw, mut out) = match key {
        LockKey::PrimaryRow { table_id, key } => {
            let cap = key.len().saturating_mul(2).min(MAX_DISPLAY_LEN);
            (*table_id, &key[..], String::with_capacity(cap))
        }
        LockKey::UniqueKey {
            table_id,
            index_id,
            key,
        } => {
            use std::fmt::Write as _;
            // Max prefix "idx=4294967295:" is 15 bytes.
            let cap = 15usize
                .saturating_add(key.len().saturating_mul(2))
                .min(MAX_DISPLAY_LEN);
            let mut s = String::with_capacity(cap);
            let _ = write!(s, "idx={index_id}:");
            (*table_id, &key[..], s)
        }
        LockKey::Table { table_id } | LockKey::NewKeys { table_id } => {
            (*table_id, &[][..], String::new())
        }
    };

    let rem = MAX_DISPLAY_LEN.saturating_sub(out.len());
    let max_full_bytes = rem / 2;
    let (encode_len, truncated) = if raw.len() <= max_full_bytes {
        (raw.len(), false)
    } else {
        (rem.saturating_sub(2) / 2, true)
    };

    for &b in &raw[..encode_len] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if truncated {
        out.push_str("..");
    }
    debug_assert!(out.len() <= MAX_DISPLAY_LEN);
    (table_id, out)
}

/// Pessimistic per-row & unique-key shared/exclusive lock manager with:
/// - Shared (`FOR SHARE`) and Exclusive (`FOR UPDATE` / DML) modes plus cycle-safe lock upgrades
/// - Non-blocking `try_acquire_lock` for `NOWAIT` (`3572`) and `SKIP LOCKED`
/// - Dedicated per-waiter `Condvar::notify_one()` wakeups (zero thundering herd)
/// - Immediate Wait-For Graph (WFG) DFS deadlock detection aborting the youngest transaction
///   (`max(tx_id)`) with MySQL `1213 / 40001`
/// - Bounded per-statement lock wait timeouts (`1205 / HY000`) and cooperative query cancellation
/// - O(held_locks) RAII disconnect / rollback / Early Lock Release cleanup
#[derive(Debug)]
pub struct RowLockManager {
    state: Mutex<LockManagerState>,
    next_tx_id: AtomicU64,
    max_locks_per_tx: usize,
    /// By hash of the key: the newest commit that gave up a lock on it before being published.
    released_by: Box<[AtomicU64]>,
    release_hash: FastState,
    /// The newest such commit that had claimed a whole table.
    claim_released_by: AtomicU64,
}

/// Keys that share a slot only cost a wait that was not needed.
const RELEASE_SLOTS: usize = 4096;

impl Default for RowLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RowLockManager {
    pub fn new() -> Self {
        Self::with_max_locks_per_tx(DEFAULT_MAX_LOCKS_PER_TX)
    }

    pub fn with_max_locks_per_tx(max_locks_per_tx: usize) -> Self {
        Self {
            state: Mutex::new(LockManagerState::default()),
            next_tx_id: AtomicU64::new(1),
            max_locks_per_tx: max_locks_per_tx.max(1),
            released_by: (0..RELEASE_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            release_hash: FastState::default(),
            claim_released_by: AtomicU64::new(0),
        }
    }

    fn release_slot(&self, key: &LockKey) -> &AtomicU64 {
        &self.released_by[self.release_hash.hash_one(key) as usize % RELEASE_SLOTS]
    }

    /// Sequence of the newest commit that held a lock on `key` and gave it up while its log
    /// records were not synced yet. Ask while holding the lock on `key`.
    pub fn released_by_commit(&self, key: &LockKey) -> u64 {
        let claim = self.claim_released_by.load(Ordering::Acquire);
        self.release_slot(key).load(Ordering::Acquire).max(claim)
    }

    /// Keeps other transactions from new locks on the rows and unique keys of a table, until
    /// `tx_id` ends or [`Self::release_claim`]. Returns the keys that others have locked already.
    ///
    /// It stands for locks on rows that are too many to lock one by one. Others that need a new
    /// lock wait meanwhile, so the caller must not wait for a row lock before it gives this up.
    pub fn claim_table(
        &self,
        tx_id: u64,
        table_id: u32,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<Vec<LockKey>, SqlError> {
        let claim = LockKey::NewKeys { table_id };
        self.acquire_mode_cancellable(tx_id, claim, LockMode::Exclusive, timeout, cancel_flag)?;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.claimed_tables.insert(table_id, tx_id);
        Ok(st
            .locks
            .iter()
            .filter(|(key, entry)| {
                key.table_of_row() == Some(table_id)
                    && entry.holders.iter().any(|(&id, _)| id != tx_id)
            })
            .map(|(key, _)| key.clone())
            .collect())
    }

    pub fn release_claim(&self, tx_id: u64, table_id: u32) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.claimed_tables.remove(&table_id);
        drop(st);
        self.release_key(tx_id, &LockKey::NewKeys { table_id });
    }

    /// Allocates a strictly monotonic transaction ID used for chronological youngest-victim selection.
    pub fn alloc_tx_id(&self) -> u64 {
        self.next_tx_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns a snapshot of live lock counts and deadlock/timeout diagnostics.
    pub fn metrics(&self) -> LockManagerMetrics {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        LockManagerMetrics {
            active_locks: st.locks.values().filter(|l| !l.is_announcement()).count(),
            active_waiters: st.waiting_for.len(),
            deadlocks_detected: st.deadlocks_detected,
            lock_wait_timeouts: st.lock_wait_timeouts,
            total_lock_waits: st.total_lock_waits,
            total_lock_wait_us: st.total_lock_wait_us,
            max_lock_wait_us: st.max_lock_wait_us,
        }
    }

    /// Records one completed wait episode (leaf update under L1; caller must not hold L1 or
    /// any `WaiterSlot::outcome` lock).
    fn record_lock_wait(&self, waited_us: u64) {
        if waited_us == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        record_lock_wait_locked(&mut st, waited_us);
    }

    /// Block O: bounded snapshot of granted + waiting locks for `performance_schema.data_locks`.
    /// Takes `L1` once, copies at most `limit` rows, drops `L1`.
    pub fn snapshot_active_locks(&self, limit: usize) -> Vec<ActiveLockSnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(limit.min(64));
        for (key, entry) in &st.locks {
            let (table_id, pk_display) = lock_key_display(key);
            for (&tx_id, &mode) in entry.holders.iter() {
                if out.len() >= limit {
                    return out;
                }
                out.push(ActiveLockSnapshot {
                    tx_id,
                    table_id,
                    pk_display: pk_display.clone(),
                    of_table: key.table_of_row().is_none(),
                    mode,
                    status: "GRANTED",
                });
            }
            for waiter in &entry.waiters {
                if out.len() >= limit {
                    return out;
                }
                out.push(ActiveLockSnapshot {
                    tx_id: waiter.tx_id,
                    table_id,
                    pk_display: pk_display.clone(),
                    of_table: key.table_of_row().is_none(),
                    mode: waiter.mode,
                    status: "WAITING",
                });
            }
        }
        out
    }

    /// Block O: bounded snapshot of wait-for edges for `performance_schema.data_lock_waits`.
    /// Takes `L1` once, copies at most `limit` rows, drops `L1`.
    pub fn snapshot_lock_waits(&self, limit: usize) -> Vec<LockWaitSnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(limit.min(64));
        for (&requesting, key) in &st.waiting_for {
            if out.len() >= limit {
                break;
            }
            let Some(entry) = st.locks.get(key) else {
                continue;
            };
            let Some(waiter_pos) = entry.waiters.iter().position(|w| w.tx_id == requesting) else {
                continue;
            };
            let waiter_mode = entry.waiters[waiter_pos].mode;
            let (table_id, pk_display) = lock_key_display(key);
            // 1. Conflicting active holders (excluding self).
            for (&holder, &holder_mode) in entry.holders.iter() {
                if !waiter_mode.conflicts_with(holder_mode) || holder == requesting {
                    continue;
                }
                out.push(LockWaitSnapshot {
                    requesting_tx_id: requesting,
                    blocking_tx_id: holder,
                    table_id,
                    pk_display: pk_display.clone(),
                });
                if out.len() >= limit {
                    return out;
                }
            }
            // 2. Conflicting earlier waiters in FIFO queue order (deduped against conflicting holders).
            for earlier in entry.waiters.iter().take(waiter_pos) {
                if earlier.tx_id == requesting {
                    continue;
                }
                if !waiter_mode.conflicts_with(earlier.mode) {
                    continue;
                }
                let already_emitted_as_holder = entry
                    .holders
                    .get(&earlier.tx_id)
                    .is_some_and(|&held| waiter_mode.conflicts_with(held));
                if already_emitted_as_holder {
                    continue;
                }
                out.push(LockWaitSnapshot {
                    requesting_tx_id: requesting,
                    blocking_tx_id: earlier.tx_id,
                    table_id,
                    pk_display: pk_display.clone(),
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
        out
    }

    /// Whether `tx_id` holds `key` in a mode at least as strong as `mode`.
    pub fn holds(&self, tx_id: u64, key: &LockKey, mode: LockMode) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.holds(tx_id, key, mode)
    }

    /// How many locks `tx_id` holds.
    pub fn held_locks(&self, tx_id: u64) -> usize {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.held_by.get(&tx_id).map_or(0, Vec::len)
    }

    /// Whether a transaction other than `tx_id` holds `key` exclusively.
    pub fn write_locked_by_other(&self, tx_id: u64, key: &LockKey) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.locks.get(key).is_some_and(|entry| {
            entry
                .holders
                .iter()
                .any(|(&holder, &mode)| holder != tx_id && mode == LockMode::Exclusive)
        })
    }

    /// Takes a shared lock on a row or unique entry that a foreign key refers to. Unlike other
    /// locks it does not count against the per-transaction limit: a child row takes at most one per
    /// foreign key, and the row itself is already counted.
    pub fn acquire_reference(
        &self,
        tx_id: u64,
        key: LockKey,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> (Result<AcquireResult, SqlError>, u64) {
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.holds(tx_id, &key, LockMode::Shared) {
                return (Ok(AcquireResult::AlreadyHeld), 0);
            }
            st.reference_keys
                .entry(tx_id)
                .or_default()
                .insert(key.clone());
        }
        let out = self.acquire_mode_cancellable_timed(
            tx_id,
            key.clone(),
            LockMode::Shared,
            timeout,
            cancel_flag,
        );
        if out.0.is_err() {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.forget_reference(tx_id, &key);
        }
        out
    }

    /// Non-blocking lock acquisition for `NOWAIT` and `SKIP LOCKED`.
    pub fn try_acquire_lock(
        &self,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
    ) -> Result<TryLockResult, SqlError> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        if st.is_claimed_by_other(tx_id, &key) {
            return Ok(TryLockResult::Contended);
        }
        if let Some(entry) = st.locks.get_mut(&key) {
            if let Some(&cur_mode) = entry.holders.get(&tx_id) {
                if cur_mode.covers(mode) {
                    return Ok(TryLockResult::AlreadyHeld);
                }
                // Every upgrade is to Exclusive: it succeeds at once iff we are the sole holder.
                if entry.holders.len() == 1 {
                    entry.holders.insert(tx_id, LockMode::Exclusive);
                    return Ok(TryLockResult::Upgraded);
                }
                return Ok(TryLockResult::Contended);
            }

            // Not yet held by `tx_id`: compatible iff all holders are, and nobody is queued ahead.
            if entry.waiters.is_empty() && entry.admits(mode) {
                let held_count = st.counted_locks(tx_id);
                if held_count >= self.max_locks_per_tx {
                    return Err(SqlError::lock_table_full());
                }
                st.locks
                    .get_mut(&key)
                    .expect("checked present")
                    .holders
                    .insert(tx_id, mode);
                st.held_by.entry(tx_id).or_default().push(key);
                return Ok(TryLockResult::NewlyAcquired);
            }

            return Ok(TryLockResult::Contended);
        }

        let held_count = st.counted_locks(tx_id);
        if held_count >= self.max_locks_per_tx {
            return Err(SqlError::lock_table_full());
        }
        st.locks
            .insert(key.clone(), RowLockEntry::single(tx_id, mode));
        st.held_by.entry(tx_id).or_default().push(key);
        Ok(TryLockResult::NewlyAcquired)
    }

    /// Acquires an exclusive lock on `key` for `tx_id`.
    ///
    /// Returns:
    /// - `Ok(true)` if the lock was newly acquired by this call (not previously held)
    /// - `Ok(false)` if `tx_id` already held `key` (reentrant or upgraded)
    /// - `Err(SqlError::deadlock())` (`1213 / 40001`) if a Wait-For Graph cycle selects `tx_id`
    /// - `Err(SqlError::lock_wait_timeout())` (`1205 / HY000`) if `timeout` expires
    /// - `Err(SqlError::lock_table_full())` (`1206 / HY000`) if per-tx lock limit is exceeded
    pub fn acquire(&self, tx_id: u64, key: LockKey, timeout: Duration) -> Result<bool, SqlError> {
        self.acquire_mode(tx_id, key, LockMode::Exclusive, timeout)
            .map(|r| r == AcquireResult::NewlyAcquired)
    }

    /// Acquires a `Shared` or `Exclusive` lock on `key` for `tx_id` (supporting upgrades).
    pub fn acquire_mode(
        &self,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
        timeout: Duration,
    ) -> Result<AcquireResult, SqlError> {
        self.acquire_mode_cancellable(tx_id, key, mode, timeout, None)
    }

    /// Acquires a `Shared` or `Exclusive` lock with optional cooperative query cancellation.
    pub fn acquire_mode_cancellable(
        &self,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<AcquireResult, SqlError> {
        self.acquire_mode_cancellable_timed(tx_id, key, mode, timeout, cancel_flag)
            .0
    }

    /// Acquires a `Shared` or `Exclusive` lock with optional cooperative query cancellation,
    /// returning `(result, waited_us)` where `waited_us` is `0` on uncontended fast-paths and
    /// exact elapsed wait microseconds on any contended wait (granted, timeout, deadlock, or
    /// cancelled).
    pub fn acquire_mode_cancellable_timed(
        &self,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> (Result<AcquireResult, SqlError>, u64) {
        let mut key = key;
        let mut waited_us = 0;
        loop {
            key = match self.acquire_unless_claimed(tx_id, key, mode, timeout, cancel_flag) {
                Ok((result, us)) => return (result, waited_us + us),
                Err(key) => key,
            };
            // Waits like any other lock, so that a deadlock is found.
            let table_id = key.table_of_row().expect("only rows are claimed");
            let claim = LockKey::NewKeys { table_id };
            let Ok((result, us)) = self.acquire_unless_claimed(
                tx_id,
                claim.clone(),
                LockMode::Shared,
                timeout,
                cancel_flag,
            ) else {
                unreachable!("a claim is not subject to itself")
            };
            waited_us += us;
            if let Err(error) = result {
                return (Err(error), waited_us);
            }
            self.release_key(tx_id, &claim);
        }
    }

    /// Gives `key` back if the table is claimed by another transaction.
    #[allow(clippy::type_complexity)]
    fn acquire_unless_claimed(
        &self,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<(Result<AcquireResult, SqlError>, u64), LockKey> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.is_claimed_by_other(tx_id, &key) {
            return Err(key);
        }
        Ok(self.acquire_unclaimed(st, tx_id, key, mode, timeout, cancel_flag))
    }

    fn acquire_unclaimed(
        &self,
        st: MutexGuard<'_, LockManagerState>,
        tx_id: u64,
        key: LockKey,
        mode: LockMode,
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> (Result<AcquireResult, SqlError>, u64) {
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::Relaxed)
        {
            return (Err(SqlError::query_interrupted()), 0);
        }

        let mut mode = mode;
        let (slot, is_upgrade, to_notify) = {
            let mut st = st;

            let mut is_upgrade = false;
            if let Some(entry) = st.locks.get_mut(&key) {
                if let Some(&cur_mode) = entry.holders.get(&tx_id) {
                    if cur_mode.covers(mode) {
                        return (Ok(AcquireResult::AlreadyHeld), 0);
                    }
                    mode = cur_mode.with(mode);
                    if entry.holders.len() == 1 {
                        entry.holders.insert(tx_id, LockMode::Exclusive);
                        return (Ok(AcquireResult::Upgraded), 0);
                    }
                    is_upgrade = true;
                } else if entry.waiters.is_empty() && entry.admits(mode) {
                    let held_count = st.counted_locks(tx_id);
                    if held_count >= self.max_locks_per_tx {
                        return (Err(SqlError::lock_table_full()), 0);
                    }
                    st.locks
                        .get_mut(&key)
                        .expect("checked present")
                        .holders
                        .insert(tx_id, mode);
                    st.held_by.entry(tx_id).or_default().push(key);
                    return (Ok(AcquireResult::NewlyAcquired), 0);
                }
            } else {
                let held_count = st.counted_locks(tx_id);
                if held_count >= self.max_locks_per_tx {
                    return (Err(SqlError::lock_table_full()), 0);
                }
                st.locks
                    .insert(key.clone(), RowLockEntry::single(tx_id, mode));
                st.held_by.entry(tx_id).or_default().push(key);
                return (Ok(AcquireResult::NewlyAcquired), 0);
            }

            // Contended: verify per-tx lock cap before waiting (upgrades keep same key count).
            if !is_upgrade {
                let held_count = st.counted_locks(tx_id);
                if held_count >= self.max_locks_per_tx {
                    return (Err(SqlError::lock_table_full()), 0);
                }
            }

            // Immediate Wait-For Graph (WFG) cycle detection BEFORE sleeping!
            let mut to_notify: Vec<Arc<WaiterSlot>> = Vec::new();
            let mut self_victim = false;
            while let Some(cycle) = find_cycle_for(&st, tx_id, &key, mode, is_upgrade) {
                st.deadlocks_detected += 1;
                let victim = *cycle.iter().max().expect("cycle is non-empty");
                if victim == tx_id {
                    self_victim = true;
                    break;
                }
                // Remote victim: remove from wait queue and mark DeadlockVictim while holding L1.
                if let Some(v_key) = st.waiting_for.remove(&victim) {
                    if let Some(v_entry) = st.locks.get_mut(&v_key) {
                        v_entry.waiters.retain(|w| w.tx_id != victim);
                    }
                    // Removing a blocking waiter (e.g. X waiter) may unblock compatible waiters behind it.
                    let woken = grant_eligible_waiters_locked(&mut st, &v_key);
                    to_notify.extend(woken);
                }
                if let Some(v_slot) = st.waiter_slots.remove(&victim) {
                    if v_slot.set_outcome(WaitOutcome::DeadlockVictim) {
                        to_notify.push(v_slot);
                    }
                } else {
                    // Defensive guard: victim had no slot, abort self to guarantee progress.
                    self_victim = true;
                    break;
                }
            }

            if self_victim {
                drop(st);
                for v_slot in to_notify {
                    v_slot.cvar.notify_one();
                }
                return (Err(SqlError::deadlock()), 0);
            }

            // Re-check immediate grant fast path after removing any remote deadlock victims.
            match st.locks.get_mut(&key) {
                None => {
                    st.locks
                        .insert(key.clone(), RowLockEntry::single(tx_id, mode));
                    st.held_by.entry(tx_id).or_default().push(key);
                    drop(st);
                    for s in to_notify {
                        s.cvar.notify_one();
                    }
                    return (Ok(AcquireResult::NewlyAcquired), 0);
                }
                Some(entry)
                    if is_upgrade
                        && entry.holders.len() == 1
                        && entry.holders.contains_key(&tx_id) =>
                {
                    entry.holders.insert(tx_id, LockMode::Exclusive);
                    drop(st);
                    for s in to_notify {
                        s.cvar.notify_one();
                    }
                    return (Ok(AcquireResult::Upgraded), 0);
                }
                Some(entry) if !is_upgrade && entry.waiters.is_empty() && entry.admits(mode) => {
                    entry.holders.insert(tx_id, mode);
                    st.held_by.entry(tx_id).or_default().push(key);
                    drop(st);
                    for s in to_notify {
                        s.cvar.notify_one();
                    }
                    return (Ok(AcquireResult::NewlyAcquired), 0);
                }
                Some(entry) => {
                    let slot = Arc::new(WaiterSlot::new(tx_id, mode, is_upgrade));
                    if is_upgrade {
                        // Place upgrade waiters ahead of non-upgrade waiters so an existing Shared
                        // holder never deadlocks with a queued Exclusive waiter behind itself.
                        let pos = entry
                            .waiters
                            .iter()
                            .position(|w| !w.is_upgrade)
                            .unwrap_or(entry.waiters.len());
                        entry.waiters.insert(pos, Arc::clone(&slot));
                    } else {
                        entry.waiters.push_back(Arc::clone(&slot));
                    }
                    st.waiting_for.insert(tx_id, key.clone());
                    st.waiter_slots.insert(tx_id, Arc::clone(&slot));
                    st.total_lock_waits += 1;
                    (slot, is_upgrade, to_notify)
                }
            }
        }; // L1 mutex released BEFORE notifying remote victims or sleeping!

        for s in to_notify {
            s.cvar.notify_one();
        }

        // Sleep on our dedicated WaiterSlot Condvar with bounded timeout (and cancellation polling).
        let wait_start = Instant::now();
        let deadline = wait_start + timeout;
        let mut interrupted = false;
        {
            let mut out = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                match *out {
                    WaitOutcome::Granted => {
                        // Drop `slot.outcome` BEFORE acquiring `self.state` (strict order: state -> outcome)!
                        drop(out);
                        let waited_us =
                            wait_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                        self.record_lock_wait(waited_us);
                        return (
                            Ok(if is_upgrade {
                                AcquireResult::Upgraded
                            } else {
                                AcquireResult::NewlyAcquired
                            }),
                            waited_us,
                        );
                    }
                    WaitOutcome::DeadlockVictim => {
                        drop(out);
                        let waited_us =
                            wait_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                        self.record_lock_wait(waited_us);
                        return (Err(SqlError::deadlock()), waited_us);
                    }
                    WaitOutcome::Aborted => {
                        drop(out);
                        let waited_us =
                            wait_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                        self.record_lock_wait(waited_us);
                        return (Err(SqlError::lock_wait_timeout()), waited_us);
                    }
                    WaitOutcome::Waiting => {
                        if let Some(flag) = cancel_flag
                            && flag.load(Ordering::Relaxed)
                        {
                            interrupted = true;
                            break;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let rem = deadline.saturating_duration_since(now);
                        let slice = if cancel_flag.is_some() {
                            rem.min(Duration::from_millis(25))
                        } else {
                            rem
                        };
                        let (guard, _) = slot
                            .cvar
                            .wait_timeout(out, slice)
                            .unwrap_or_else(PoisonError::into_inner);
                        out = guard;
                    }
                }
            }
        } // Drop `slot.outcome` BEFORE acquiring `self.state` (strict internal order: state -> outcome)!

        // Timeout / cancellation cleanup: re-check `slot.outcome` under `self.state` to close the
        // grant/timeout race, and record wait time under the same `self.state` acquisition.
        let waited_us = wait_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        let (res, woken_after_cancel) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            let (res, woken) = match *out {
                WaitOutcome::Granted => {
                    drop(out);
                    (
                        Ok(if is_upgrade {
                            AcquireResult::Upgraded
                        } else {
                            AcquireResult::NewlyAcquired
                        }),
                        Vec::new(),
                    )
                }
                WaitOutcome::DeadlockVictim => {
                    drop(out);
                    (Err(SqlError::deadlock()), Vec::new())
                }
                WaitOutcome::Waiting | WaitOutcome::Aborted => {
                    *out = WaitOutcome::Aborted;
                    drop(out);
                    let mut woken = Vec::new();
                    if let Some(awaited) = st.waiting_for.remove(&tx_id) {
                        if let Some(entry) = st.locks.get_mut(&awaited) {
                            entry.waiters.retain(|w| w.tx_id != tx_id);
                        }
                        woken = grant_eligible_waiters_locked(&mut st, &awaited);
                    }
                    st.waiter_slots.remove(&tx_id);
                    if interrupted {
                        (Err(SqlError::query_interrupted()), woken)
                    } else {
                        st.lock_wait_timeouts += 1;
                        (Err(SqlError::lock_wait_timeout()), woken)
                    }
                }
            };
            record_lock_wait_locked(&mut st, waited_us);
            (res, woken)
        };
        for s in woken_after_cancel {
            s.cvar.notify_one();
        }
        (res, waited_us)
    }

    /// Releases a single lock `key` held by `tx_id` (used for statement-level savepoint rollback
    /// when a statement fails with `1062` / `1264` / `1205` / `3572`) and wakes any newly eligible
    /// FIFO waiters.
    pub fn release_key(&self, tx_id: u64, key: &LockKey) {
        let to_notify = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut remove_tx_entry = false;
            if let Some(held) = st.held_by.get_mut(&tx_id) {
                // From the end: locks given back early are mostly the last ones taken.
                if let Some(pos) = held.iter().rposition(|k| k == key) {
                    held.swap_remove(pos);
                }
                remove_tx_entry = held.is_empty();
            }
            if remove_tx_entry {
                st.held_by.remove(&tx_id);
            }
            st.forget_reference(tx_id, key);
            release_holder_and_handoff_locked(&mut st, tx_id, key)
        };
        for next_slot in to_notify {
            next_slot.cvar.notify_one();
        }
    }

    /// Releases EVERY lock held by `tx_id` (used on `COMMIT`/ELR, `ROLLBACK`, `Deadlock`, and
    /// RAII `Drop` on disconnect / `KILL CONNECTION`), handing each released key to newly eligible
    /// FIFO waiters via targeted `Condvar::notify_one()`.
    pub fn release_all(&self, tx_id: u64) {
        self.release_all_after_commit(tx_id, 0);
    }

    /// [`Self::release_all`] for a transaction whose commit `commit_seq` is staged but not
    /// published: whoever takes one of the locks next learns of it by
    /// [`Self::released_by_commit`]. `0` means that there is nothing to wait for.
    pub fn release_all_after_commit(&self, tx_id: u64, commit_seq: u64) {
        let to_notify: Vec<Arc<WaiterSlot>> = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut wake_list = Vec::new();

            // Defensive cleanup in case tx_id was still recorded as waiting.
            if let Some(awaited) = st.waiting_for.remove(&tx_id) {
                if let Some(entry) = st.locks.get_mut(&awaited) {
                    entry.waiters.retain(|w| w.tx_id != tx_id);
                }
                wake_list.extend(grant_eligible_waiters_locked(&mut st, &awaited));
            }
            st.waiter_slots.remove(&tx_id);
            st.reference_keys.remove(&tx_id);

            st.claimed_tables.retain(|_, holder| *holder != tx_id);
            if let Some(keys) = st.held_by.remove(&tx_id) {
                for key in keys {
                    if commit_seq > 0 && matches!(key, LockKey::NewKeys { .. }) {
                        (self.claim_released_by).fetch_max(commit_seq, Ordering::AcqRel);
                    } else if commit_seq > 0 {
                        self.release_slot(&key)
                            .fetch_max(commit_seq, Ordering::AcqRel);
                    }
                    // Without a waiter the lock goes away with its last holder.
                    let Entry::Occupied(mut lock) = st.locks.entry(key) else {
                        continue;
                    };
                    if lock.get_mut().holders.remove(&tx_id).is_none() {
                        continue;
                    }
                    if lock.get().holders.is_empty() && lock.get().waiters.is_empty() {
                        lock.remove();
                    } else {
                        let key = lock.key().clone();
                        wake_list.extend(grant_eligible_waiters_locked(&mut st, &key));
                    }
                }
            }
            wake_list
        }; // Release L1 mutex BEFORE waking waiters!

        for slot in to_notify {
            slot.cvar.notify_one();
        }
    }
}

/// Records one completed lock-wait duration while the caller already holds `LockManagerState` (L1).
fn record_lock_wait_locked(st: &mut LockManagerState, waited_us: u64) {
    if waited_us == 0 {
        return;
    }
    st.total_lock_wait_us = st.total_lock_wait_us.saturating_add(waited_us);
    st.max_lock_wait_us = st.max_lock_wait_us.max(waited_us);
}

/// Removes `tx_id` from `key`'s holder set and wakes all newly compatible FIFO waiters (or removes
/// the entry if empty). Caller MUST hold `LockManagerState`.
fn release_holder_and_handoff_locked(
    st: &mut LockManagerState,
    tx_id: u64,
    key: &LockKey,
) -> Vec<Arc<WaiterSlot>> {
    let removed = st
        .locks
        .get_mut(key)
        .is_some_and(|e| e.holders.remove(&tx_id).is_some());
    if !removed {
        return Vec::new();
    }
    grant_eligible_waiters_locked(st, key)
}

/// Grants locks to the head of `key`'s FIFO wait queue while compatible with active holders
/// (waking consecutive compatible waiters together, or a single `Exclusive`/upgrade waiter), and
/// cleans up `st.locks[key]` once both holders and waiters are empty. Caller MUST hold L1.
fn grant_eligible_waiters_locked(st: &mut LockManagerState, key: &LockKey) -> Vec<Arc<WaiterSlot>> {
    let mut wake_list = Vec::new();
    while let Some(entry) = st.locks.get_mut(key) {
        let Some(front) = entry.waiters.front() else {
            if entry.holders.is_empty() {
                st.locks.remove(key);
            }
            break;
        };
        let can_grant = (entry.holders.iter())
            .all(|(&holder, held)| holder == front.tx_id || !held.conflicts_with(front.mode));
        if !can_grant {
            break;
        }
        let slot = entry.waiters.pop_front().expect("checked front");
        let next_tx = slot.tx_id;
        let was_already_holder = entry.holders.contains_key(&next_tx);
        entry.holders.insert(next_tx, slot.mode);
        st.waiting_for.remove(&next_tx);
        st.waiter_slots.remove(&next_tx);
        if !was_already_holder {
            st.held_by.entry(next_tx).or_default().push(key.clone());
        }
        if slot.set_outcome(WaitOutcome::Granted) {
            wake_list.push(slot.clone());
        }
        if slot.mode == LockMode::Exclusive {
            break;
        }
    }
    wake_list
}

/// Collects every transaction `tx` currently blocking a waiter `(requester_tx, req_mode, is_upgrade)`
/// on `entry` in the Wait-For Graph.
fn collect_blocking_txs(
    entry: &RowLockEntry,
    requester_tx: u64,
    req_mode: LockMode,
    is_upgrade: bool,
    stop_at_self_in_waiters: bool,
    out: &mut Vec<u64>,
) {
    // 1. Conflicting holders (excluding self).
    for (&holder_tx, &holder_mode) in entry.holders.iter() {
        if holder_tx == requester_tx {
            continue;
        }
        if req_mode.conflicts_with(holder_mode) {
            out.push(holder_tx);
        }
    }
    // 2. Conflicting waiters ahead in queue.
    for w in &entry.waiters {
        if stop_at_self_in_waiters && w.tx_id == requester_tx {
            break;
        }
        if is_upgrade && !w.is_upgrade {
            // Upgrade waiters are placed ahead of non-upgrade waiters and do not wait on them.
            break;
        }
        if w.tx_id == requester_tx {
            continue;
        }
        if req_mode.conflicts_with(w.mode) {
            out.push(w.tx_id);
        }
    }
}

/// Searches the Wait-For Graph for a cycle containing `start_tx` if `start_tx` were to wait on
/// `(requested_key, req_mode, is_upgrade)`. Returns the list of transaction IDs forming the cycle.
fn find_cycle_for(
    st: &LockManagerState,
    start_tx: u64,
    requested_key: &LockKey,
    req_mode: LockMode,
    is_upgrade: bool,
) -> Option<Vec<u64>> {
    let entry = st.locks.get(requested_key)?;
    let mut visited = HashSet::new();
    let mut path = vec![start_tx];

    let mut initial = Vec::with_capacity(entry.holders.len() + entry.waiters.len());
    collect_blocking_txs(entry, start_tx, req_mode, is_upgrade, false, &mut initial);

    for next in initial {
        if next == start_tx {
            return Some(path);
        }
        if dfs_to_target(st, next, start_tx, &mut visited, &mut path) {
            return Some(path);
        }
    }
    None
}

fn dfs_to_target(
    st: &LockManagerState,
    cur: u64,
    target: u64,
    visited: &mut HashSet<u64>,
    path: &mut Vec<u64>,
) -> bool {
    if !visited.insert(cur) {
        return false;
    }
    path.push(cur);

    if let Some(awaited_key) = st.waiting_for.get(&cur)
        && let Some(entry) = st.locks.get(awaited_key)
    {
        let (cur_mode, cur_upgrade) = st
            .waiter_slots
            .get(&cur)
            .map_or((LockMode::Exclusive, false), |s| (s.mode, s.is_upgrade));
        let mut blockers = Vec::with_capacity(entry.holders.len() + entry.waiters.len());
        collect_blocking_txs(entry, cur, cur_mode, cur_upgrade, true, &mut blockers);
        for next in blockers {
            if next == target {
                return true;
            }
            if dfs_to_target(st, next, target, visited, path) {
                return true;
            }
        }
    }

    path.pop();
    false
}

/// Owned RAII guard binding a transaction ID to its `RowLockManager` so abrupt disconnect,
/// rollback, or panic-free error paths ALWAYS release all held locks.
#[derive(Debug)]
pub struct TxLockToken {
    tx_id: u64,
    lock_mgr: Arc<RowLockManager>,
    released: bool,
}

impl TxLockToken {
    pub fn new(tx_id: u64, lock_mgr: Arc<RowLockManager>) -> Self {
        Self {
            tx_id,
            lock_mgr,
            released: false,
        }
    }

    pub fn tx_id(&self) -> u64 {
        self.tx_id
    }

    /// Releases all locks immediately.
    pub fn release_now(&mut self) {
        self.release_after_commit(0);
    }

    /// Early Lock Release: gives up all locks right after the commit `commit_seq` was put into the
    /// log queue, before it is synced and published.
    pub fn release_after_commit(&mut self, commit_seq: u64) {
        if !self.released {
            self.released = true;
            self.lock_mgr
                .release_all_after_commit(self.tx_id, commit_seq);
        }
    }
}

impl Drop for TxLockToken {
    fn drop(&mut self) {
        self.release_now();
    }
}

// ============================================================================
// Level L_table: Cross-Session Table Lock Manager (`LOCK TABLES` / `UNLOCK TABLES`)
// Strict lock order: `L_backup -> L_table -> L0 -> L1 -> L1.5 -> WriteGate -> L2 -> L2.5/L3 -> L4`.
// ============================================================================

/// Canonical table lock key: `(db_ascii_lowercase, exact_table_name)`.
pub type TableLockKey = (String, String);

/// Table lock compatibility matrix preserving Stage 6 concurrent row-level DML:
/// - `Ddl`: compatible with `StmtRead`, `StmtWrite`, `Ddl`; blocked by `TableRead`, `TableWrite`.
/// - `StmtRead`: compatible with `StmtRead`, `StmtWrite`, `TableRead`; blocked by `TableWrite`.
/// - `StmtWrite`: compatible with `StmtRead`, `StmtWrite`; blocked by `TableRead`, `TableWrite`.
/// - `TableRead`: compatible with `StmtRead`, `TableRead`; blocked by `StmtWrite`, `TableWrite`.
/// - `TableWrite`: exclusive against all other owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableLockMode {
    StmtRead,
    StmtWrite,
    /// A DDL statement: waits for `LOCK TABLES`, not for other statements.
    Ddl,
    TableRead,
    TableWrite,
}

impl TableLockMode {
    pub const fn is_compatible(self, other: Self) -> bool {
        match (self, other) {
            (Self::StmtRead, Self::TableWrite) | (Self::TableWrite, Self::StmtRead) => false,
            (Self::StmtRead, _) => true,
            (Self::StmtWrite, Self::StmtRead | Self::StmtWrite | Self::Ddl) => true,
            (Self::Ddl, Self::StmtRead | Self::StmtWrite | Self::Ddl) => true,
            (Self::Ddl, Self::TableRead | Self::TableWrite) => false,
            (Self::TableRead, Self::Ddl) => false,
            (Self::StmtWrite, Self::TableRead | Self::TableWrite) => false,
            (Self::TableRead, Self::StmtRead | Self::TableRead) => true,
            (Self::TableRead, Self::StmtWrite | Self::TableWrite) => false,
            (Self::TableWrite, _) => false,
        }
    }

    pub const fn is_write(self) -> bool {
        matches!(self, Self::StmtWrite | Self::TableWrite)
    }

    pub const fn is_explicit(self) -> bool {
        matches!(self, Self::TableRead | Self::TableWrite)
    }

    pub const fn strength(self) -> u8 {
        match self {
            Self::StmtRead => 1,
            Self::StmtWrite => 2,
            Self::Ddl => 3,
            Self::TableRead => 4,
            Self::TableWrite => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableWaitOutcome {
    Waiting,
    Granted { prior: Option<TableLockMode> },
    Aborted,
}

#[derive(Debug)]
struct TableWaiterSlot {
    owner_id: u64,
    mode: TableLockMode,
    outcome: Mutex<TableWaitOutcome>,
    cvar: Condvar,
}

impl TableWaiterSlot {
    fn new(owner_id: u64, mode: TableLockMode) -> Self {
        Self {
            owner_id,
            mode,
            outcome: Mutex::new(TableWaitOutcome::Waiting),
            cvar: Condvar::new(),
        }
    }

    fn set_outcome(&self, next: TableWaitOutcome) -> bool {
        let mut st = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        if *st == TableWaitOutcome::Waiting {
            *st = next;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
struct TableLockEntry {
    holders: HashMap<u64, TableLockMode>,
    waiters: VecDeque<Arc<TableWaiterSlot>>,
}

#[derive(Debug, Default)]
struct TableLockManagerState {
    locks: HashMap<TableLockKey, TableLockEntry>,
}

impl TableLockManagerState {
    fn add_waits_to(&self, graph: &mut WaitGraph) {
        for entry in self.locks.values() {
            for (i, waiter) in entry.waiters.iter().enumerate() {
                let holders = (entry.holders.iter())
                    .filter(|(_, held)| !waiter.mode.is_compatible(**held))
                    .map(|(owner, _)| *owner);
                // They get the lock in the order in which they came.
                let earlier = (entry.waiters.iter().take(i)).map(|earlier| earlier.owner_id);
                graph.add(
                    waiter.owner_id,
                    holders.chain(earlier),
                    !waiter.mode.is_explicit() && waiter.mode != TableLockMode::Ddl,
                );
            }
        }
    }
}

/// Cross-session table-level lock manager sitting strictly above `L0` (`SchemaLock`).
#[derive(Debug)]
pub struct TableLockManager {
    state: Mutex<TableLockManagerState>,
    next_owner_id: AtomicU64,
    /// The waits for these can be part of a circle.
    metadata_locks: Arc<MetadataLocks>,
}

impl Default for TableLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TableLockManager {
    pub fn new() -> Self {
        Self::with_metadata_locks(Arc::default())
    }

    pub fn with_metadata_locks(metadata_locks: Arc<MetadataLocks>) -> Self {
        Self {
            state: Mutex::new(TableLockManagerState::default()),
            next_owner_id: AtomicU64::new(1),
            metadata_locks,
        }
    }

    /// Whether `owner_id` waits in a circle and is the one to give up. Takes the lock on the
    /// metadata locks, and takes a transaction that waits for them out of their queue.
    fn must_give_up(&self, st: &TableLockManagerState, owner_id: u64) -> bool {
        let mut metadata = self.metadata_locks.lock();
        let mut graph = WaitGraph::default();
        st.add_waits_to(&mut graph);
        metadata.add_waits_to(&mut graph);
        let give_up = graph.must_give_up(owner_id);
        if give_up {
            (metadata.waiting_shared).retain(|waiter| waiter.owner_id != owner_id);
        }
        give_up
    }

    /// For a transaction that waits for metadata locks: fails if it has to give up.
    pub fn check_metadata_wait(&self, owner_id: u64) -> Result<(), SqlError> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match self.must_give_up(&st, owner_id) {
            true => Err(SqlError::deadlock()),
            false => Ok(()),
        }
    }

    /// The mode in which `owner_id` holds `key`.
    pub fn held_mode(&self, owner_id: u64, key: &TableLockKey) -> Option<TableLockMode> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.locks.get(key)?.holders.get(&owner_id).copied()
    }

    /// Takes back an upgrade: `owner_id` holds `key` in `mode` again.
    pub fn downgrade(&self, owner_id: u64, key: &TableLockKey, mode: TableLockMode) {
        self.rollback_acquired(owner_id, &[(key.clone(), Some(mode))]);
    }

    /// Allocates a unique monotonic session owner ID (never collides with embedded `conn_id = 0`).
    pub fn alloc_owner_id(&self) -> u64 {
        self.next_owner_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Acquires a canonically sorted, deduplicated set of table locks for `owner_id`.
    ///
    /// Returns the list of keys newly acquired by this call (keys `owner_id` did not previously
    /// hold) so callers only release locks they added. If `requests` is unsorted or contains
    /// duplicate keys, entries are canonically sorted and merged to the strongest mode per key.
    ///
    /// Invariant: callers should not request a stronger mode for a key `owner_id` already holds
    /// unless the original holder remains responsible for releasing that key; on timeout (`1205`)
    /// or cancellation (`1317`), partial acquisitions are removed and any upgraded pre-existing
    /// lock is restored to its prior mode before returning `Err`.
    pub fn acquire_sorted(
        &self,
        owner_id: u64,
        requests: &[(TableLockKey, TableLockMode)],
        timeout: Duration,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<Vec<TableLockKey>, SqlError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let owned_dedup;
        let effective: &[(TableLockKey, TableLockMode)] =
            if requests.windows(2).all(|w| w[0].0 < w[1].0) {
                requests
            } else {
                let mut merged: std::collections::BTreeMap<TableLockKey, TableLockMode> =
                    std::collections::BTreeMap::new();
                for (k, m) in requests {
                    merged
                        .entry(k.clone())
                        .and_modify(|cur| {
                            if m.strength() > cur.strength() {
                                *cur = *m;
                            }
                        })
                        .or_insert(*m);
                }
                owned_dedup = merged.into_iter().collect::<Vec<_>>();
                &owned_dedup
            };

        let deadline = Instant::now() + timeout;
        loop {
            match self.acquire_all(owner_id, effective, deadline, cancel_flag) {
                // The others can go on now that these locks are free again. An owner that holds
                // nothing else has lost nothing by that, so it starts over.
                Err(err)
                    if err.category == ErrorCategory::Deadlock && !self.holds_any(owner_id) =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                result => return result,
            }
        }
    }

    fn acquire_all(
        &self,
        owner_id: u64,
        requests: &[(TableLockKey, TableLockMode)],
        deadline: Instant,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<Vec<TableLockKey>, SqlError> {
        let mut rollback: Vec<(TableLockKey, Option<TableLockMode>)> =
            Vec::with_capacity(requests.len());
        let mut newly_acquired = Vec::with_capacity(requests.len());
        for (key, mode) in requests {
            match self.acquire_one(owner_id, key, *mode, deadline, cancel_flag) {
                Ok(AcquireOneOutcome::Unchanged) => {}
                Ok(AcquireOneOutcome::Acquired { prior }) => {
                    if prior.is_none() {
                        newly_acquired.push(key.clone());
                    }
                    rollback.push((key.clone(), prior));
                }
                Err(err) => {
                    self.rollback_acquired(owner_id, &rollback);
                    return Err(err);
                }
            }
        }
        Ok(newly_acquired)
    }

    fn holds_any(&self, owner_id: u64) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let metadata = self.metadata_locks.lock();
        (st.locks.values()).any(|entry| entry.holders.contains_key(&owner_id))
            || (metadata.tables.values()).any(|entry| entry.shared.contains_key(&owner_id))
    }

    fn acquire_one(
        &self,
        owner_id: u64,
        key: &TableLockKey,
        mode: TableLockMode,
        deadline: Instant,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<AcquireOneOutcome, SqlError> {
        if let Some(flag) = cancel_flag
            && flag.load(Ordering::Relaxed)
        {
            return Err(SqlError::query_interrupted());
        }

        let slot = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = st.locks.entry(key.clone()).or_default();
            if let Some(&cur) = entry.holders.get(&owner_id) {
                if cur.strength() >= mode.strength() {
                    return Ok(AcquireOneOutcome::Unchanged);
                }
                if entry.holders.len() == 1
                    && entry
                        .waiters
                        .iter()
                        .all(|w| w.owner_id == owner_id || mode.is_compatible(w.mode))
                {
                    entry.holders.insert(owner_id, mode);
                    return Ok(AcquireOneOutcome::Acquired { prior: Some(cur) });
                }
            }

            let compatible_with_holders = entry
                .holders
                .iter()
                .all(|(&h_owner, &h_mode)| h_owner == owner_id || mode.is_compatible(h_mode));
            let compatible_with_waiters = entry
                .waiters
                .iter()
                .all(|w| w.owner_id == owner_id || mode.is_compatible(w.mode));
            if compatible_with_holders && compatible_with_waiters {
                let prior = entry.holders.insert(owner_id, mode);
                return Ok(AcquireOneOutcome::Acquired { prior });
            }

            let slot = Arc::new(TableWaiterSlot::new(owner_id, mode));
            entry.waiters.push_back(Arc::clone(&slot));
            if self.must_give_up(&st, owner_id) {
                // Nobody has been let past this waiter yet, so taking it out wakes nobody.
                if let Some(entry) = st.locks.get_mut(key) {
                    entry.waiters.pop_back();
                }
                return Err(SqlError::deadlock());
            }
            slot
        };

        let mut outcome_guard = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next_look = Instant::now();
        loop {
            match *outcome_guard {
                TableWaitOutcome::Granted { prior } => {
                    return Ok(AcquireOneOutcome::Acquired { prior });
                }
                TableWaitOutcome::Aborted => return Err(SqlError::query_interrupted()),
                TableWaitOutcome::Waiting => {}
            }
            let cancelled = cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed));
            let now = Instant::now();
            // Strict lock order: drop `slot.outcome` BEFORE acquiring `self.state`.
            drop(outcome_guard);
            // Others may have closed a circle since this began to wait. The one that gives up
            // leaves the queue before anybody else looks. Looking costs more with every waiter,
            // so it is not done each time round.
            if now >= next_look {
                next_look = now + Duration::from_millis(100);
                if let Some(wake_list) = self.give_up_if_deadlocked(owner_id, key, &slot) {
                    for w in wake_list {
                        w.cvar.notify_one();
                    }
                    return Err(SqlError::deadlock());
                }
            }
            if cancelled || now >= deadline {
                let granted_prior = {
                    let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let slot_out = *slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
                    if let TableWaitOutcome::Granted { prior } = slot_out {
                        Ok(prior)
                    } else {
                        let _ = slot.set_outcome(TableWaitOutcome::Aborted);
                        let mut wake = Vec::new();
                        if let Some(entry) = st.locks.get_mut(key) {
                            entry.waiters.retain(|w| !Arc::ptr_eq(w, &slot));
                        }
                        wake.extend(grant_eligible_table_waiters_locked(&mut st, key));
                        Err(wake)
                    }
                };
                match granted_prior {
                    Ok(prior) => return Ok(AcquireOneOutcome::Acquired { prior }),
                    Err(wake_list) => {
                        for w in wake_list {
                            w.cvar.notify_one();
                        }
                        return Err(if cancelled {
                            SqlError::query_interrupted()
                        } else {
                            SqlError::lock_wait_timeout()
                        });
                    }
                }
            }
            let wait_slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            outcome_guard = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            if *outcome_guard != TableWaitOutcome::Waiting {
                continue;
            }
            let (next_guard, _) = slot
                .cvar
                .wait_timeout(outcome_guard, wait_slice)
                .unwrap_or_else(PoisonError::into_inner);
            outcome_guard = next_guard;
        }
    }

    /// Takes the waiter `slot` for `key` out of the queue if it has to give up, and returns whom
    /// that lets through.
    fn give_up_if_deadlocked(
        &self,
        owner_id: u64,
        key: &TableLockKey,
        slot: &Arc<TableWaiterSlot>,
    ) -> Option<Vec<Arc<TableWaiterSlot>>> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting = *slot.outcome.lock().unwrap_or_else(PoisonError::into_inner)
            == TableWaitOutcome::Waiting;
        if !waiting || !self.must_give_up(&st, owner_id) {
            return None;
        }
        let _ = slot.set_outcome(TableWaitOutcome::Aborted);
        if let Some(entry) = st.locks.get_mut(key) {
            entry.waiters.retain(|w| !Arc::ptr_eq(w, slot));
        }
        Some(grant_eligible_table_waiters_locked(&mut st, key))
    }

    fn rollback_acquired(&self, owner_id: u64, acquired: &[(TableLockKey, Option<TableLockMode>)]) {
        if acquired.is_empty() {
            return;
        }
        let to_notify = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut wake_list = Vec::new();
            for (key, prior) in acquired {
                let changed = if let Some(entry) = st.locks.get_mut(key) {
                    match prior {
                        Some(prev_mode) => {
                            entry.holders.insert(owner_id, *prev_mode);
                            true
                        }
                        None => entry.holders.remove(&owner_id).is_some(),
                    }
                } else {
                    false
                };
                if changed {
                    wake_list.extend(grant_eligible_table_waiters_locked(&mut st, key));
                }
            }
            wake_list
        };
        for w in to_notify {
            w.cvar.notify_one();
        }
    }

    /// Releases `keys` held by `owner_id` and wakes newly eligible FIFO waiters outside the mutex.
    pub fn release_keys(&self, owner_id: u64, keys: &[TableLockKey]) {
        if keys.is_empty() {
            return;
        }
        let to_notify = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut wake_list = Vec::new();
            for key in keys {
                let removed = st
                    .locks
                    .get_mut(key)
                    .is_some_and(|e| e.holders.remove(&owner_id).is_some());
                if removed {
                    wake_list.extend(grant_eligible_table_waiters_locked(&mut st, key));
                }
            }
            wake_list
        };
        for w in to_notify {
            w.cvar.notify_one();
        }
    }

    /// Returns the number of table keys currently tracked (active holders or waiters).
    pub fn tracked_table_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .locks
            .len()
    }

    /// Returns the total number of queued waiters across all tracked table locks.
    pub fn active_waiters(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .locks
            .values()
            .map(|e| e.waiters.len())
            .sum()
    }
}

enum AcquireOneOutcome {
    Unchanged,
    Acquired { prior: Option<TableLockMode> },
}

fn grant_eligible_table_waiters_locked(
    st: &mut TableLockManagerState,
    key: &TableLockKey,
) -> Vec<Arc<TableWaiterSlot>> {
    let mut wake_list = Vec::new();
    while let Some(entry) = st.locks.get_mut(key) {
        let Some(front) = entry.waiters.front() else {
            if entry.holders.is_empty() {
                st.locks.remove(key);
            }
            break;
        };
        let can_grant = entry.holders.iter().all(|(&h_owner, &h_mode)| {
            h_owner == front.owner_id || front.mode.is_compatible(h_mode)
        });
        if !can_grant {
            break;
        }
        let slot = entry.waiters.pop_front().expect("checked front");
        let prior = entry.holders.get(&slot.owner_id).copied();
        if slot.set_outcome(TableWaitOutcome::Granted { prior }) {
            entry.holders.insert(slot.owner_id, slot.mode);
            wake_list.push(slot);
        }
    }
    wake_list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCategory;
    use std::sync::Barrier;
    use std::thread;

    fn pk(id: u32) -> LockKey {
        LockKey::PrimaryRow {
            table_id: 1,
            key: id.to_be_bytes().to_vec().into(),
        }
    }

    #[test]
    fn reference_locks_do_not_count_against_the_lock_limit() {
        let mgr = RowLockManager::with_max_locks_per_tx(2);
        let tx = mgr.alloc_tx_id();
        let wait = Duration::from_secs(1);
        let reference = |id| mgr.acquire_reference(tx, pk(id), wait, None).0.unwrap();

        assert!(mgr.acquire(tx, pk(1), wait).unwrap());
        assert_eq!(reference(2), AcquireResult::NewlyAcquired);
        assert_eq!(reference(3), AcquireResult::NewlyAcquired);
        assert_eq!(reference(1), AcquireResult::AlreadyHeld);
        assert!(mgr.holds(tx, &pk(2), LockMode::Shared));
        assert!(!mgr.holds(tx, &pk(2), LockMode::Exclusive));
        assert!(mgr.acquire(tx, pk(4), wait).unwrap());
        assert_eq!(mgr.acquire(tx, pk(5), wait).unwrap_err().errno, 1206);

        // Releasing a reference gives nothing back to the limit.
        mgr.release_key(tx, &pk(2));
        assert_eq!(mgr.acquire(tx, pk(5), wait).unwrap_err().errno, 1206);
        mgr.release_key(tx, &pk(4));
        assert!(mgr.acquire(tx, pk(5), wait).unwrap());
        mgr.release_all(tx);
        assert_eq!(mgr.metrics().active_locks, 0);
    }

    #[test]
    fn reentrant_lock_and_fifo_handoff() {
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        let tx2 = mgr.alloc_tx_id();

        assert!(mgr.acquire(tx1, pk(1), Duration::from_secs(1)).unwrap());
        assert!(!mgr.acquire(tx1, pk(1), Duration::from_secs(1)).unwrap()); // reentrant

        let mgr2 = Arc::clone(&mgr);
        let h = thread::spawn(move || mgr2.acquire(tx2, pk(1), Duration::from_secs(2)).unwrap());

        // Wait for the worker to queue, including on a busy test runner.
        let deadline = Instant::now() + Duration::from_secs(1);
        while mgr.metrics().active_waiters == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(mgr.metrics().active_waiters, 1);
        mgr.release_all(tx1);

        assert!(h.join().unwrap());
        mgr.release_all(tx2);
        assert_eq!(mgr.metrics().active_locks, 0);
        assert_eq!(mgr.metrics().active_waiters, 0);
    }

    #[test]
    fn a_claimed_table_gives_no_new_locks_to_others() {
        let mgr = Arc::new(RowLockManager::new());
        let (claimer, other) = (mgr.alloc_tx_id(), mgr.alloc_tx_id());
        let long = Duration::from_secs(20);
        assert!(mgr.acquire(other, pk(1), long).unwrap());
        assert_eq!(mgr.claim_table(claimer, 1, long, None).unwrap(), [pk(1)]);
        // What it holds stays, also for more.
        assert!(!mgr.acquire(other, pk(1), long).unwrap());
        let try_lock = |key| mgr.try_acquire_lock(other, key, LockMode::Shared).unwrap();
        assert_eq!(try_lock(pk(2)), TryLockResult::Contended);
        let elsewhere = LockKey::PrimaryRow {
            table_id: 2,
            key: vec![1].into(),
        };
        assert_eq!(try_lock(elsewhere), TryLockResult::NewlyAcquired);
        let short = Duration::from_millis(30);
        assert_eq!(mgr.acquire(other, pk(2), short).unwrap_err().errno, 1205);

        let waiter = {
            let mgr = Arc::clone(&mgr);
            std::thread::spawn(move || {
                let result = mgr.acquire(other, pk(2), long);
                mgr.release_all(other);
                result
            })
        };
        while mgr.metrics().active_waiters == 0 {
            std::thread::yield_now();
        }
        // Whoever has to wait for the other one then is a deadlock.
        assert_eq!(mgr.acquire(claimer, pk(1), long).ok(), Some(true));
        assert_eq!(waiter.join().unwrap().unwrap_err().errno, 1213);
        mgr.release_all_after_commit(claimer, 7);
        assert_eq!(mgr.released_by_commit(&pk(3)), 7);
        assert!(mgr.acquire(other, pk(3), short).unwrap());
        mgr.release_all(other);
        assert_eq!(mgr.metrics().active_locks, 0);
    }

    #[test]
    fn two_tx_deadlock_aborts_youngest_both_arrival_orders() {
        // Case A: younger tx (tx2) completes the cycle -> self-victim
        {
            let mgr = Arc::new(RowLockManager::new());
            let tx1 = mgr.alloc_tx_id();
            let tx2 = mgr.alloc_tx_id();
            assert!(tx1 < tx2);

            let b = Arc::new(Barrier::new(2));
            let m1 = Arc::clone(&mgr);
            let b1 = Arc::clone(&b);
            let h1 = thread::spawn(move || {
                m1.acquire(tx1, pk(1), Duration::from_secs(2)).unwrap();
                b1.wait();
                // Wait on pk(2) first so tx2 hits the cycle as self-victim.
                let res = m1.acquire(tx1, pk(2), Duration::from_secs(2));
                m1.release_all(tx1);
                res
            });

            mgr.acquire(tx2, pk(2), Duration::from_secs(2)).unwrap();
            b.wait();
            thread::sleep(Duration::from_millis(25));
            let err = mgr.acquire(tx2, pk(1), Duration::from_secs(2)).unwrap_err();
            assert_eq!(err.category, ErrorCategory::Deadlock);
            assert_eq!(err.errno, 1213);
            assert_eq!(err.sqlstate, "40001");
            mgr.release_all(tx2);

            assert!(h1.join().unwrap().unwrap());
            assert_eq!(mgr.metrics().active_locks, 0);
            assert_eq!(mgr.metrics().deadlocks_detected, 1);
        }

        // Case B: older tx (tx1) completes the cycle -> remote-victim wakes tx2!
        {
            let mgr = Arc::new(RowLockManager::new());
            let tx1 = mgr.alloc_tx_id();
            let tx2 = mgr.alloc_tx_id();
            assert!(tx1 < tx2);

            let b = Arc::new(Barrier::new(2));
            let m2 = Arc::clone(&mgr);
            let b2 = Arc::clone(&b);
            let h2 = thread::spawn(move || {
                m2.acquire(tx2, pk(2), Duration::from_secs(2)).unwrap();
                b2.wait();
                // tx2 waits on pk(1) first; when tx1 requests pk(2), tx2 must be woken as victim!
                let err = m2.acquire(tx2, pk(1), Duration::from_secs(2)).unwrap_err();
                m2.release_all(tx2);
                err
            });

            mgr.acquire(tx1, pk(1), Duration::from_secs(2)).unwrap();
            b.wait();
            thread::sleep(Duration::from_millis(25));
            assert!(mgr.acquire(tx1, pk(2), Duration::from_secs(2)).unwrap());
            mgr.release_all(tx1);

            let err = h2.join().unwrap();
            assert_eq!(err.category, ErrorCategory::Deadlock);
            assert_eq!(err.errno, 1213);
            assert_eq!(err.sqlstate, "40001");
            assert_eq!(mgr.metrics().active_locks, 0);
            assert_eq!(mgr.metrics().deadlocks_detected, 1);
        }
    }

    #[test]
    fn three_tx_cycle_aborts_youngest_and_cleans_up() {
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        let tx2 = mgr.alloc_tx_id();
        let tx3 = mgr.alloc_tx_id();

        let b = Arc::new(Barrier::new(3));

        let m1 = Arc::clone(&mgr);
        let b1 = Arc::clone(&b);
        let h1 = thread::spawn(move || {
            m1.acquire(tx1, pk(1), Duration::from_secs(2)).unwrap();
            b1.wait();
            let r = m1.acquire(tx1, pk(2), Duration::from_secs(2));
            m1.release_all(tx1);
            r
        });

        let m2 = Arc::clone(&mgr);
        let b2 = Arc::clone(&b);
        let h2 = thread::spawn(move || {
            m2.acquire(tx2, pk(2), Duration::from_secs(2)).unwrap();
            b2.wait();
            let r = m2.acquire(tx2, pk(3), Duration::from_secs(2));
            m2.release_all(tx2);
            r
        });

        mgr.acquire(tx3, pk(3), Duration::from_secs(2)).unwrap();
        b.wait();
        thread::sleep(Duration::from_millis(25));
        let err = mgr.acquire(tx3, pk(1), Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.errno, 1213);
        assert_eq!(err.sqlstate, "40001");
        mgr.release_all(tx3);

        assert!(h1.join().unwrap().unwrap());
        assert!(h2.join().unwrap().unwrap());
        assert_eq!(mgr.metrics().active_locks, 0);
        assert_eq!(mgr.metrics().active_waiters, 0);
    }

    #[test]
    fn lock_wait_timeout_returns_1205_and_cleans_waiter() {
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        let tx2 = mgr.alloc_tx_id();

        mgr.acquire(tx1, pk(1), Duration::from_secs(1)).unwrap();
        let err = mgr
            .acquire(tx2, pk(1), Duration::from_millis(40))
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::LockTimeout);
        assert_eq!(err.errno, 1205);
        assert_eq!(err.sqlstate, "HY000");
        assert_eq!(mgr.metrics().active_waiters, 0);
        assert_eq!(mgr.metrics().lock_wait_timeouts, 1);

        mgr.release_all(tx1);
        assert_eq!(mgr.metrics().active_locks, 0);
    }

    #[test]
    fn shared_locks_compatible_and_exclusive_blocks_until_all_shared_release() {
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        let tx2 = mgr.alloc_tx_id();
        let tx3 = mgr.alloc_tx_id();

        assert_eq!(
            mgr.acquire_mode(tx1, pk(1), LockMode::Shared, Duration::from_secs(1))
                .unwrap(),
            AcquireResult::NewlyAcquired
        );
        assert_eq!(
            mgr.acquire_mode(tx2, pk(1), LockMode::Shared, Duration::from_secs(1))
                .unwrap(),
            AcquireResult::NewlyAcquired
        );
        // Re-acquiring Shared by same tx is idempotent.
        assert_eq!(
            mgr.acquire_mode(tx1, pk(1), LockMode::Shared, Duration::from_secs(1))
                .unwrap(),
            AcquireResult::AlreadyHeld
        );
        // Non-blocking Exclusive is contended while Shared holders exist.
        assert_eq!(
            mgr.try_acquire_lock(tx3, pk(1), LockMode::Exclusive)
                .unwrap(),
            TryLockResult::Contended
        );

        let mgr_c = Arc::clone(&mgr);
        let h = thread::spawn(move || {
            mgr_c
                .acquire_mode(tx3, pk(1), LockMode::Exclusive, Duration::from_secs(2))
                .unwrap()
        });

        thread::sleep(Duration::from_millis(20));
        mgr.release_all(tx1);
        // Still held by tx2; tx3 must wait until tx2 releases too.
        thread::sleep(Duration::from_millis(20));
        mgr.release_all(tx2);

        assert_eq!(h.join().unwrap(), AcquireResult::NewlyAcquired);
        mgr.release_all(tx3);
        assert_eq!(mgr.metrics().active_locks, 0);
        assert_eq!(mgr.metrics().active_waiters, 0);
    }

    #[test]
    fn shared_to_exclusive_upgrade_and_upgrade_deadlock_both_orders() {
        // Sole Shared holder upgrades immediately with zero blocking.
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        assert_eq!(
            mgr.try_acquire_lock(tx1, pk(1), LockMode::Shared).unwrap(),
            TryLockResult::NewlyAcquired
        );
        assert_eq!(
            mgr.try_acquire_lock(tx1, pk(1), LockMode::Exclusive)
                .unwrap(),
            TryLockResult::Upgraded
        );
        assert_eq!(
            mgr.try_acquire_lock(tx1, pk(1), LockMode::Shared).unwrap(),
            TryLockResult::AlreadyHeld
        );
        mgr.release_all(tx1);

        // Two Shared holders both attempting Shared -> Exclusive upgrade must detect 1213 cycle
        // cleanly regardless of which transaction requests the upgrade first.
        for youngest_first in [false, true] {
            let mgr = Arc::new(RowLockManager::new());
            let older = mgr.alloc_tx_id();
            let younger = mgr.alloc_tx_id();
            mgr.acquire_mode(older, pk(7), LockMode::Shared, Duration::from_secs(1))
                .unwrap();
            mgr.acquire_mode(younger, pk(7), LockMode::Shared, Duration::from_secs(1))
                .unwrap();

            let (first, second) = if youngest_first {
                (younger, older)
            } else {
                (older, younger)
            };
            let mgr_c = Arc::clone(&mgr);
            let h = thread::spawn(move || {
                let res =
                    mgr_c.acquire_mode(first, pk(7), LockMode::Exclusive, Duration::from_secs(2));
                if res.is_err() {
                    mgr_c.release_all(first);
                }
                res
            });

            thread::sleep(Duration::from_millis(25));
            let res_second =
                mgr.acquire_mode(second, pk(7), LockMode::Exclusive, Duration::from_secs(2));
            if res_second.is_err() {
                mgr.release_all(second);
            }
            let res_first = h.join().unwrap();

            if youngest_first {
                assert_eq!(res_first.unwrap_err().errno, 1213);
                assert_eq!(res_second.unwrap(), AcquireResult::Upgraded);
                mgr.release_all(second);
            } else {
                assert_eq!(res_second.unwrap_err().errno, 1213);
                assert_eq!(res_first.unwrap(), AcquireResult::Upgraded);
                mgr.release_all(first);
            }
            assert_eq!(mgr.metrics().active_locks, 0);
            assert_eq!(mgr.metrics().active_waiters, 0);
        }
    }

    #[test]
    fn queued_exclusive_waiter_timeout_wakes_compatible_shared_waiter_behind_it() {
        let mgr = Arc::new(RowLockManager::new());
        let tx_s1 = mgr.alloc_tx_id();
        let tx_x = mgr.alloc_tx_id();
        let tx_s2 = mgr.alloc_tx_id();

        mgr.acquire_mode(tx_s1, pk(1), LockMode::Shared, Duration::from_secs(1))
            .unwrap();

        let m_x = Arc::clone(&mgr);
        let h_x = thread::spawn(move || {
            m_x.acquire_mode(tx_x, pk(1), LockMode::Exclusive, Duration::from_millis(60))
        });

        thread::sleep(Duration::from_millis(15));
        // tx_s2 arrives behind tx_x, so FIFO fairness queues tx_s2 behind tx_x; once tx_x times
        // out, grant_eligible_waiters_locked MUST immediately wake tx_s2 even while tx_s1 still
        // holds Shared!
        let m_s2 = Arc::clone(&mgr);
        let h_s2 = thread::spawn(move || {
            m_s2.acquire_mode(tx_s2, pk(1), LockMode::Shared, Duration::from_secs(2))
        });

        let err_x = h_x.join().unwrap().unwrap_err();
        assert_eq!(err_x.errno, 1205);
        assert_eq!(h_s2.join().unwrap().unwrap(), AcquireResult::NewlyAcquired);

        mgr.release_all(tx_s1);
        mgr.release_all(tx_s2);
        assert_eq!(mgr.metrics().active_locks, 0);
        assert_eq!(mgr.metrics().active_waiters, 0);
    }

    #[test]
    fn lock_key_display_enforces_128_char_bound_and_unique_prefix() {
        let exact_64 = LockKey::PrimaryRow {
            table_id: 7,
            key: vec![0xab; 64].into(),
        };
        let (tid, disp) = lock_key_display(&exact_64);
        assert_eq!(tid, 7);
        assert_eq!(disp.len(), 128);
        assert!(!disp.ends_with(".."));

        let over_64 = LockKey::PrimaryRow {
            table_id: 7,
            key: vec![0xcd; 65].into(),
        };
        let (_, disp_over) = lock_key_display(&over_64);
        assert_eq!(disp_over.len(), 128);
        assert!(disp_over.ends_with(".."));
        assert!(disp_over[..126].bytes().all(|b| b.is_ascii_hexdigit()));

        let uk_short = LockKey::UniqueKey {
            table_id: 9,
            index_id: 3,
            key: vec![0x01, 0x2a].into(),
        };
        let (uk_tid, uk_disp) = lock_key_display(&uk_short);
        assert_eq!(uk_tid, 9);
        assert_eq!(uk_disp, "idx=3:012a");

        let uk_long = LockKey::UniqueKey {
            table_id: 9,
            index_id: 12,
            key: vec![0xef; 100].into(),
        };
        let (_, uk_long_disp) = lock_key_display(&uk_long);
        assert!(uk_long_disp.starts_with("idx=12:"));
        assert!(uk_long_disp.len() <= 128);
        assert!(uk_long_disp.ends_with(".."));
    }

    #[test]
    fn snapshot_zero_limit_and_fifo_waiter_blocks_waiter_edges() {
        let mgr = Arc::new(RowLockManager::new());
        let tx_s1 = mgr.alloc_tx_id();
        let tx_x = mgr.alloc_tx_id();
        let tx_s2 = mgr.alloc_tx_id();

        mgr.acquire_mode(tx_s1, pk(42), LockMode::Shared, Duration::from_secs(1))
            .unwrap();
        assert!(mgr.snapshot_active_locks(0).is_empty());
        assert!(mgr.snapshot_lock_waits(0).is_empty());

        let m_x = Arc::clone(&mgr);
        let h_x = thread::spawn(move || {
            m_x.acquire_mode(tx_x, pk(42), LockMode::Exclusive, Duration::from_secs(2))
        });
        while mgr.metrics().active_waiters < 1 {
            thread::sleep(Duration::from_millis(2));
        }

        let m_s2 = Arc::clone(&mgr);
        let h_s2 = thread::spawn(move || {
            m_s2.acquire_mode(tx_s2, pk(42), LockMode::Shared, Duration::from_secs(2))
        });
        while mgr.metrics().active_waiters < 2 {
            thread::sleep(Duration::from_millis(2));
        }

        let waits = mgr.snapshot_lock_waits(16);
        assert!(
            waits
                .iter()
                .any(|w| w.requesting_tx_id == tx_x && w.blocking_tx_id == tx_s1),
            "expected holder-blocks-waiter edge (tx_x -> tx_s1), got {waits:?}"
        );
        assert!(
            waits
                .iter()
                .any(|w| w.requesting_tx_id == tx_s2 && w.blocking_tx_id == tx_x),
            "expected FIFO waiter-blocks-waiter edge (tx_s2 -> tx_x), got {waits:?}"
        );
        assert_eq!(mgr.snapshot_lock_waits(1).len(), 1);

        mgr.release_all(tx_s1);
        assert_eq!(h_x.join().unwrap().unwrap(), AcquireResult::NewlyAcquired);
        mgr.release_all(tx_x);
        assert_eq!(h_s2.join().unwrap().unwrap(), AcquireResult::NewlyAcquired);
        mgr.release_all(tx_s2);
    }

    #[test]
    fn acquire_mode_cancellable_timed_reports_fast_path_and_contended_waits() {
        let mgr = Arc::new(RowLockManager::new());
        let tx1 = mgr.alloc_tx_id();
        let tx2 = mgr.alloc_tx_id();

        let (res, waited_us) = mgr.acquire_mode_cancellable_timed(
            tx1,
            pk(99),
            LockMode::Exclusive,
            Duration::from_secs(1),
            None,
        );
        assert_eq!(res.unwrap(), AcquireResult::NewlyAcquired);
        assert_eq!(waited_us, 0);

        let (res_to, waited_to) = mgr.acquire_mode_cancellable_timed(
            tx2,
            pk(99),
            LockMode::Exclusive,
            Duration::from_millis(25),
            None,
        );
        assert_eq!(res_to.unwrap_err().errno, 1205);
        assert!(
            waited_to >= 10_000,
            "expected >=10ms wait, got {waited_to}us"
        );
        assert!(mgr.metrics().total_lock_wait_us >= waited_to);

        mgr.release_all(tx1);
    }

    #[test]
    fn table_lock_manager_matrix_fifo_upgrade_rollback_and_active_waiters() {
        let mgr = Arc::new(TableLockManager::new());
        let o1 = mgr.alloc_owner_id();
        let o2 = mgr.alloc_owner_id();
        let o3 = mgr.alloc_owner_id();
        let t1 = ("app".to_owned(), "t1".to_owned());
        let t2 = ("app".to_owned(), "t2".to_owned());

        // Unsorted duplicate request deduplicates to strongest mode (TableWrite).
        let held1 = mgr
            .acquire_sorted(
                o1,
                &[
                    (t2.clone(), TableLockMode::StmtRead),
                    (t1.clone(), TableLockMode::StmtRead),
                    (t1.clone(), TableLockMode::TableWrite),
                ],
                Duration::from_secs(1),
                None,
            )
            .unwrap();
        assert_eq!(held1.len(), 2);
        // o2 cannot read t1 while o1 holds TableWrite.
        let err = mgr
            .acquire_sorted(
                o2,
                &[(t1.clone(), TableLockMode::StmtRead)],
                Duration::from_millis(25),
                None,
            )
            .unwrap_err();
        assert_eq!(err.errno, 1205);
        mgr.release_keys(o1, &held1);
        assert_eq!(mgr.tracked_table_count(), 0);
        assert_eq!(mgr.active_waiters(), 0);

        // Same-owner upgrade rollback restores prior StmtRead instead of clobbering it!
        let h_r = mgr
            .acquire_sorted(
                o1,
                &[(t1.clone(), TableLockMode::StmtRead)],
                Duration::from_secs(1),
                None,
            )
            .unwrap();
        assert_eq!(h_r, vec![t1.clone()]);
        let h_o2 = mgr
            .acquire_sorted(
                o2,
                &[(t2.clone(), TableLockMode::TableWrite)],
                Duration::from_secs(1),
                None,
            )
            .unwrap();
        // o1 upgrades t1 -> TableWrite, then fails on t2 (held by o2) -> t1 must revert to StmtRead!
        let err = mgr
            .acquire_sorted(
                o1,
                &[
                    (t1.clone(), TableLockMode::TableWrite),
                    (t2.clone(), TableLockMode::StmtRead),
                ],
                Duration::from_millis(30),
                None,
            )
            .unwrap_err();
        assert_eq!(err.errno, 1205);
        // o3 MUST still be able to acquire StmtRead on t1 (not blocked by leaked TableWrite)
        // AND o2 MUST NOT be able to acquire TableWrite on t1 (prior StmtRead was not clobbered!).
        let h_o3 = mgr
            .acquire_sorted(
                o3,
                &[(t1.clone(), TableLockMode::StmtRead)],
                Duration::from_secs(1),
                None,
            )
            .unwrap();
        assert_eq!(
            mgr.acquire_sorted(
                o2,
                &[(t1.clone(), TableLockMode::TableWrite)],
                Duration::from_millis(25),
                None,
            )
            .unwrap_err()
            .errno,
            1205
        );
        mgr.release_keys(o3, &h_o3);
        mgr.release_keys(o1, &h_r);

        // FIFO fairness & active_waiters() visibility with cancel abort.
        let cancel = Arc::new(AtomicBool::new(false));
        let mgr_w = Arc::clone(&mgr);
        let cancel_w = Arc::clone(&cancel);
        let t2_w = t2.clone();
        let waiter = thread::spawn(move || {
            mgr_w.acquire_sorted(
                o1,
                &[(t2_w, TableLockMode::StmtRead)],
                Duration::from_secs(5),
                Some(&cancel_w),
            )
        });
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while mgr.active_waiters() == 0 && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(mgr.active_waiters(), 1);
        cancel.store(true, Ordering::Release);
        assert_eq!(waiter.join().unwrap().unwrap_err().errno, 1317);
        assert_eq!(mgr.active_waiters(), 0);
        mgr.release_keys(o2, &h_o2);
        assert_eq!(mgr.tracked_table_count(), 0);
    }
}
