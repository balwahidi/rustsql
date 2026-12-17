use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::error::SqlError;

/// Default lock wait timeout (`5000 ms`, configurable via `SessionConfig::lock_wait_timeout_ms`
/// or `SET SESSION innodb_lock_wait_timeout = <seconds>`).
pub const DEFAULT_LOCK_WAIT_TIMEOUT_MS: u64 = 5_000;

/// Maximum concurrent row/unique locks held by a single transaction before failing closed (`1206`).
pub const DEFAULT_MAX_LOCKS_PER_TX: usize = 100_000;

// ============================================================================
// Level 0 / Level 1.5 Owned Writer-Preferring RwLock (`SchemaLock`)
// ============================================================================

#[derive(Debug, Default)]
struct SchemaLockState {
    readers: usize,
    writer_active: bool,
    waiting_writers: usize,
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
}

impl SchemaLock {
    pub fn new() -> Self {
        Self::default()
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

    /// Acquires exclusive write access (drains active readers and blocks new readers until done).
    pub fn write(self: &Arc<Self>) -> SchemaWriteGuard {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.waiting_writers += 1;
        while st.writer_active || st.readers > 0 {
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        st.waiting_writers -= 1;
        st.writer_active = true;
        SchemaWriteGuard {
            lock: Arc::clone(self),
        }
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
        if st.readers == 0 && st.waiting_writers > 0 {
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
        self.lock.cvar.notify_all();
    }
}

// ============================================================================
// Level 1: Per-Row & Unique-Key Lock Manager + Wait-For Graph Deadlock Detector
// ============================================================================

/// Canonical lock target in `RowLockManager`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LockKey {
    /// Exclusive write lock on a primary row `(table_id, canonical_key)`.
    /// `canonical_key` is `raw_pk` for any table with a PK (Clustered or RowId wide-PK)
    /// and 8-byte `row_id` for heap tables.
    PrimaryRow { table_id: u32, key: Vec<u8> },
    /// Exclusive lock on a non-null unique secondary index key `(table_id, index_id, prefix)`
    /// serializing concurrent inserts/updates that target the same unique value (`1062`).
    UniqueKey {
        table_id: u32,
        index_id: u32,
        key: Vec<u8>,
    },
}

/// Live lock manager diagnostics counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockManagerMetrics {
    pub active_locks: usize,
    pub active_waiters: usize,
    pub deadlocks_detected: u64,
    pub lock_wait_timeouts: u64,
    pub total_lock_waits: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitOutcome {
    Waiting,
    Granted,
    DeadlockVictim,
}

#[derive(Debug)]
struct WaiterSlot {
    tx_id: u64,
    outcome: Mutex<WaitOutcome>,
    cvar: Condvar,
}

impl WaiterSlot {
    fn new(tx_id: u64) -> Self {
        Self {
            tx_id,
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

#[derive(Debug)]
struct RowLockEntry {
    holder: u64,
    waiters: VecDeque<Arc<WaiterSlot>>,
}

#[derive(Debug, Default)]
struct LockManagerState {
    locks: HashMap<LockKey, RowLockEntry>,
    held_by: HashMap<u64, Vec<LockKey>>,
    waiting_for: HashMap<u64, LockKey>,
    waiter_slots: HashMap<u64, Arc<WaiterSlot>>,
    deadlocks_detected: u64,
    lock_wait_timeouts: u64,
    total_lock_waits: u64,
}

/// Pessimistic per-row & unique-key exclusive lock manager with:
/// - Dedicated per-waiter `Condvar::notify_one()` wakeups (zero thundering herd)
/// - Immediate Wait-For Graph (WFG) DFS deadlock detection aborting the youngest transaction
///   (`max(tx_id)`) with MySQL `1213 / 40001`
/// - Bounded per-statement lock wait timeouts (`1205 / HY000`)
/// - O(held_locks) RAII disconnect / rollback / Early Lock Release cleanup
#[derive(Debug)]
pub struct RowLockManager {
    state: Mutex<LockManagerState>,
    next_tx_id: AtomicU64,
    max_locks_per_tx: usize,
}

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
        }
    }

    /// Allocates a strictly monotonic transaction ID used for chronological youngest-victim selection.
    pub fn alloc_tx_id(&self) -> u64 {
        self.next_tx_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns a snapshot of live lock counts and deadlock/timeout diagnostics.
    pub fn metrics(&self) -> LockManagerMetrics {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        LockManagerMetrics {
            active_locks: st.locks.len(),
            active_waiters: st.waiting_for.len(),
            deadlocks_detected: st.deadlocks_detected,
            lock_wait_timeouts: st.lock_wait_timeouts,
            total_lock_waits: st.total_lock_waits,
        }
    }

    /// Acquires an exclusive lock on `key` for `tx_id`.
    ///
    /// Returns:
    /// - `Ok(true)` if the lock was newly acquired by this call
    /// - `Ok(false)` if `tx_id` already held `key` (reentrant)
    /// - `Err(SqlError::deadlock())` (`1213 / 40001`) if a Wait-For Graph cycle selects `tx_id`
    /// - `Err(SqlError::lock_wait_timeout())` (`1205 / HY000`) if `timeout` expires
    /// - `Err(SqlError::lock_table_full())` (`1206 / HY000`) if per-tx lock limit is exceeded
    pub fn acquire(&self, tx_id: u64, key: LockKey, timeout: Duration) -> Result<bool, SqlError> {
        let (slot, remote_victims) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);

            if let Some(entry) = st.locks.get(&key) {
                if entry.holder == tx_id {
                    return Ok(false);
                }
            } else {
                let held_count = st.held_by.get(&tx_id).map_or(0, Vec::len);
                if held_count >= self.max_locks_per_tx {
                    return Err(SqlError::lock_table_full());
                }
                st.locks.insert(
                    key.clone(),
                    RowLockEntry {
                        holder: tx_id,
                        waiters: VecDeque::new(),
                    },
                );
                st.held_by.entry(tx_id).or_default().push(key);
                return Ok(true);
            }

            // Contended: verify per-tx lock cap before waiting.
            let held_count = st.held_by.get(&tx_id).map_or(0, Vec::len);
            if held_count >= self.max_locks_per_tx {
                return Err(SqlError::lock_table_full());
            }

            // Immediate Wait-For Graph (WFG) cycle detection BEFORE sleeping!
            let mut remote_victims: Vec<Arc<WaiterSlot>> = Vec::new();
            let mut self_victim = false;
            while let Some(cycle) = find_cycle_for(&st, tx_id, &key) {
                st.deadlocks_detected += 1;
                let victim = *cycle.iter().max().expect("cycle is non-empty");
                if victim == tx_id {
                    self_victim = true;
                    break;
                }
                // Remote victim: remove from wait queue and mark DeadlockVictim while holding L1.
                if let Some(v_key) = st.waiting_for.remove(&victim)
                    && let Some(v_entry) = st.locks.get_mut(&v_key)
                {
                    v_entry.waiters.retain(|w| w.tx_id != victim);
                }
                if let Some(v_slot) = st.waiter_slots.remove(&victim) {
                    if v_slot.set_outcome(WaitOutcome::DeadlockVictim) {
                        remote_victims.push(v_slot);
                    }
                } else {
                    // Defensive guard: victim had no slot, abort self to guarantee progress.
                    self_victim = true;
                    break;
                }
            }

            if self_victim {
                drop(st);
                for v_slot in remote_victims {
                    v_slot.cvar.notify_one();
                }
                return Err(SqlError::deadlock());
            }

            // Check if the key somehow became free (should not happen since victims were waiters,
            // but keeping defensive fast path is clean).
            let Some(entry) = st.locks.get_mut(&key) else {
                st.locks.insert(
                    key.clone(),
                    RowLockEntry {
                        holder: tx_id,
                        waiters: VecDeque::new(),
                    },
                );
                st.held_by.entry(tx_id).or_default().push(key);
                drop(st);
                for v_slot in remote_victims {
                    v_slot.cvar.notify_one();
                }
                return Ok(true);
            };

            let slot = Arc::new(WaiterSlot::new(tx_id));
            entry.waiters.push_back(Arc::clone(&slot));
            st.waiting_for.insert(tx_id, key.clone());
            st.waiter_slots.insert(tx_id, Arc::clone(&slot));
            st.total_lock_waits += 1;

            (slot, remote_victims)
        }; // L1 mutex released BEFORE notifying remote victims or sleeping!

        for v_slot in remote_victims {
            v_slot.cvar.notify_one();
        }

        // Sleep on our dedicated WaiterSlot Condvar with bounded timeout.
        let deadline = Instant::now() + timeout;
        {
            let mut out = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                match *out {
                    WaitOutcome::Granted => return Ok(true),
                    WaitOutcome::DeadlockVictim => return Err(SqlError::deadlock()),
                    WaitOutcome::Waiting => {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let rem = deadline.saturating_duration_since(now);
                        let (guard, _) = slot
                            .cvar
                            .wait_timeout(out, rem)
                            .unwrap_or_else(PoisonError::into_inner);
                        out = guard;
                    }
                }
            }
        } // Drop `slot.outcome` BEFORE acquiring `self.state` (strict internal order: state -> outcome)!

        // Timeout cleanup: re-check `slot.outcome` under `self.state` to close the grant/timeout race!
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let final_outcome = *slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        match final_outcome {
            WaitOutcome::Granted => Ok(true),
            WaitOutcome::DeadlockVictim => Err(SqlError::deadlock()),
            WaitOutcome::Waiting => {
                if let Some(awaited) = st.waiting_for.remove(&tx_id)
                    && let Some(entry) = st.locks.get_mut(&awaited)
                {
                    entry.waiters.retain(|w| w.tx_id != tx_id);
                }
                st.waiter_slots.remove(&tx_id);
                st.lock_wait_timeouts += 1;
                Err(SqlError::lock_wait_timeout())
            }
        }
    }

    /// Releases a single lock `key` held by `tx_id` (used for statement-level savepoint rollback
    /// when a statement fails with `1062` / `1264` / `1205`) and hands it off to the next FIFO waiter.
    pub fn release_key(&self, tx_id: u64, key: &LockKey) {
        let to_notify = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut remove_tx_entry = false;
            if let Some(held) = st.held_by.get_mut(&tx_id) {
                if let Some(pos) = held.iter().position(|k| k == key) {
                    held.swap_remove(pos);
                }
                remove_tx_entry = held.is_empty();
            }
            if remove_tx_entry {
                st.held_by.remove(&tx_id);
            }
            handoff_lock_locked(&mut st, tx_id, key)
        };
        if let Some(next_slot) = to_notify {
            next_slot.cvar.notify_one();
        }
    }

    /// Releases EVERY lock held by `tx_id` (used on `COMMIT`/ELR, `ROLLBACK`, `Deadlock`, and
    /// RAII `Drop` on disconnect), handing each released key directly to its next FIFO waiter via
    /// targeted `Condvar::notify_one()`.
    pub fn release_all(&self, tx_id: u64) {
        let to_notify: Vec<Arc<WaiterSlot>> = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);

            // Defensive cleanup in case tx_id was still recorded as waiting.
            if let Some(awaited) = st.waiting_for.remove(&tx_id)
                && let Some(entry) = st.locks.get_mut(&awaited)
            {
                entry.waiters.retain(|w| w.tx_id != tx_id);
            }
            st.waiter_slots.remove(&tx_id);

            let Some(keys) = st.held_by.remove(&tx_id) else {
                return;
            };
            let mut wake_list = Vec::new();
            for key in keys {
                if let Some(next_slot) = handoff_lock_locked(&mut st, tx_id, &key) {
                    wake_list.push(next_slot);
                }
            }
            wake_list
        }; // Release L1 mutex BEFORE waking waiters!

        for slot in to_notify {
            slot.cvar.notify_one();
        }
    }
}

/// Transfers ownership of `key` from `tx_id` to the head of `key`'s FIFO wait queue (or removes the
/// entry if no waiters remain). Caller MUST hold `LockManagerState`.
fn handoff_lock_locked(
    st: &mut LockManagerState,
    tx_id: u64,
    key: &LockKey,
) -> Option<Arc<WaiterSlot>> {
    let is_holder = st.locks.get(key).is_some_and(|e| e.holder == tx_id);
    if !is_holder {
        return None;
    }
    let next_waiter = st.locks.get_mut(key).and_then(|e| e.waiters.pop_front());
    if let Some(next_slot) = next_waiter {
        let next_tx = next_slot.tx_id;
        st.locks.get_mut(key).expect("checked holder").holder = next_tx;
        st.waiting_for.remove(&next_tx);
        st.waiter_slots.remove(&next_tx);
        st.held_by.entry(next_tx).or_default().push(key.clone());
        if next_slot.set_outcome(WaitOutcome::Granted) {
            return Some(next_slot);
        }
    } else {
        st.locks.remove(key);
    }
    None
}

/// Searches the Wait-For Graph for a cycle containing `start_tx` if `start_tx` were to wait on
/// `requested_key`. Returns the exact list of transaction IDs forming the cycle.
fn find_cycle_for(
    st: &LockManagerState,
    start_tx: u64,
    requested_key: &LockKey,
) -> Option<Vec<u64>> {
    let entry = st.locks.get(requested_key)?;
    let mut visited = HashSet::new();
    let mut path = vec![start_tx];

    let mut initial = Vec::with_capacity(1 + entry.waiters.len());
    initial.push(entry.holder);
    for w in &entry.waiters {
        initial.push(w.tx_id);
    }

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
        if entry.holder == target {
            return true;
        }
        if dfs_to_target(st, entry.holder, target, visited, path) {
            return true;
        }
        for w in &entry.waiters {
            if w.tx_id == cur {
                break; // Only waiters ahead of `cur` in FIFO order block `cur`.
            }
            if w.tx_id == target {
                return true;
            }
            if dfs_to_target(st, w.tx_id, target, visited, path) {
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

    /// Releases all locks immediately (used by Early Lock Release right after FIFO WAL enqueue).
    pub fn release_now(&mut self) {
        if !self.released {
            self.released = true;
            self.lock_mgr.release_all(self.tx_id);
        }
    }
}

impl Drop for TxLockToken {
    fn drop(&mut self) {
        self.release_now();
    }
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
            key: id.to_be_bytes().to_vec(),
        }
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

        thread::sleep(Duration::from_millis(20));
        assert_eq!(mgr.metrics().active_waiters, 1);
        mgr.release_all(tx1);

        assert!(h.join().unwrap());
        mgr.release_all(tx2);
        assert_eq!(mgr.metrics().active_locks, 0);
        assert_eq!(mgr.metrics().active_waiters, 0);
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
}
