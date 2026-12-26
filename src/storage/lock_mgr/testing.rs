//! Runs requests of the lock manager step by step: a request that has to wait is left in its queue,
//! and no thread sleeps.

use std::ops::Bound;
use std::sync::Arc;

use super::wait::{Request, Step, WaitOutcome, WaiterSlot, notify};
use super::*;
use crate::error::SqlError;

pub(super) fn k(key: u8) -> Key {
    Key::from([key])
}

/// The row with the primary key `key` of table 1.
pub(super) fn row(key: u8) -> LockKey {
    LockKey::PrimaryRow {
        table_id: 1,
        key: k(key),
    }
}

/// An entry of index 0 of table 1: a value and the primary key.
pub(super) fn entry(value: u8, pk: u8) -> Key {
    Key::from([value, pk])
}

pub(super) fn entry_key(value: u8, pk: u8) -> LockKey {
    LockKey::Entry {
        table_id: 1,
        index_id: 0,
        key: entry(value, pk),
    }
}

pub(super) const SECONDARY: LockIndex = LockIndex::Secondary(0);

/// The random steps of a test, which a seed fixes.
pub(super) struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

pub(super) fn owner(tx_id: u64) -> Owner {
    Owner::from(tx_id)
}

pub(super) fn start<R: Request>(
    mgr: &RowLockManager,
    request: &mut R,
) -> Result<Step<R::Out>, SqlError> {
    let mut wake = Vec::new();
    let step = (mgr.lock_state()).start(request, mgr.max_locks_per_tx, &mut wake);
    notify(wake);
    step
}

pub(super) fn resume<R: Request>(
    mgr: &RowLockManager,
    request: &mut R,
) -> Result<Step<R::Out>, SqlError> {
    let mut wake = Vec::new();
    let step = (mgr.lock_state()).resume(request, mgr.max_locks_per_tx, &mut wake);
    notify(wake);
    step
}

/// The result of a request that did not have to wait.
pub(super) fn done<T>(step: Result<Step<T>, SqlError>) -> T {
    match step.expect("the request fails") {
        Step::Done(out) => out,
        Step::Sleep(_) => panic!("the request waits"),
    }
}

/// The place in the queue of a request that has to wait.
pub(super) fn waits<T>(step: Result<Step<T>, SqlError>) -> Arc<WaiterSlot> {
    match step.expect("the request fails") {
        Step::Done(_) => panic!("the request does not wait"),
        Step::Sleep(slot) => slot,
    }
}

pub(super) fn granted(slot: &WaiterSlot) -> bool {
    slot.outcome() == WaitOutcome::Granted
}

pub(super) fn waiting(slot: &WaiterSlot) -> bool {
    slot.outcome() == WaitOutcome::Waiting
}

pub(super) fn victim(slot: &WaiterSlot) -> bool {
    slot.outcome() == WaitOutcome::DeadlockVictim
}

/// What a wait that runs out of time does.
pub(super) fn give_up_waiting(mgr: &RowLockManager, slot: &WaiterSlot) {
    let mut wake = Vec::new();
    (mgr.lock_state()).remove_waiter(slot.tx_id, WaitOutcome::Aborted, &mut wake);
    notify(wake);
}

/// Whom the waiting `tx` waits for.
pub(super) fn blockers(mgr: &RowLockManager, tx: u64) -> Vec<u64> {
    let mut blockers = mgr.lock_state().blockers(tx);
    blockers.sort_unstable();
    blockers.dedup();
    blockers
}

/// A scan with its own data, so that it can be kept while it waits.
#[derive(Clone, Debug)]
pub(super) struct Scan {
    pub index: LockIndex,
    pub mode: LockMode,
    pub lower: Bound<Key>,
    pub upper: Bound<Key>,
    pub gap_from: Bound<Key>,
    pub gap_to: Bound<Key>,
    pub next: Option<Key>,
    pub next_row: Option<Key>,
    pub gaps: bool,
    pub keys: Option<Vec<Key>>,
    pub rows: Option<Vec<Key>>,
    pub reverse: bool,
    pub on_conflict: OnConflict,
}

impl Scan {
    /// All of the clustered index of table 1, `FOR UPDATE`, with the rows `keys` in it.
    pub fn all(keys: &[u8]) -> Self {
        Self {
            index: LockIndex::Clustered,
            mode: LockMode::Exclusive,
            lower: Bound::Unbounded,
            upper: Bound::Unbounded,
            gap_from: Bound::Unbounded,
            gap_to: Bound::Unbounded,
            next: None,
            next_row: None,
            gaps: true,
            keys: Some(keys.iter().map(|&key| k(key)).collect()),
            rows: None,
            reverse: false,
            on_conflict: OnConflict::Wait,
        }
    }

    /// The part from `lo` to `hi`, both in it, between the neighbours `p` and `n`.
    pub fn between(p: u8, lo: u8, hi: u8, n: u8, keys: &[u8]) -> Self {
        Self {
            lower: Bound::Included(k(lo)),
            upper: Bound::Included(k(hi)),
            gap_from: Bound::Excluded(k(p)),
            gap_to: Bound::Excluded(k(n)),
            ..Self::all(keys)
        }
    }

    pub fn request(&self) -> ScanRequest<'_> {
        ScanRequest {
            table_id: 1,
            index: self.index,
            mode: self.mode,
            lower: &self.lower,
            upper: &self.upper,
            gap_from: &self.gap_from,
            gap_to: &self.gap_to,
            next: self.next.as_ref(),
            next_row: self.next_row.as_ref(),
            gaps: self.gaps,
            keys: self.keys.as_deref(),
            rows: self.rows.as_deref(),
            reverse: self.reverse,
            on_conflict: self.on_conflict,
        }
    }
}

/// The write that inserts the row `pk` with the given entries of index 0.
pub(super) fn insert(pk: u8, values: &[u8]) -> RowWrite {
    RowWrite {
        table_id: 1,
        new_row: Some(NewRow {
            key: k(pk),
            implicit: false,
        }),
        added: values.iter().map(|&v| (0, entry(v, pk))).collect(),
        ..RowWrite::default()
    }
}

/// The write that changes the value of index 0 of the row `pk`.
pub(super) fn update(pk: u8, from: u8, to: u8) -> RowWrite {
    RowWrite {
        table_id: 1,
        old_row: Some(k(pk)),
        removed: vec![(0, entry(from, pk))],
        added: vec![(0, entry(to, pk))],
        ..RowWrite::default()
    }
}

/// Fails if anything of a transaction is left.
pub(super) fn assert_empty(mgr: &RowLockManager) {
    let st = mgr.lock_state();
    assert!(st.locks.is_empty(), "keys: {:?}", st.locks);
    assert!(st.txs.is_empty(), "transactions: {:?}", st.txs);
    assert!(st.reference_keys.is_empty(), "{:?}", st.reference_keys);
    assert!(st.waiting.is_empty(), "waiting: {:?}", st.waiting);
    assert!(st.claimed_tables.is_empty(), "{:?}", st.claimed_tables);
    assert!(st.indexes.is_empty(), "indexes: {:?}", st.indexes);
    assert!(st.queued.is_empty(), "queued: {:?}", st.queued);
}
