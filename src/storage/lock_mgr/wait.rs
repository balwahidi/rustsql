//! Queues, waits for ranges, the wait-for graph and the choice of a deadlock victim.
//!
//! A request is tried in one critical section ([`State::start`]). If it has to wait, it is put in a
//! queue there, the graph is searched and the caller sleeps outside. The edges of the graph are never
//! stored: they are computed from who holds what and who waits before whom.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::error::SqlError;

use super::intervals::{Cut, Key};
use super::state::{LockIndex, State};
use super::{LockKey, LockMode, RowLockManager};

/// The transaction that asks, and what the manager has to know about it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Owner {
    pub tx_id: u64,
    /// The number of its statement, for [`RowLockManager::undo_statement`]. Numbers only grow.
    pub stmt: u32,
    /// How many rows it has changed. A deadlock victim is one with few of them.
    pub rows_changed: u64,
}

impl From<u64> for Owner {
    fn from(tx_id: u64) -> Self {
        Self {
            tx_id,
            ..Self::default()
        }
    }
}

/// How long a request may wait, and what it has waited for. All tries for one row use one of these,
/// so that they share a deadline.
#[derive(Debug)]
pub struct LockWait<'a> {
    timeout: Duration,
    /// Set by the first wait.
    deadline: Option<Instant>,
    cancel: Option<&'a AtomicBool>,
    pub waited_us: u64,
    pub waited: bool,
    /// The key of the last wait. A wait for the ranges of others names the first new key that they
    /// were in the way of, if there is one.
    pub waited_for: Option<LockKey>,
}

impl<'a> LockWait<'a> {
    pub fn new(timeout: Duration, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            timeout,
            deadline: None,
            cancel,
            waited_us: 0,
            waited: false,
            waited_for: None,
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitOutcome {
    Waiting,
    Granted,
    DeadlockVictim,
    Aborted,
}

#[derive(Debug)]
pub(super) struct WaiterSlot {
    pub tx_id: u64,
    pub mode: LockMode,
    pub is_upgrade: bool,
    stmt: u32,
    by_write: bool,
    /// Whether ranges are in the way of the key. Writes look at them apart for their new keys.
    ranges: bool,
    awaited: Option<LockKey>,
    outcome: Mutex<WaitOutcome>,
    cvar: Condvar,
}

impl WaiterSlot {
    /// Waits for a claim to go, and takes nothing.
    fn is_transient(&self) -> bool {
        self.mode == LockMode::Shared && matches!(self.awaited, Some(LockKey::NewKeys { .. }))
    }

    /// Transitions `outcome` from `Waiting` to `new_outcome` (caller holds the state).
    /// Caller MUST call [`Self::notify`] AFTER releasing it.
    fn set_outcome(&self, new_outcome: WaitOutcome) -> bool {
        let mut st = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        if *st == WaitOutcome::Waiting {
            *st = new_outcome;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn outcome(&self) -> WaitOutcome {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn notify(&self) {
        self.cvar.notify_one();
    }
}

/// The waiters to wake after the mutex is released.
pub(super) type Wake = Vec<Arc<WaiterSlot>>;

pub(super) fn notify(wake: Wake) {
    for slot in wake {
        slot.notify();
    }
}

/// Something that is not one key and that another transaction's ranges are in the way of.
#[derive(Clone, Debug)]
pub(super) enum Need {
    /// To add this key, and whether it is behind all others of its index.
    Insert(LockIndex, Key, bool),
    /// To lock all from the one place to the other.
    Overlap(LockIndex, Cut, Cut, LockMode),
    /// To claim the table.
    AnyRange,
}

#[derive(Debug)]
pub(super) enum WaitOn {
    /// In the queue of a key.
    Key(LockKey),
    /// Until no range of another transaction is in the way. It blocks nobody.
    Ranges { table: u32, needs: Vec<Need> },
}

#[derive(Debug)]
pub(super) struct Waiting {
    pub slot: Arc<WaiterSlot>,
    pub on: WaitOn,
    rows_changed: u64,
}

/// What a request has to wait for.
#[derive(Debug)]
pub(super) enum Blocker {
    Key {
        key: LockKey,
        mode: LockMode,
        upgrade: bool,
        by_write: bool,
        ranges: bool,
    },
    Ranges {
        table: u32,
        needs: Vec<Need>,
    },
}

impl Blocker {
    /// A wait for a key in which all count.
    pub fn key(key: LockKey, mode: LockMode, upgrade: bool) -> Self {
        Self::Key {
            key,
            mode,
            upgrade,
            by_write: false,
            ranges: true,
        }
    }

    /// The wait for the claim of a table to end.
    pub fn claim(table_id: u32) -> Self {
        Self::key(LockKey::NewKeys { table_id }, LockMode::Shared, false)
    }
}

pub(super) enum Attempt<T> {
    Done(T),
    Wait(Blocker),
}

/// One kind of request.
pub(super) trait Request {
    type Out;

    fn owner(&self) -> Owner;

    /// Takes what it can, in one critical section.
    fn attempt(
        &mut self,
        st: &mut State,
        max_locks: usize,
        wake: &mut Wake,
    ) -> Result<Attempt<Self::Out>, SqlError>;

    /// The wait that the last attempt asked for is over. `None`: try again.
    fn granted(&mut self) -> Option<Self::Out> {
        None
    }
}

pub(super) enum Step<T> {
    Done(T),
    /// The request is in a queue now.
    Sleep(Arc<WaiterSlot>),
}

impl State {
    /// Tries a request, and puts it in a queue if it has to wait.
    pub fn start<R: Request>(
        &mut self,
        request: &mut R,
        max_locks: usize,
        wake: &mut Wake,
    ) -> Result<Step<R::Out>, SqlError> {
        match request.attempt(self, max_locks, wake)? {
            Attempt::Done(out) => Ok(Step::Done(out)),
            Attempt::Wait(blocker) => {
                (self.enqueue(request.owner(), blocker, wake)).map(Step::Sleep)
            }
        }
    }

    /// Goes on with a request whose wait is over.
    pub fn resume<R: Request>(
        &mut self,
        request: &mut R,
        max_locks: usize,
        wake: &mut Wake,
    ) -> Result<Step<R::Out>, SqlError> {
        match request.granted() {
            Some(out) => Ok(Step::Done(out)),
            None => self.start(request, max_locks, wake),
        }
    }

    /// Puts a waiter in and resolves the deadlocks that this closes.
    fn enqueue(
        &mut self,
        owner: Owner,
        blocker: Blocker,
        wake: &mut Wake,
    ) -> Result<Arc<WaiterSlot>, SqlError> {
        let tx = owner.tx_id;
        let slot = |mode, is_upgrade, by_write, ranges, awaited| {
            Arc::new(WaiterSlot {
                tx_id: tx,
                mode,
                is_upgrade,
                stmt: owner.stmt,
                by_write,
                ranges,
                awaited,
                outcome: Mutex::new(WaitOutcome::Waiting),
                cvar: Condvar::new(),
            })
        };
        let (slot, on) = match blocker {
            Blocker::Key {
                key,
                mode,
                upgrade,
                by_write,
                ranges,
            } => {
                self.make_explicit(tx, &key);
                // As in InnoDB, whoever is waited for has a lock structure for it now.
                let holders: Vec<(u64, LockMode)> = (self.locks.get(&key).into_iter())
                    .flat_map(|entry| entry.holders.iter())
                    .filter(|&(holder, held)| holder != tx && mode.conflicts_with(held))
                    .collect();
                for (holder, held) in holders {
                    self.note_mode(holder, &key, held);
                }
                let slot = slot(mode, upgrade, by_write, ranges, Some(key.clone()));
                let waiters = &mut self.locks.entry(key.clone()).or_default().waiters;
                if upgrade {
                    // Ahead of the others, so that a holder never waits for one who waits for it.
                    let at = (waiters.iter().position(|w| !w.is_upgrade)).unwrap_or(waiters.len());
                    waiters.insert(at, Arc::clone(&slot));
                } else {
                    waiters.push_back(Arc::clone(&slot));
                }
                if let Some((table, index, bytes)) = key.index_key() {
                    (self.queued.entry(table).or_default()).insert((index, bytes.clone()));
                }
                (slot, WaitOn::Key(key))
            }
            Blocker::Ranges { table, needs } => {
                let awaited = needs.iter().find_map(|need| match need {
                    Need::Insert(index, key, _) => {
                        Some(LockKey::of_index(table, *index, key.clone()))
                    }
                    _ => None,
                });
                let slot = slot(LockMode::Exclusive, false, false, false, awaited);
                (slot, WaitOn::Ranges { table, needs })
            }
        };
        self.waiting.insert(
            tx,
            Waiting {
                slot: Arc::clone(&slot),
                on,
                rows_changed: owner.rows_changed,
            },
        );
        while let Some(cycle) = self.find_cycle(tx) {
            self.deadlocks_detected += 1;
            let victim = self.choose_victim(&cycle);
            self.remove_waiter(victim, WaitOutcome::DeadlockVictim, wake);
            if victim == tx {
                return Err(SqlError::deadlock());
            }
        }
        if self.waiting.contains_key(&tx) {
            self.total_lock_waits += 1;
        }
        Ok(slot)
    }

    /// Takes a waiter out of where it waits, and lets on whoever stood behind it.
    pub fn remove_waiter(&mut self, tx: u64, outcome: WaitOutcome, wake: &mut Wake) {
        let Some(waiting) = self.waiting.remove(&tx) else {
            return;
        };
        if let WaitOn::Key(key) = &waiting.on {
            if let Some(entry) = self.locks.get_mut(key) {
                entry.waiters.retain(|w| w.tx_id != tx);
            }
            self.grant_key(key, wake);
        }
        if waiting.slot.set_outcome(outcome) {
            wake.push(waiting.slot);
        }
    }

    /// Gives `key` to each waiter of it that nothing is in the way of, and forgets the key if
    /// nobody is left.
    pub fn grant_key(&mut self, key: &LockKey, wake: &mut Wake) {
        // The modes of the waiters before that go on waiting.
        let mut before = 0u8;
        let mut at = 0;
        while let Some(slot) = (self.locks.get(key)).and_then(|entry| entry.waiters.get(at)) {
            let slot = Arc::clone(slot);
            let queue = !slot.is_upgrade
                && match slot.mode {
                    LockMode::Exclusive => before != 0,
                    mode => before & !mode.bit() != 0,
                };
            if queue
                || self.each_blocker(slot.tx_id, key, slot.mode, None, slot.ranges, &mut |_| true)
            {
                // All that come behind a waiting exclusive one conflict with it.
                if !slot.is_upgrade && slot.mode == LockMode::Exclusive {
                    break;
                }
                before |= slot.mode.bit();
                at += 1;
                continue;
            }
            if let Some(entry) = self.locks.get_mut(key) {
                entry.waiters.remove(at);
            }
            self.waiting.remove(&slot.tx_id);
            if !slot.is_transient() {
                self.grant(slot.tx_id, key, slot.mode, slot.stmt, slot.by_write);
            }
            if slot.set_outcome(WaitOutcome::Granted) {
                wake.push(slot);
            }
        }
        let Some(entry) = self.locks.get(key) else {
            return;
        };
        if !entry.waiters.is_empty() {
            return;
        }
        if entry.holders.is_empty() {
            self.locks.remove(key);
        }
        self.unqueue(key);
    }

    fn unqueue(&mut self, key: &LockKey) {
        if self.queued.is_empty() {
            return;
        }
        if let Some((table, index, bytes)) = key.index_key()
            && let Some(keys) = self.queued.get_mut(&table)
        {
            keys.remove(&(index, bytes.clone()));
            if keys.is_empty() {
                self.queued.remove(&table);
            }
        }
    }

    /// Looks at the queues of all keys of a table, after ranges went away.
    pub fn grant_table(&mut self, table: u32, wake: &mut Wake) {
        let keys: Vec<LockKey> = (self.queued.get(&table).into_iter().flatten())
            .map(|(index, key)| LockKey::of_index(table, *index, key.clone()))
            .collect();
        for key in keys {
            self.grant_key(&key, wake);
        }
    }

    /// Wakes those that waited for ranges and have nothing in their way any more.
    pub fn wake_parked(&mut self, wake: &mut Wake) {
        let free: Vec<u64> = (self.waiting.iter())
            .filter(|(_, waiting)| matches!(waiting.on, WaitOn::Ranges { .. }))
            .map(|(&tx, _)| tx)
            .filter(|&tx| self.blockers(tx).is_empty())
            .collect();
        for tx in free {
            self.remove_waiter(tx, WaitOutcome::Granted, wake);
        }
    }

    /// The transactions that the waiting `tx` waits for.
    pub fn blockers(&self, tx: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let Some(waiting) = self.waiting.get(&tx) else {
            return out;
        };
        let mut found = |other| {
            out.push(other);
            false
        };
        let slot = &waiting.slot;
        match &waiting.on {
            WaitOn::Key(key) => {
                let ahead = (!slot.is_upgrade).then(|| {
                    (self.locks.get(key))
                        .and_then(|entry| entry.waiters.iter().position(|w| w.tx_id == tx))
                        .unwrap_or_default()
                });
                self.each_blocker(tx, key, slot.mode, ahead, slot.ranges, &mut found);
            }
            WaitOn::Ranges { table, needs } => {
                for need in needs {
                    match need {
                        Need::Insert(index, key, _) => self
                            .range_owners(tx, *table, *index, |sets| sets.blocks_insert(key))
                            .for_each(|other| {
                                found(other);
                            }),
                        Need::Overlap(index, lo, hi, mode) => self
                            .range_owners(tx, *table, *index, |sets| {
                                sets.first_overlap(lo, hi, *mode, false).is_some()
                            })
                            .for_each(|other| {
                                found(other);
                            }),
                        Need::AnyRange => (self.indexes.iter())
                            .filter(|((t, _), _)| t == table)
                            .flat_map(|(_, users)| &users.ranges)
                            .filter(|&&other| other != tx)
                            .for_each(|&other| {
                                found(other);
                            }),
                    }
                }
            }
        }
        out
    }

    /// The transactions of a cycle through `start`: each waits for the next one, and the last one
    /// for `start`.
    pub fn find_cycle(&self, start: u64) -> Option<Vec<u64>> {
        let mut seen = HashSet::new();
        let mut path = vec![start];
        // The blockers that are still to be looked at, for each transaction of the path.
        let mut open = vec![self.blockers(start)];
        while let Some(next) = open.last_mut() {
            match next.pop() {
                None => {
                    open.pop();
                    path.pop();
                }
                Some(other) if other == start => return Some(path),
                Some(other) => {
                    if seen.insert(other) {
                        path.push(other);
                        open.push(self.blockers(other));
                    }
                }
            }
        }
        None
    }

    /// The lightest of a cycle, as InnoDB weighs: rows changed plus lock structures. `cycle` starts
    /// with the one that closed it, which is taken on a tie; else the one next to it in the line
    /// of those that wait for it.
    fn choose_victim(&self, cycle: &[u64]) -> u64 {
        let weight = |tx: u64| {
            let rows = self.waiting.get(&tx).map_or(0, |w| w.rows_changed);
            rows + self.txs.get(&tx).map_or(0, |locks| locks.kinds())
        };
        let mut victim = cycle[0];
        let mut lightest = u64::MAX;
        for &tx in cycle[1..].iter().chain(&cycle[..1]) {
            let weight = weight(tx);
            if weight <= lightest {
                (victim, lightest) = (tx, weight);
            }
        }
        victim
    }

    fn record_wait(&mut self, waited_us: u64) {
        self.total_lock_wait_us = self.total_lock_wait_us.saturating_add(waited_us);
        self.max_lock_wait_us = self.max_lock_wait_us.max(waited_us);
    }
}

impl RowLockManager {
    /// Runs a request to its end.
    pub(super) fn run<R: Request>(
        &self,
        request: &mut R,
        wait: &mut LockWait<'_>,
    ) -> Result<R::Out, SqlError> {
        if wait.is_cancelled() {
            return Err(SqlError::query_interrupted());
        }
        let mut resumed = false;
        loop {
            let mut wake = Vec::new();
            let step = {
                let mut st = self.lock_state();
                if resumed {
                    st.resume(request, self.max_locks_per_tx, &mut wake)
                } else {
                    st.start(request, self.max_locks_per_tx, &mut wake)
                }
            };
            notify(wake);
            match step? {
                Step::Done(out) => return Ok(out),
                Step::Sleep(slot) => {
                    wait.waited = true;
                    wait.waited_for = slot.awaited.clone();
                    self.sleep(&slot, wait)?;
                    resumed = true;
                }
            }
        }
    }

    /// Sleeps until the waiter is granted, chosen as a victim, out of time or cancelled.
    pub(super) fn sleep(&self, slot: &WaiterSlot, wait: &mut LockWait<'_>) -> Result<(), SqlError> {
        let start = Instant::now();
        let deadline = *wait.deadline.get_or_insert_with(|| start + wait.timeout);
        let mut interrupted = false;
        let outcome = {
            let mut out = slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            while *out == WaitOutcome::Waiting {
                if wait.is_cancelled() {
                    interrupted = true;
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let slice = match wait.cancel {
                    Some(_) => left.min(Duration::from_millis(25)),
                    None => left,
                };
                (out, _) = slot
                    .cvar
                    .wait_timeout(out, slice)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            *out
        }; // Released before the state is locked: the order is state, then outcome.

        let waited_us = start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        wait.waited_us += waited_us;
        let mut wake = Vec::new();
        let outcome = {
            let mut st = self.lock_state();
            st.record_wait(waited_us);
            if outcome == WaitOutcome::Waiting {
                // It may have been granted or chosen meanwhile.
                let outcome = *slot.outcome.lock().unwrap_or_else(PoisonError::into_inner);
                if outcome == WaitOutcome::Waiting {
                    st.remove_waiter(slot.tx_id, WaitOutcome::Aborted, &mut wake);
                    if !interrupted {
                        st.lock_wait_timeouts += 1;
                    }
                    WaitOutcome::Aborted
                } else {
                    outcome
                }
            } else {
                outcome
            }
        };
        // Nobody sleeps on the slot of this thread.
        notify(wake);
        match outcome {
            WaitOutcome::Granted => Ok(()),
            WaitOutcome::DeadlockVictim => Err(SqlError::deadlock()),
            _ if interrupted => Err(SqlError::query_interrupted()),
            _ => Err(SqlError::lock_wait_timeout()),
        }
    }
}
