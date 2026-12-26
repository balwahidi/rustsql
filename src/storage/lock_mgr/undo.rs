//! Giving locks back: one key, all of a transaction, or what one of its statements added.

use std::sync::atomic::Ordering;

use crate::error::SqlError;

use super::intervals::Key;
use super::state::{Gap, LockIndex, State};
use super::wait::{WaitOutcome, Wake, notify};
use super::{AcquireResult, LockKey, LockMode, Owner, RowLockManager};

impl State {
    /// Takes `tx` out of the holders of `key` and lets on whoever waited for it.
    pub(super) fn release_one(&mut self, tx: u64, key: &LockKey, wake: &mut Wake) {
        let held = (self.locks.get_mut(key)).and_then(|entry| entry.holders.remove(tx));
        if held.is_none() {
            return;
        }
        if let Some(locks) = self.txs.get_mut(&tx) {
            let (group, bytes) = key.split();
            locks.held.of(group).runs.remove(&bytes);
            locks.conversions.retain(|c| c.key != *key);
        }
        self.grant_key(key, wake);
        self.forget_if_empty(tx);
    }

    /// Takes back an upgrade: `tx` holds `key` in `mode` from now on.
    pub(super) fn downgrade(&mut self, tx: u64, key: &LockKey, mode: LockMode, wake: &mut Wake) {
        if let Some(entry) = self.locks.get_mut(key)
            && entry.holders.get(tx).is_some()
        {
            entry.holders.insert(tx, mode);
            self.grant_key(key, wake);
        }
    }

    /// Forgets one record of a touched entry.
    pub(super) fn forget_touched(
        &mut self,
        tx: u64,
        table: u32,
        index: LockIndex,
        key: &Key,
        wake: &mut Wake,
    ) {
        let Some(locks) = self.txs.get_mut(&tx) else {
            return;
        };
        let touched = &mut locks.touched;
        let Some(at) = (touched.iter()).position(|(t, i, _)| *t == table && *i == index) else {
            return;
        };
        touched[at].2.remove(key);
        if touched[at].2.is_empty() {
            touched.swap_remove(at);
            self.leave_index(tx, table, index, false);
        }
        self.forget_if_empty(tx);
        // Whoever waits for the key may have waited for the touch.
        if !self.queued.is_empty() {
            self.grant_key(&LockKey::of_index(table, index, key.clone()), wake);
        }
    }
}

impl RowLockManager {
    /// Releases a single lock `key` held by `tx_id` and wakes whoever may go on.
    pub fn release_key(&self, tx_id: u64, key: &LockKey) {
        let mut wake = Vec::new();
        {
            let mut st = self.lock_state();
            st.forget_reference(tx_id, key);
            st.release_one(tx_id, key, &mut wake);
        }
        notify(wake);
    }

    /// Releases EVERY lock held by `tx_id` (used on `COMMIT`/ELR, `ROLLBACK`, `Deadlock`, and
    /// RAII `Drop` on disconnect / `KILL CONNECTION`), handing each released key to newly eligible
    /// waiters.
    pub fn release_all(&self, tx_id: u64) {
        self.release_all_after_commit(tx_id, 0);
    }

    /// [`Self::release_all`] for a transaction whose commit `commit_seq` is staged but not
    /// published: whoever takes one of the locks next learns of it by
    /// [`Self::released_by_commit`]. `0` means that there is nothing to wait for.
    pub fn release_all_after_commit(&self, tx_id: u64, commit_seq: u64) {
        let mut wake = Vec::new();
        {
            let mut st = self.lock_state();
            // Defensive cleanup in case tx_id was still recorded as waiting.
            st.remove_waiter(tx_id, WaitOutcome::Aborted, &mut wake);
            st.reference_keys.remove(&tx_id);
            st.claimed_tables.retain(|_, holder| *holder != tx_id);
            if let Some(mut locks) = st.txs.remove(&tx_id) {
                // Ranges go first, so that they are not in the way when the keys are handed on.
                // The tables in which queues may move on that have no key of this transaction.
                let mut also: Vec<u32> = Vec::new();
                for (table, index, _) in &locks.ranges {
                    st.leave_index(tx_id, *table, *index, true);
                    also.push(*table);
                }
                let ranged = !locks.ranges.is_empty();
                locks.ranges.clear();
                for (table, index, runs) in locks.touched {
                    st.leave_index(tx_id, table, index, false);
                    also.push(table);
                    if commit_seq > 0 {
                        for key in runs.into_keys() {
                            let key = LockKey::of_index(table, index, key);
                            self.release_slot(&key)
                                .fetch_max(commit_seq, Ordering::AcqRel);
                        }
                    }
                }
                for held in locks.held.into_iter() {
                    for bytes in held.runs.into_keys() {
                        let key = LockKey::join(held.group, bytes);
                        if commit_seq > 0 && matches!(key, LockKey::NewKeys { .. }) {
                            (self.claim_released_by).fetch_max(commit_seq, Ordering::AcqRel);
                        } else if commit_seq > 0 {
                            self.release_slot(&key)
                                .fetch_max(commit_seq, Ordering::AcqRel);
                        }
                        // Without a waiter the lock goes away with its last holder.
                        let std::collections::hash_map::Entry::Occupied(mut lock) =
                            st.locks.entry(key)
                        else {
                            continue;
                        };
                        if lock.get_mut().holders.remove(tx_id).is_none() {
                            continue;
                        }
                        if !lock.get().waiters.is_empty() {
                            let key = lock.key().clone();
                            st.grant_key(&key, &mut wake);
                        } else if lock.get().holders.is_empty() {
                            lock.remove();
                        }
                    }
                }
                also.sort_unstable();
                also.dedup();
                for table in also {
                    st.grant_table(table, &mut wake);
                }
                if ranged {
                    st.wake_parked(&mut wake);
                }
            }
        } // Release the mutex BEFORE waking waiters!
        notify(wake);
    }

    /// Takes back what the statements of a transaction from number `from_stmt` on have written:
    /// their new keys and touched entries go, upgrades that they made of locks held before are
    /// taken back, and `gaps` are locked instead. All else that they locked stays, as in InnoDB.
    /// The same serves `ROLLBACK TO SAVEPOINT`.
    pub fn undo_statement(&self, tx_id: u64, from_stmt: u32, gaps: &[Gap]) {
        let mut wake = Vec::new();
        {
            let mut st = self.lock_state();
            // The gaps first: nobody may get in between.
            for gap in gaps {
                st.add_gap_around(tx_id, gap);
            }
            let Some(locks) = st.txs.get_mut(&tx_id) else {
                return;
            };
            let mut upgrades = Vec::new();
            locks.conversions.retain(|c| {
                if c.stmt < from_stmt {
                    return true;
                }
                upgrades.push((c.key.clone(), c.prev));
                false
            });
            let mut given_up: Vec<LockKey> = Vec::new();
            for held in locks.held.iter_mut() {
                let group = held.group;
                let keys = held.runs.remove_from_stmt(from_stmt, true);
                given_up.extend(keys.into_iter().map(|key| LockKey::join(group, key)));
            }
            let mut emptied = Vec::new();
            let mut untouched: Vec<LockKey> = Vec::new();
            locks.touched.retain_mut(|(table, index, runs)| {
                let keys = runs.remove_from_stmt(from_stmt, false);
                untouched
                    .extend((keys.into_iter()).map(|key| LockKey::of_index(*table, *index, key)));
                if runs.is_empty() {
                    emptied.push((*table, *index));
                }
                !runs.is_empty()
            });
            for (table, index) in emptied {
                st.leave_index(tx_id, table, index, false);
            }
            for (key, prev) in upgrades.into_iter().rev() {
                st.downgrade(tx_id, &key, prev, &mut wake);
            }
            for key in given_up {
                if let Some(entry) = st.locks.get_mut(&key)
                    && entry.holders.remove(tx_id).is_some()
                {
                    st.grant_key(&key, &mut wake);
                }
            }
            // Whoever waits for one of them may have waited for the touch.
            if !st.queued.is_empty() {
                for key in untouched {
                    st.grant_key(&key, &mut wake);
                }
            }
            st.forget_if_empty(tx_id);
        }
        notify(wake);
    }

    /// Locks a gap: around a row that a point read did not find, a parent that a foreign key
    /// misses, and the like. `row` is the lock that was taken to look, and what it brought: it is
    /// given back. Without a gap this only does that.
    pub fn gap_lock(
        &self,
        owner: Owner,
        gap: Option<&Gap>,
        row: Option<(&LockKey, AcquireResult)>,
    ) -> Result<(), SqlError> {
        let tx = owner.tx_id;
        let mut wake = Vec::new();
        let result = {
            let mut st = self.lock_state();
            let result = match gap {
                Some(_) if st.counted_locks(tx) >= self.max_locks_per_tx => {
                    Err(SqlError::lock_table_full())
                }
                Some(gap) => {
                    st.add_gap_around(tx, gap);
                    Ok(())
                }
                None => Ok(()),
            };
            if result.is_ok()
                && let Some((key, taken)) = row
            {
                match taken {
                    AcquireResult::NewlyAcquired => st.release_one(tx, key, &mut wake),
                    AcquireResult::Upgraded => {
                        st.downgrade(tx, key, LockMode::Shared, &mut wake);
                    }
                    AcquireResult::AlreadyHeld => {}
                }
            }
            result
        };
        notify(wake);
        result
    }
}
