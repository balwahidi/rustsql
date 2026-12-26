//! The scan request: a part of one index, locked up to the first key that is in the way.

use std::collections::BTreeSet;
use std::ops::Bound;

use crate::error::SqlError;

use super::intervals::{Cut, Key};
use super::runs::{Item, Runs};
use super::state::{LockIndex, RangeSets, Space, State};
use super::wait::{Attempt, Blocker, LockWait, Need, Owner, Request, Wake};
use super::{AcquireResult, LockKey, LockMode, RowLockManager};

/// What a scan does at a key that it cannot lock at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnConflict {
    Wait,
    /// `NOWAIT`.
    Fail,
    /// `SKIP LOCKED`.
    Skip,
}

/// A scan of a part of one index.
#[derive(Clone, Copy, Debug)]
pub struct ScanRequest<'a> {
    pub table_id: u32,
    pub index: LockIndex,
    /// `Shared` or `Exclusive`.
    pub mode: LockMode,
    /// The bounds of the predicate, in the order of the keys.
    pub lower: &'a Bound<Key>,
    pub upper: &'a Bound<Key>,
    /// The extension to the neighbours: the gap begins at `gap_from` and ends at `gap_to`, both
    /// around the bounds.
    pub gap_from: &'a Bound<Key>,
    pub gap_to: &'a Bound<Key>,
    /// The neighbour behind the last key, in the order of the scan, if it is locked itself.
    pub next: Option<&'a Key>,
    /// The canonical key of the row of `next`, if that is locked too.
    pub next_row: Option<&'a Key>,
    /// Without gaps (`READ COMMITTED`) only keys are locked; `keys` must be known then.
    pub gaps: bool,
    /// The keys that the caller read inside the bounds, in the order of the scan, or `None` if
    /// they are too many to name. `OnConflict::Skip` needs them.
    pub keys: Option<&'a [Key]>,
    /// The canonical key of the row of each entry, if the rows are locked too.
    pub rows: Option<&'a [Key]>,
    /// The scan goes from the last key to the first.
    pub reverse: bool,
    pub on_conflict: OnConflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanEnd {
    /// All of it is locked, but what [`Scanned::skipped`] names.
    Complete,
    /// It waited for this key, holds it now and went no further.
    Waited(LockKey),
    /// `NOWAIT`: this key is in the way, or ranges are where keys are not known.
    Blocked(Option<LockKey>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    pub end: ScanEnd,
    /// Where the scan stopped: all of `keys` (and `next`) before this position are locked, with
    /// their rows, but those of `skipped`.
    pub locked: usize,
    /// The positions of `keys` that `SKIP LOCKED` left out. `next` has the position behind them.
    pub skipped: Vec<usize>,
    /// The keys that are locked as keys now and were not before.
    pub taken: Vec<(LockKey, AcquireResult)>,
}

/// The first thing in the way of a scan.
struct Conflict {
    /// Where it is: right before its key, or behind it for a scan backwards.
    at: Cut,
    /// What to queue for. `None`: ranges, where the keys are not known.
    what: Option<LockKey>,
    /// Whether it is the row of an entry that is free itself.
    row: bool,
    /// How many of the keys come before it, the entry of a row included.
    before: usize,
}

pub(super) struct ScanRun<'a> {
    owner: Owner,
    request: ScanRequest<'a>,
    pub(super) taken: Vec<(LockKey, AcquireResult)>,
    /// The key waited for, with what is to report once the queue gives it.
    pub(super) pending: Option<(LockKey, AcquireResult)>,
    pub(super) locked: usize,
    pub(super) skipped: Vec<usize>,
    max_locks: usize,
}

impl<'a> ScanRun<'a> {
    pub fn new(owner: Owner, request: ScanRequest<'a>) -> Self {
        Self {
            owner,
            request,
            taken: Vec::new(),
            pending: None,
            locked: 0,
            skipped: Vec::new(),
            max_locks: usize::MAX,
        }
    }

    /// The keys that the scan locks one by one, or checks: those read and the neighbour.
    fn len(&self) -> usize {
        self.request.keys.map_or(0, <[Key]>::len) + usize::from(self.request.next.is_some())
    }

    fn key(&self, at: usize) -> &'a Key {
        let keys = self.request.keys.unwrap_or_default();
        keys.get(at)
            .or(self.request.next)
            .expect("a position before len()")
    }

    fn entry(&self, key: Key) -> LockKey {
        LockKey::of_index(self.request.table_id, self.request.index, key)
    }

    /// The row that is locked with the `at`th key.
    fn row(&self, at: usize) -> Option<LockKey> {
        let keys = self.request.keys.map_or(0, <[Key]>::len);
        let key = if at < keys {
            self.request.rows?.get(at)?
        } else {
            self.request.next_row?
        };
        Some(LockKey::PrimaryRow {
            table_id: self.request.table_id,
            key: key.clone(),
        })
    }

    /// The place of a key in the order of the scan.
    fn place(&self, key: &Key) -> Cut {
        if self.request.reverse {
            Cut::after(key)
        } else {
            Cut::before(key)
        }
    }

    fn comes_first(&self, a: &Cut, b: Option<&Conflict>) -> bool {
        b.is_none_or(|b| {
            if self.request.reverse {
                *a > b.at
            } else {
                *a < b.at
            }
        })
    }

    /// The number of the keys that come before `key`, from the position `from` on.
    fn keys_before(&self, key: &Key, from: usize) -> usize {
        let keys = self.request.keys.unwrap_or_default();
        let from = from.min(keys.len());
        let reverse = self.request.reverse;
        from + keys[from..].partition_point(|k| if reverse { k > key } else { k < key })
    }

    /// The sorted runs of what others hold or have touched in the index.
    fn foreign_runs<'s>(&self, st: &'s State) -> impl Iterator<Item = &'s Runs> {
        let (tx, table, index) = (self.owner.tx_id, self.request.table_id, self.request.index);
        let group = (table, Space::Rows(index));
        (st.txs.iter())
            .filter(move |&(&other, _)| other != tx)
            .flat_map(move |(_, locks)| {
                let held = locks.group(group).map(|held| &held.runs);
                [held, locks.touched_of(table, index)]
            })
            .flatten()
    }

    /// The keys of others in `lo..hi` that are in the way, for a scan that skips them: it looks
    /// for them once and not again behind each one.
    fn foreign_keys(&self, st: &State, lo: &Cut, hi: &Cut) -> BTreeSet<Key> {
        let (tx, mode) = (self.owner.tx_id, self.request.mode);
        let mut keys = BTreeSet::new();
        for runs in self.foreign_runs(st) {
            runs.first_in(lo, hi, false, |item| {
                if st.would_wait(tx, &self.entry(item.key.clone()), mode) {
                    keys.insert(item.key.clone());
                }
                false
            });
        }
        keys
    }

    /// The first thing in the way in `lo..hi`, of which the keys from `from` on are. `foreign`
    /// is [`Self::foreign_keys`], if that was asked already.
    fn first_conflict(
        &self,
        st: &State,
        (lo, hi): (&Cut, &Cut),
        from: usize,
        foreign: Option<&BTreeSet<Key>>,
    ) -> Option<Conflict> {
        let ScanRequest {
            table_id: table,
            index,
            mode,
            reverse,
            ..
        } = self.request;
        let tx = self.owner.tx_id;
        // A key of others that was looked for already ends the search through those that were read.
        let known = foreign.and_then(|keys| first_of(keys, lo, hi, reverse));
        let mut best = known.map(|key| Conflict {
            at: self.place(&key),
            before: self.keys_before(&key, from),
            what: Some(self.entry(key)),
            row: false,
        });
        for at in from..self.len() {
            let key = self.key(at);
            if best.as_ref().is_some_and(|best| {
                let place = self.place(key);
                if reverse {
                    place < best.at
                } else {
                    place > best.at
                }
            }) {
                break;
            }
            let entry = self.entry(key.clone());
            let conflict = |what, row| Conflict {
                at: self.place(key),
                what: Some(what),
                row,
                before: at + usize::from(row),
            };
            if st.would_wait(tx, &entry, mode) {
                best = Some(conflict(entry, false));
                break;
            }
            if let Some(row) = self.row(at)
                && st.would_wait(tx, &row, mode)
            {
                best = Some(conflict(row, true));
                break;
            }
        }

        if foreign.is_some() {
            return best;
        }

        // The keys of others that the caller has not read: uncommitted rows, and those that are
        // gone for the others but not committed.
        let consider = |key: Key, best: &mut Option<Conflict>| {
            let at = self.place(&key);
            if self.comes_first(&at, best.as_ref()) {
                let before = self.keys_before(&key, from);
                *best = Some(Conflict {
                    at,
                    what: Some(self.entry(key)),
                    row: false,
                    before,
                });
            }
        };
        let rest = |best: &Option<Conflict>| match best {
            Some(best) if reverse => (best.at.clone(), hi.clone()),
            Some(best) => (lo.clone(), best.at.clone()),
            None => (lo.clone(), hi.clone()),
        };
        for runs in self.foreign_runs(st) {
            let (lo, hi) = rest(&best);
            let in_the_way = |item: &Item| st.would_wait(tx, &self.entry(item.key.clone()), mode);
            if let Some(key) = runs.first_in(&lo, &hi, reverse, in_the_way) {
                consider(key, &mut best);
            }
        }
        if self.request.keys.is_some() {
            return best;
        }

        // Without the keys any overlap counts, and every key with a queue.
        let (lo, hi) = rest(&best);
        let queued = st.queued.get(&table).into_iter().flatten();
        let mut queued = (queued
            .filter(|(i, key)| *i == index && Cut::holds_between(&lo, &hi, key)))
        .map(|(_, key)| key)
        .filter(|key| st.would_wait(tx, &self.entry((*key).clone()), mode));
        let queued = if reverse {
            queued.next_back()
        } else {
            queued.next()
        };
        if let Some(key) = queued {
            consider(key.clone(), &mut best);
        }
        let (lo, hi) = rest(&best);
        let own = st.txs.get(&tx).and_then(|l| l.ranges_of(table, index));
        let covered = own.is_some_and(|own| {
            own.exclusive.contains(&lo, &hi)
                || (mode == LockMode::Shared && own.shared.contains(&lo, &hi))
        });
        if covered {
            return best;
        }
        for other in st.range_owners(tx, table, index, |_| true) {
            let sets = st.txs.get(&other).and_then(|l| l.ranges_of(table, index));
            let Some(at) = sets.and_then(|sets| sets.first_overlap(&lo, &hi, mode, reverse)) else {
                continue;
            };
            if self.comes_first(&at, best.as_ref()) {
                best = Some(Conflict {
                    at,
                    what: None,
                    row: false,
                    before: 0,
                });
            }
        }
        best
    }

    /// Locks a key, unless it is held already.
    fn lock_key(&mut self, st: &mut State, key: LockKey) -> Result<(), SqlError> {
        let (tx, mode) = (self.owner.tx_id, self.request.mode);
        let have = st.covered(tx, &key);
        if have.is_some_and(|have| have.covers(mode)) {
            return Ok(());
        }
        let mode = have.map_or(mode, |have| have.with(mode));
        if st.held_mode(tx, &key).is_none() && st.counted_locks(tx) >= self.max_locks {
            return Err(SqlError::lock_table_full());
        }
        let result = match st.grant(tx, &key, mode, self.owner.stmt, false) {
            Some(_) => AcquireResult::Upgraded,
            None => AcquireResult::NewlyAcquired,
        };
        self.taken.push((key, result));
        Ok(())
    }

    /// The parts of `lo..hi` where ranges of others keep a lock of the mode out, in order.
    fn foreign_parts(&self, st: &State, lo: &Cut, hi: &Cut) -> Vec<(Cut, Cut)> {
        let (tx, table, index) = (self.owner.tx_id, self.request.table_id, self.request.index);
        let shared = self.request.mode == LockMode::Shared;
        let mut parts = Vec::new();
        let mut at = lo.clone();
        while at < *hi {
            let first = (st.range_owners(tx, table, index, |_| true))
                .filter_map(|other| {
                    let sets = st.txs.get(&other)?.ranges_of(table, index)?;
                    let exclusive = sets.exclusive.first_part(&at, hi);
                    let shared = (!shared).then(|| sets.shared.first_part(&at, hi));
                    exclusive.into_iter().chain(shared.flatten()).min()
                })
                .min();
            let Some((from, to)) = first else {
                break;
            };
            at = to.clone();
            parts.push((from, to));
        }
        parts
    }

    /// Adds `lo..hi` to the own ranges of the mode, and the gap around it, which reaches from
    /// `gap.0` to `gap.1`. Where ranges of others keep the keys, it gets only the gap: there may
    /// be a row that the caller has not read, and he has to ask for it when he does.
    #[allow(clippy::too_many_arguments)]
    fn add_ranges(
        &self,
        st: &mut State,
        (lo, hi): (&Cut, &Cut),
        gap: (Cut, Cut),
        predicate: (&Cut, &Cut),
        records: bool,
    ) -> Result<(), SqlError> {
        let ScanRequest {
            table_id: table,
            index,
            mode,
            ..
        } = self.request;
        let tx = self.owner.tx_id;
        let own = st.txs.get(&tx).and_then(|l| l.ranges_of(table, index));
        // All that is in the mode intervals is closed to inserts already.
        let held = |lo: &Cut, hi: &Cut, sets: &RangeSets| {
            sets.exclusive.contains(lo, hi)
                || (mode == LockMode::Shared && sets.shared.contains(lo, hi))
        };
        let new_records = records && lo < hi && !own.is_some_and(|own| held(lo, hi, own));
        let gap_held = |own: &RangeSets| {
            held(&gap.0, &gap.1, own)
                || own.gap.contains(&gap.0, &gap.1)
                || (mode == LockMode::Shared && own.gap_shared.contains(&gap.0, &gap.1))
        };
        let new_gap = gap.0 < gap.1
            && !own.is_some_and(gap_held)
            && !(records && *lo <= gap.0 && gap.1 <= *hi);
        if (new_records || new_gap) && st.counted_locks(tx) >= self.max_locks {
            return Err(SqlError::lock_table_full());
        }
        if new_records {
            let foreign = self.foreign_parts(st, lo, hi);
            let sets = st.ranges_mut(tx, table, index);
            let mut at = lo.clone();
            for (from, to) in foreign {
                sets.gaps_mut(mode).insert(from.clone(), to.clone());
                if at < from {
                    sets.records_mut(mode).insert(at, from);
                }
                at = to;
            }
            if at < *hi {
                sets.records_mut(mode).insert(at, hi.clone());
            }
        }
        if new_gap {
            st.add_gap(tx, table, index, mode, gap, predicate);
        }
        Ok(())
    }
}

impl Request for ScanRun<'_> {
    type Out = Scanned;

    fn owner(&self) -> Owner {
        self.owner
    }

    fn attempt(
        &mut self,
        st: &mut State,
        max_locks: usize,
        _wake: &mut Wake,
    ) -> Result<Attempt<Scanned>, SqlError> {
        let request = self.request;
        let (tx, table, mode) = (self.owner.tx_id, request.table_id, request.mode);
        self.max_locks = max_locks;
        self.locked = 0;
        self.skipped.clear();
        if st.claimed_by_other(tx, table) {
            return Ok(Attempt::Wait(Blocker::claim(table)));
        }

        // The bounds of the predicate, which take in the neighbour that is locked itself.
        let (mut lo, mut hi) = (Cut::lower(request.lower), Cut::upper(request.upper));
        if let Some(next) = request.next {
            if request.reverse {
                lo = lo.min(Cut::before(next));
            } else {
                hi = hi.max(Cut::after(next));
            }
        }
        let gap = (Cut::lower(request.gap_from), Cut::upper(request.gap_to));
        // Without keys nothing can be locked one by one, so ranges it is then.
        let ranges = request.gaps || request.keys.is_none();
        // What is left to do, after keys that were skipped.
        let (mut rest, mut rest_gap) = ((lo.clone(), hi.clone()), gap);
        let mut from = 0;
        let mut foreign = None;
        loop {
            let conflict = self.first_conflict(st, (&rest.0, &rest.1), from, foreign.as_ref());
            let until = conflict.as_ref().map_or(self.len(), |c| c.before);
            let skips = request.on_conflict == OnConflict::Skip
                && conflict.as_ref().is_some_and(|c| c.what.is_some());

            if ranges {
                // Where the granted part ends, in the order of the scan.
                let end = match &conflict {
                    None => None,
                    // The entry is locked, only its row is not.
                    Some(c) if c.row => {
                        let key = self.key(c.before - 1);
                        Some(if request.reverse {
                            Cut::before(key)
                        } else {
                            Cut::after(key)
                        })
                    }
                    // `(previous key, skipped key]` is left out.
                    Some(_) if skips => Some(if until > from {
                        let previous = self.key(until - 1);
                        if request.reverse {
                            Cut::before(previous)
                        } else {
                            Cut::after(previous)
                        }
                    } else if request.reverse {
                        rest.1.clone()
                    } else {
                        rest.0.clone()
                    }),
                    Some(c) => Some(c.at.clone()),
                };
                let (mut part, mut part_gap) = (rest.clone(), rest_gap.clone());
                if let Some(end) = end {
                    if request.reverse {
                        (part.0, part_gap.0) = (end.clone(), end);
                    } else {
                        (part.1, part_gap.1) = (end.clone(), end);
                    }
                }
                let records = request.keys.is_none() || until > from;
                if !(skips && until == from) {
                    let predicate = (&lo, &hi);
                    self.add_ranges(st, (&part.0, &part.1), part_gap, predicate, records)?;
                }
            }
            let row_conflict = conflict.as_ref().is_some_and(|c| c.row);
            for at in from..until {
                if !ranges {
                    self.lock_key(st, self.entry(self.key(at).clone()))?;
                }
                if !(row_conflict && at + 1 == until)
                    && let Some(row) = self.row(at)
                {
                    self.lock_key(st, row)?;
                }
                self.locked = at + 1;
            }
            if row_conflict {
                self.locked = until - 1;
            }

            let Some(conflict) = conflict else {
                return Ok(Attempt::Done(self.scanned(ScanEnd::Complete)));
            };
            let Some(key) = conflict.what else {
                return Ok(match request.on_conflict {
                    OnConflict::Wait => Attempt::Wait(Blocker::Ranges {
                        table,
                        needs: vec![Need::Overlap(request.index, rest.0, rest.1, mode)],
                    }),
                    _ => Attempt::Done(self.scanned(ScanEnd::Blocked(None))),
                });
            };
            match request.on_conflict {
                OnConflict::Wait => {
                    let have = st.covered(tx, &key);
                    let mode = have.map_or(mode, |have| have.with(mode));
                    let result = match st.held_mode(tx, &key) {
                        Some(_) => AcquireResult::Upgraded,
                        None => AcquireResult::NewlyAcquired,
                    };
                    if result == AcquireResult::NewlyAcquired && st.counted_locks(tx) >= max_locks {
                        return Err(SqlError::lock_table_full());
                    }
                    self.pending = Some((key.clone(), result));
                    return Ok(Attempt::Wait(Blocker::key(key, mode, have.is_some())));
                }
                OnConflict::Fail => {
                    return Ok(Attempt::Done(self.scanned(ScanEnd::Blocked(Some(key)))));
                }
                OnConflict::Skip => {
                    // Behind the entry of what is skipped.
                    let entry = if conflict.row {
                        from = until;
                        self.skipped.push(until - 1);
                        self.key(until - 1).clone()
                    } else {
                        let (_, bytes) = key.split();
                        from = until;
                        if until < self.len() && *self.key(until) == bytes {
                            self.skipped.push(until);
                            from += 1;
                        }
                        bytes
                    };
                    self.locked = from;
                    if request.reverse {
                        let behind = Cut::before(&entry);
                        (rest.1, rest_gap.1) = (behind.clone(), behind);
                    } else {
                        let behind = Cut::after(&entry);
                        (rest.0, rest_gap.0) = (behind.clone(), behind);
                    }
                    if foreign.is_none() {
                        foreign = Some(self.foreign_keys(st, &rest.0, &rest.1));
                    }
                }
            }
        }
    }

    fn granted(&mut self) -> Option<Scanned> {
        // A claim or ranges that were waited for: all is looked at again. A key: the scan returns
        // as soon as it has it.
        let (key, result) = self.pending.take()?;
        self.taken.push((key.clone(), result));
        Some(self.scanned(ScanEnd::Waited(key)))
    }
}

/// The first of `keys` in `lo..hi`, in the order of a scan.
fn first_of(keys: &BTreeSet<Key>, lo: &Cut, hi: &Cut, reverse: bool) -> Option<Key> {
    if lo >= hi {
        return None;
    }
    let lo: Bound<&[u8]> = match lo {
        Cut::Start => Bound::Unbounded,
        Cut::At(key, false) => Bound::Included(&key[..]),
        Cut::At(key, true) => Bound::Excluded(&key[..]),
        Cut::End => return None,
    };
    let hi: Bound<&[u8]> = match hi {
        Cut::End => Bound::Unbounded,
        Cut::At(key, false) => Bound::Excluded(&key[..]),
        Cut::At(key, true) => Bound::Included(&key[..]),
        Cut::Start => return None,
    };
    let mut found = keys.range::<[u8], _>((lo, hi));
    if reverse {
        found.next_back().cloned()
    } else {
        found.next().cloned()
    }
}

impl ScanRun<'_> {
    fn scanned(&mut self, end: ScanEnd) -> Scanned {
        Scanned {
            end,
            locked: self.locked,
            skipped: std::mem::take(&mut self.skipped),
            taken: std::mem::take(&mut self.taken),
        }
    }
}

impl RowLockManager {
    /// Locks a part of an index in the order of the scan up to the first key that is in the way,
    /// and the gap in front of that key; then it waits for the key, fails or skips it.
    pub fn scan(
        &self,
        owner: Owner,
        request: ScanRequest<'_>,
        wait: &mut LockWait<'_>,
    ) -> Result<Scanned, SqlError> {
        self.run(&mut ScanRun::new(owner, request), wait)
    }
}
