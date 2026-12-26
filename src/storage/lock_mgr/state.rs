//! What the row lock manager holds, and who is in whose way. All of it is under one mutex.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::sync::{Arc, LazyLock};

use crate::error::SqlError;
use crate::fast_hash::FastMap;

use super::intervals::{Cut, Intervals, Key};
use super::runs::Runs;
use super::wait::{WaiterSlot, Waiting};
use super::{LockKey, LockMode};

/// An index of a table as ranges and touched entries name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockIndex {
    /// The canonical keys of the rows.
    Clustered,
    /// The entries of the secondary index at this position.
    Secondary(u32),
}

/// The namespace of the keys of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Space {
    Rows(LockIndex),
    Unique(u32),
    Table,
    Claim,
}

/// A table and a namespace of it.
pub(super) type Group = (u32, Space);

/// The key of a lock that is on a table and not on a key of it.
static NO_KEY: LazyLock<Key> = LazyLock::new(|| Key::from([]));

impl LockKey {
    /// The row `key` of the clustered index, or the entry `key` of a secondary one.
    pub fn of_index(table_id: u32, index: LockIndex, key: Key) -> Self {
        match index {
            LockIndex::Clustered => Self::PrimaryRow { table_id, key },
            LockIndex::Secondary(index_id) => Self::Entry {
                table_id,
                index_id,
                key,
            },
        }
    }

    /// The index in which ranges and touched entries may be in the way of this key.
    pub(super) fn index_key(&self) -> Option<(u32, LockIndex, &Key)> {
        match self {
            Self::PrimaryRow { table_id, key } => Some((*table_id, LockIndex::Clustered, key)),
            Self::Entry {
                table_id,
                index_id,
                key,
            } => Some((*table_id, LockIndex::Secondary(*index_id), key)),
            _ => None,
        }
    }

    pub(super) fn split(&self) -> (Group, Key) {
        self.clone().into_split()
    }

    pub(super) fn into_split(self) -> (Group, Key) {
        match self {
            Self::PrimaryRow { table_id, key } => {
                ((table_id, Space::Rows(LockIndex::Clustered)), key)
            }
            Self::Entry {
                table_id,
                index_id,
                key,
            } => ((table_id, Space::Rows(LockIndex::Secondary(index_id))), key),
            Self::UniqueKey {
                table_id,
                index_id,
                key,
            } => ((table_id, Space::Unique(index_id)), key),
            Self::Table { table_id } => ((table_id, Space::Table), NO_KEY.clone()),
            Self::NewKeys { table_id } => ((table_id, Space::Claim), NO_KEY.clone()),
        }
    }

    pub(super) fn join((table_id, space): Group, key: Key) -> Self {
        match space {
            Space::Rows(index) => Self::of_index(table_id, index, key),
            Space::Unique(index_id) => Self::UniqueKey {
                table_id,
                index_id,
                key,
            },
            Space::Table => Self::Table { table_id },
            Space::Claim => Self::NewKeys { table_id },
        }
    }
}

impl LockMode {
    pub(super) fn bit(self) -> u8 {
        match self {
            Self::Shared => 1,
            Self::Exclusive => 2,
            Self::IntentExclusive => 4,
        }
    }
}

/// The holders of one row lock. Nearly all have a single one, which needs no memory of its own.
#[derive(Debug, Default)]
pub(super) struct Holders {
    first: Option<(u64, LockMode)>,
    more: BTreeMap<u64, LockMode>,
}

impl Holders {
    pub fn get(&self, tx_id: u64) -> Option<LockMode> {
        match self.first {
            Some((id, mode)) if id == tx_id => Some(mode),
            _ => self.more.get(&tx_id).copied(),
        }
    }

    pub fn insert(&mut self, tx_id: u64, mode: LockMode) {
        match &mut self.first {
            Some((id, held)) if *id == tx_id => *held = mode,
            None if !self.more.contains_key(&tx_id) => self.first = Some((tx_id, mode)),
            _ => {
                self.more.insert(tx_id, mode);
            }
        }
    }

    pub fn remove(&mut self, tx_id: u64) -> Option<LockMode> {
        match self.first {
            Some((id, mode)) if id == tx_id => {
                self.first = None;
                Some(mode)
            }
            _ => self.more.remove(&tx_id),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_none() && self.more.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, LockMode)> {
        let more = self.more.iter().map(|(id, mode)| (*id, *mode));
        self.first.into_iter().chain(more)
    }
}

/// One key with holders or waiters.
#[derive(Debug, Default)]
pub(super) struct RowLockEntry {
    /// Nobody is here only while all waiters wait for ranges.
    /// If any holder has `LockMode::Exclusive`, it is the only one.
    pub holders: Holders,
    /// Those that upgrade come first, then all others in the order in which they came.
    pub waiters: VecDeque<Arc<WaiterSlot>>,
}

impl RowLockEntry {
    /// Whether this only says that rows of the table are being written.
    pub fn is_announcement(&self) -> bool {
        self.holders
            .iter()
            .all(|(_, mode)| mode == LockMode::IntentExclusive)
    }
}

/// What a claim weighs when a deadlock victim is chosen: more than any count of lock kinds.
const CLAIM_WEIGHT: u64 = 1 << 32;

/// What a transaction holds in one namespace.
#[derive(Debug)]
pub(super) struct Held {
    pub group: Group,
    /// The modes in which it locked here, by [`LockMode::bit`]. InnoDB has a lock structure for
    /// each and keeps it, and the choice of a deadlock victim counts them.
    pub modes: u8,
    pub runs: Runs,
}

/// The ranges of one transaction in one index.
#[derive(Debug, Default)]
pub(super) struct RangeSets {
    pub gap: Intervals,
    pub shared: Intervals,
    pub exclusive: Intervals,
}

impl RangeSets {
    /// The mode in which these lock `key` itself.
    pub fn covers(&self, key: &Key) -> Option<LockMode> {
        if self.exclusive.covers(key) {
            Some(LockMode::Exclusive)
        } else {
            self.shared.covers(key).then_some(LockMode::Shared)
        }
    }

    /// Whether these keep another transaction from a lock of `mode` on `key`.
    pub fn blocks_lock(&self, key: &Key, mode: LockMode) -> bool {
        self.exclusive.covers(key) || (mode != LockMode::Shared && self.shared.covers(key))
    }

    pub fn blocks_insert(&self, key: &Key) -> bool {
        self.gap.covers(key) || self.shared.covers(key) || self.exclusive.covers(key)
    }

    /// Where the first part of `lo..hi` begins that another transaction cannot lock in `mode`.
    pub fn first_overlap(&self, lo: &Cut, hi: &Cut, mode: LockMode, reverse: bool) -> Option<Cut> {
        let exclusive = self.exclusive.first_overlap(lo, hi, reverse);
        if mode == LockMode::Shared {
            return exclusive;
        }
        let shared = self.shared.first_overlap(lo, hi, reverse);
        match (exclusive, shared) {
            (Some(a), Some(b)) => Some(if reverse { a.max(b) } else { a.min(b) }),
            (a, b) => a.or(b),
        }
    }

    pub fn len(&self) -> usize {
        self.gap.len() + self.shared.len() + self.exclusive.len()
    }

    fn kinds(&self) -> u64 {
        [&self.gap, &self.shared, &self.exclusive]
            .iter()
            .filter(|set| !set.is_empty())
            .count() as u64
    }
}

/// An upgrade that an undo of its statement takes back.
#[derive(Debug)]
pub(super) struct Conversion {
    pub stmt: u32,
    pub key: LockKey,
    /// The mode that was held before.
    pub prev: LockMode,
}

/// The namespaces in which a transaction holds keys. Nearly all have one, which needs no memory of
/// its own.
#[derive(Debug, Default)]
pub(super) struct Groups {
    first: Option<Held>,
    more: Vec<Held>,
}

impl Groups {
    pub fn iter(&self) -> impl Iterator<Item = &Held> {
        self.first.iter().chain(&self.more)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Held> {
        self.first.iter_mut().chain(&mut self.more)
    }

    pub fn into_iter(self) -> impl Iterator<Item = Held> {
        self.first.into_iter().chain(self.more)
    }

    /// The one of `group`, which is made if it is not there.
    pub fn of(&mut self, group: Group) -> &mut Held {
        let held = || Held {
            group,
            modes: 0,
            runs: Runs::default(),
        };
        if self.first.as_ref().is_none_or(|first| first.group == group) {
            return self.first.get_or_insert_with(held);
        }
        // Most locks go where the last one went.
        let at = match self.more.iter().rposition(|held| held.group == group) {
            Some(at) => at,
            None => {
                self.more.push(held());
                self.more.len() - 1
            }
        };
        &mut self.more[at]
    }
}

/// All that one transaction has in the manager.
#[derive(Debug, Default)]
pub(super) struct TxLocks {
    pub held: Groups,
    /// Entries that it added or removed, and the new rows of tables without a primary key.
    pub touched: Vec<(u32, LockIndex, Runs)>,
    pub ranges: Vec<(u32, LockIndex, RangeSets)>,
    pub conversions: Vec<Conversion>,
}

impl TxLocks {
    pub fn group(&self, group: Group) -> Option<&Held> {
        self.held.iter().find(|held| held.group == group)
    }

    pub fn ranges_of(&self, table: u32, index: LockIndex) -> Option<&RangeSets> {
        (self.ranges.iter())
            .find(|(t, i, _)| *t == table && *i == index)
            .map(|(_, _, sets)| sets)
    }

    pub fn touched_of(&self, table: u32, index: LockIndex) -> Option<&Runs> {
        (self.touched.iter())
            .find(|(t, i, _)| *t == table && *i == index)
            .map(|(_, _, runs)| runs)
    }

    /// Notes a new key. A key that a write adds is not counted as a kind of its locks: as in
    /// InnoDB it is one only when somebody waits for it.
    pub fn record(&mut self, key: &LockKey, mode: LockMode, stmt: u32, by_write: bool) {
        let (group, bytes) = key.split();
        self.push(group, bytes, mode, stmt, by_write);
    }

    fn push(&mut self, group: Group, bytes: Key, mode: LockMode, stmt: u32, by_write: bool) {
        let held = self.held.of(group);
        held.runs.push(bytes, stmt, by_write);
        if !by_write {
            held.modes |= mode.bit();
        }
    }

    /// Keys and intervals, which all count against the limit.
    pub fn locks(&self) -> usize {
        let keys: usize = self.held.iter().map(|held| held.runs.len()).sum();
        let ranges: usize = self.ranges.iter().map(|(_, _, sets)| sets.len()).sum();
        keys + ranges
    }

    /// The number of its different (table, index, mode), as InnoDB counts lock structures.
    pub fn kinds(&self) -> u64 {
        let keys: u64 = (self.held.iter())
            .map(|held| match held.group.1 {
                // A claim stands for rows that are too many to lock one by one, so its owner is
                // heavier than one who locks them.
                Space::Claim if held.runs.is_empty() => 0,
                Space::Claim => CLAIM_WEIGHT,
                _ => u64::from(held.modes.count_ones()),
            })
            .sum();
        keys + self
            .ranges
            .iter()
            .map(|(_, _, sets)| sets.kinds())
            .sum::<u64>()
    }

    pub fn is_empty(&self) -> bool {
        self.held.iter().all(|held| held.runs.is_empty())
            && self.touched.is_empty()
            && self.ranges.is_empty()
            && self.conversions.is_empty()
    }
}

/// Who has ranges or touched entries in one index.
#[derive(Debug, Default)]
pub(super) struct IndexUsers {
    pub ranges: Vec<u64>,
    pub touched: Vec<u64>,
}

/// Gaps around `around`, a key that is not there or whose write was undone.
#[derive(Clone, Debug)]
pub struct Gap {
    pub table_id: u32,
    pub index: LockIndex,
    /// The neighbours that exist.
    pub from: Bound<Key>,
    pub to: Bound<Key>,
    pub around: Key,
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub locks: FastMap<LockKey, RowLockEntry>,
    pub txs: FastMap<u64, TxLocks>,
    /// Keys that do not count against `max_locks_per_tx`: the shared locks a child row takes on
    /// what its foreign keys refer to.
    pub reference_keys: HashMap<u64, HashSet<LockKey>>,
    pub waiting: FastMap<u64, Waiting>,
    /// Who holds [`LockKey::NewKeys`] of a table exclusively.
    pub claimed_tables: HashMap<u32, u64>,
    /// Empty as long as no statement takes ranges or touches entries.
    pub indexes: FastMap<(u32, LockIndex), IndexUsers>,
    /// The keys of rows and entries that have a queue, of each table.
    pub queued: FastMap<u32, BTreeSet<(LockIndex, Key)>>,
    pub deadlocks_detected: u64,
    pub lock_wait_timeouts: u64,
    pub total_lock_waits: u64,
    /// Block O: cumulative blocked microseconds across all transactions.
    pub total_lock_wait_us: u64,
    pub max_lock_wait_us: u64,
}

impl State {
    /// The mode in which `tx` holds `key` as a key.
    pub fn held_mode(&self, tx: u64, key: &LockKey) -> Option<LockMode> {
        self.locks.get(key)?.holders.get(tx)
    }

    /// The mode in which `tx` has `key`: as a key, through a range or as a touched entry.
    pub fn covered(&self, tx: u64, key: &LockKey) -> Option<LockMode> {
        let held = self.held_mode(tx, key);
        if self.indexes.is_empty() {
            return held;
        }
        let Some((table, index, bytes)) = key.index_key() else {
            return held;
        };
        let Some(own) = self.txs.get(&tx) else {
            return held;
        };
        let implicit = (own.touched_of(table, index))
            .filter(|runs| runs.contains(bytes))
            .map(|_| LockMode::Exclusive);
        let range = own
            .ranges_of(table, index)
            .and_then(|sets| sets.covers(bytes));
        [implicit, range]
            .into_iter()
            .flatten()
            .fold(held, |all, mode| {
                Some(all.map_or(mode, |held| held.with(mode)))
            })
    }

    /// The other transaction that has touched `key`.
    pub fn touched_by_other(
        &self,
        tx: u64,
        table: u32,
        index: LockIndex,
        key: &[u8],
    ) -> Option<u64> {
        let users = self.indexes.get(&(table, index))?;
        users.touched.iter().copied().find(|&other| {
            other != tx
                && (self.txs.get(&other))
                    .and_then(|locks| locks.touched_of(table, index))
                    .is_some_and(|runs| runs.contains(key))
        })
    }

    /// The other transactions with ranges in an index that `test` picks.
    pub fn range_owners<'a>(
        &'a self,
        tx: u64,
        table: u32,
        index: LockIndex,
        test: impl Fn(&RangeSets) -> bool + 'a,
    ) -> impl Iterator<Item = u64> + 'a {
        let users = self.indexes.get(&(table, index));
        users
            .into_iter()
            .flat_map(|users| users.ranges.iter().copied())
            .filter(move |&other| {
                other != tx
                    && (self.txs.get(&other))
                        .and_then(|locks| locks.ranges_of(table, index))
                        .is_some_and(&test)
            })
    }

    /// Everything that keeps `tx` from a lock of `mode` on `key`, until `found` has enough and
    /// returns `true`. `ahead` is the number of waiters of the key that are before it, or `None`
    /// for an upgrade, which the queue does not concern. `ranges` says whether ranges count.
    pub fn each_blocker(
        &self,
        tx: u64,
        key: &LockKey,
        mode: LockMode,
        ahead: Option<usize>,
        ranges: bool,
        found: &mut dyn FnMut(u64) -> bool,
    ) -> bool {
        let entry = self.locks.get(key);
        if let Some(entry) = entry {
            for (holder, held) in entry.holders.iter() {
                if holder != tx && mode.conflicts_with(held) && found(holder) {
                    return true;
                }
            }
        }
        if !self.indexes.is_empty()
            && let Some((table, index, bytes)) = key.index_key()
        {
            if let Some(owner) = self.touched_by_other(tx, table, index, bytes)
                && found(owner)
            {
                return true;
            }
            if ranges {
                let mut owners =
                    self.range_owners(tx, table, index, |sets| sets.blocks_lock(bytes, mode));
                if owners.any(&mut *found) {
                    return true;
                }
            }
        }
        if let (Some(entry), Some(ahead)) = (entry, ahead) {
            for waiter in entry.waiters.iter().take(ahead) {
                if waiter.tx_id != tx && mode.conflicts_with(waiter.mode) && found(waiter.tx_id) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether a request of `tx` for `key` has to wait now. `upgrade` says that it holds the key
    /// in a weaker mode already.
    pub fn is_blocked(
        &self,
        tx: u64,
        key: &LockKey,
        mode: LockMode,
        upgrade: bool,
        ranges: bool,
    ) -> bool {
        let ahead = (!upgrade).then(|| self.locks.get(key).map_or(0, |entry| entry.waiters.len()));
        self.each_blocker(tx, key, mode, ahead, ranges, &mut |_| true)
    }

    /// Like [`Self::is_blocked`] for a request that does not have the key in that mode yet.
    pub fn would_wait(&self, tx: u64, key: &LockKey, mode: LockMode) -> bool {
        match self.covered(tx, key) {
            Some(held) if held.covers(mode) => false,
            held => {
                let mode = held.map_or(mode, |held| held.with(mode));
                self.is_blocked(tx, key, mode, held.is_some(), true)
            }
        }
    }

    pub fn claimed_by_other(&self, tx: u64, table: u32) -> bool {
        (self.claimed_tables.get(&table)).is_some_and(|&holder| holder != tx)
    }

    /// Whether another transaction's claim of the table keeps `tx` from a new lock on `key`.
    pub fn is_claimed_by_other(&self, tx: u64, key: &LockKey) -> bool {
        !self.claimed_tables.is_empty()
            && (key.table_of_row()).is_some_and(|table| self.claimed_by_other(tx, table))
            && self.covered(tx, key).is_none()
    }

    pub fn counted_locks(&self, tx: u64) -> usize {
        let held = self.txs.get(&tx).map_or(0, TxLocks::locks);
        held.saturating_sub(self.reference_keys.get(&tx).map_or(0, HashSet::len))
    }

    /// [`Self::grant`] for a key that may have no entry yet, which nearly all requests are for:
    /// with one lookup of the key and one of the transaction. Returns `false` if there is one.
    /// Else `key` is taken.
    pub fn grant_unused(
        &mut self,
        tx: u64,
        key: &mut LockKey,
        mode: LockMode,
        stmt: u32,
        max_locks: usize,
    ) -> Result<bool, SqlError> {
        let Entry::Vacant(free) = self.locks.entry(key.clone()) else {
            return Ok(false);
        };
        let locks = self.txs.entry(tx).or_default();
        let references = self.reference_keys.get(&tx).map_or(0, HashSet::len);
        if locks.locks().saturating_sub(references) >= max_locks {
            return Err(SqlError::lock_table_full());
        }
        free.insert(RowLockEntry::default())
            .holders
            .insert(tx, mode);
        // The transaction keeps the key that the request came with.
        let (group, bytes) = std::mem::replace(key, LockKey::Table { table_id: 0 }).into_split();
        locks.push(group, bytes, mode, stmt, false);
        Ok(true)
    }

    /// Makes `tx` a holder of `key` in `mode`, and returns the mode that it held before.
    /// `by_write` says that an undo of the statement gives the key up again.
    pub fn grant(
        &mut self,
        tx: u64,
        key: &LockKey,
        mode: LockMode,
        stmt: u32,
        by_write: bool,
    ) -> Option<LockMode> {
        let holders = match self.locks.get_mut(key) {
            Some(entry) => &mut entry.holders,
            None => &mut self.locks.entry(key.clone()).or_default().holders,
        };
        let prev = holders.get(tx);
        holders.insert(tx, mode);
        match prev {
            None => (self.txs.entry(tx).or_default()).record(key, mode, stmt, by_write),
            Some(_) if !by_write => self.note_mode(tx, key, mode),
            Some(_) => {}
        }
        prev
    }

    pub fn note_mode(&mut self, tx: u64, key: &LockKey, mode: LockMode) {
        let (group, _) = key.split();
        self.txs.entry(tx).or_default().held.of(group).modes |= mode.bit();
    }

    pub fn forget_reference(&mut self, tx: u64, key: &LockKey) {
        if let Some(keys) = self.reference_keys.get_mut(&tx) {
            keys.remove(key);
            if keys.is_empty() {
                self.reference_keys.remove(&tx);
            }
        }
    }

    pub fn forget_if_empty(&mut self, tx: u64) {
        if self.txs.get(&tx).is_some_and(TxLocks::is_empty) {
            self.txs.remove(&tx);
        }
    }

    /// Records that `tx` has added or removed an entry.
    pub fn add_touched(&mut self, tx: u64, table: u32, index: LockIndex, key: Key, stmt: u32) {
        let touched = &mut self.txs.entry(tx).or_default().touched;
        let at = match touched
            .iter()
            .position(|(t, i, _)| *t == table && *i == index)
        {
            Some(at) => at,
            None => {
                touched.push((table, index, Runs::default()));
                let users = &mut self.indexes.entry((table, index)).or_default().touched;
                users.push(tx);
                touched.len() - 1
            }
        };
        touched[at].2.push(key, stmt, true);
    }

    /// The ranges of `tx` in an index, to add to them.
    pub fn ranges_mut(&mut self, tx: u64, table: u32, index: LockIndex) -> &mut RangeSets {
        let ranges = &mut self.txs.entry(tx).or_default().ranges;
        let at = match ranges
            .iter()
            .position(|(t, i, _)| *t == table && *i == index)
        {
            Some(at) => at,
            None => {
                ranges.push((table, index, RangeSets::default()));
                let users = &mut self.indexes.entry((table, index)).or_default().ranges;
                users.push(tx);
                ranges.len() - 1
            }
        };
        &mut ranges[at].2
    }

    /// Takes `tx` out of the list of those who have touched entries in an index.
    pub fn leave_index(&mut self, tx: u64, table: u32, index: LockIndex, ranges: bool) {
        if let Some(users) = self.indexes.get_mut(&(table, index)) {
            let list = if ranges {
                &mut users.ranges
            } else {
                &mut users.touched
            };
            list.retain(|&user| user != tx);
            if users.ranges.is_empty() && users.touched.is_empty() {
                self.indexes.remove(&(table, index));
            }
        }
    }

    /// Makes an entry that another transaction has touched a lock that it holds, so that one can
    /// wait for it. It remembers what the owner held before, for an undo.
    pub fn make_explicit(&mut self, tx: u64, key: &LockKey) {
        let Some((table, index, bytes)) = key.index_key() else {
            return;
        };
        let Some(owner) = self.touched_by_other(tx, table, index, bytes) else {
            return;
        };
        let prev = self.held_mode(owner, key);
        if prev == Some(LockMode::Exclusive) {
            return;
        }
        let stmt = (self.txs.get(&owner))
            .and_then(|locks| locks.touched_of(table, index))
            .and_then(|runs| runs.first_stmt_of(bytes))
            .unwrap_or_default();
        self.grant(owner, key, LockMode::Exclusive, stmt, true);
        self.note_mode(owner, key, LockMode::Exclusive);
        if let Some(prev) = prev {
            let conversion = Conversion {
                stmt,
                key: key.clone(),
                prev,
            };
            self.txs
                .entry(owner)
                .or_default()
                .conversions
                .push(conversion);
        }
    }

    /// The first key behind `lo` or before `hi` of those that others have added, which ends a gap
    /// that would reach over it.
    fn added_by_other(
        &self,
        tx: u64,
        table: u32,
        index: LockIndex,
        lo: &Cut,
        hi: &Cut,
        highest: bool,
    ) -> Option<Key> {
        let mut best: Option<Key> = None;
        let group = (table, Space::Rows(index));
        for (&other, locks) in &self.txs {
            if other == tx {
                continue;
            }
            let held = locks.group(group).map(|held| &held.runs);
            let found = [
                held.and_then(|runs| runs.first_in(lo, hi, highest, |i| i.by_write())),
                (locks.touched_of(table, index))
                    .and_then(|runs| runs.first_in(lo, hi, highest, |_| true)),
            ];
            for key in found.into_iter().flatten() {
                if best
                    .as_ref()
                    .is_none_or(|best| if highest { key > *best } else { key < *best })
                {
                    best = Some(key);
                }
            }
        }
        best
    }

    /// Adds the gap from `from` to `to`, but not beyond the keys that others have added outside of
    /// `inner_from..inner_to`, which is all that was asked for.
    pub fn add_gap(
        &mut self,
        tx: u64,
        table: u32,
        index: LockIndex,
        (mut from, mut to): (Cut, Cut),
        (inner_from, inner_to): (&Cut, &Cut),
    ) {
        if from < *inner_from
            && let Some(key) = self.added_by_other(tx, table, index, &from, inner_from, true)
        {
            from = Cut::after(&key);
        }
        if to > *inner_to
            && let Some(key) = self.added_by_other(tx, table, index, inner_to, &to, false)
        {
            to = Cut::before(&key);
        }
        if from < to {
            self.ranges_mut(tx, table, index).gap.insert(from, to);
        }
    }

    pub fn add_gap_around(&mut self, tx: u64, gap: &Gap) {
        let ends = (Cut::lower(&gap.from), Cut::upper(&gap.to));
        let inner = (Cut::before(&gap.around), Cut::after(&gap.around));
        self.add_gap(tx, gap.table_id, gap.index, ends, (&inner.0, &inner.1));
    }
}
