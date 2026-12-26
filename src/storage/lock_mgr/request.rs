//! Requests for single keys: a row or entry, the claim of a table, and the write of a row.

use crate::error::SqlError;

use super::intervals::Key;
use super::state::{Conversion, LockIndex, State};
use super::wait::{Attempt, Blocker, LockWait, Need, Owner, Request, Wake};
use super::{AcquireResult, LockKey, LockMode, RowLockManager};

/// A lock on one key.
pub(super) struct PointRequest {
    owner: Owner,
    key: LockKey,
    mode: LockMode,
    /// Whether it waits, and so is held to the limit before it does.
    waits: bool,
    result: AcquireResult,
    /// Whether the last wait was for a claim, which takes nothing.
    for_claim: bool,
}

impl PointRequest {
    pub fn new(owner: Owner, key: LockKey, mode: LockMode, waits: bool) -> Self {
        Self {
            owner,
            key,
            mode,
            waits,
            result: AcquireResult::NewlyAcquired,
            for_claim: false,
        }
    }
}

impl Request for PointRequest {
    type Out = AcquireResult;

    fn owner(&self) -> Owner {
        self.owner
    }

    fn attempt(
        &mut self,
        st: &mut State,
        max_locks: usize,
        _wake: &mut Wake,
    ) -> Result<Attempt<AcquireResult>, SqlError> {
        let (tx, key) = (self.owner.tx_id, &mut self.key);
        self.for_claim = st.is_claimed_by_other(tx, key);
        if self.for_claim {
            let table = key.table_of_row().expect("only rows are claimed");
            return Ok(Attempt::Wait(Blocker::claim(table)));
        }
        // Nearly all requests are for a key that nobody has, with no range in sight.
        if st.indexes.is_empty()
            && st.grant_unused(tx, key, self.mode, self.owner.stmt, max_locks)?
        {
            return Ok(Attempt::Done(AcquireResult::NewlyAcquired));
        }
        let have = st.covered(tx, key);
        // A foreign range over a key that is held can only be one over a new row, for which
        // [`WriteStage::NewKeys`] does not look: it is waited for like by anybody.
        if have.is_some_and(|have| have.covers(self.mode))
            && (st.indexes.is_empty() || !st.range_blocks(tx, key, self.mode))
        {
            return Ok(Attempt::Done(AcquireResult::AlreadyHeld));
        }
        let mode = have.map_or(self.mode, |have| have.with(self.mode));
        self.result = match st.held_mode(tx, key) {
            Some(_) => AcquireResult::Upgraded,
            None => AcquireResult::NewlyAcquired,
        };
        let new_key = self.result == AcquireResult::NewlyAcquired;
        if !st.is_blocked(tx, key, mode, have.is_some(), true) {
            if new_key && st.counted_locks(tx) >= max_locks {
                return Err(SqlError::lock_table_full());
            }
            st.grant(tx, key, mode, self.owner.stmt, false);
            return Ok(Attempt::Done(self.result));
        }
        if self.waits && new_key && st.counted_locks(tx) >= max_locks {
            return Err(SqlError::lock_table_full());
        }
        let blocker = Blocker::key(key.clone(), mode, have.is_some());
        Ok(Attempt::Wait(blocker))
    }

    fn granted(&mut self) -> Option<AcquireResult> {
        (!self.for_claim).then_some(self.result)
    }
}

/// The claim of a table by a bulk load.
pub(super) struct ClaimRequest {
    pub owner: Owner,
    pub table_id: u32,
}

impl Request for ClaimRequest {
    /// The keys of rows and entries of the table that others have locked.
    type Out = Vec<LockKey>;

    fn owner(&self) -> Owner {
        self.owner
    }

    fn attempt(
        &mut self,
        st: &mut State,
        max_locks: usize,
        wake: &mut Wake,
    ) -> Result<Attempt<Vec<LockKey>>, SqlError> {
        let (tx, table_id) = (self.owner.tx_id, self.table_id);
        let claim = LockKey::NewKeys { table_id };
        if st.claimed_tables.get(&table_id) != Some(&tx) {
            let have = st.held_mode(tx, &claim);
            if have != Some(LockMode::Exclusive) {
                if st.is_blocked(tx, &claim, LockMode::Exclusive, have.is_some(), true) {
                    let blocker = Blocker::key(claim, LockMode::Exclusive, have.is_some());
                    return Ok(Attempt::Wait(blocker));
                }
                if have.is_none() && st.counted_locks(tx) >= max_locks {
                    return Err(SqlError::lock_table_full());
                }
                st.grant(tx, &claim, LockMode::Exclusive, self.owner.stmt, false);
            }
            // Ranges and the claim are looked at in one critical section, so that none of them
            // comes in between.
            let ranged = (st.indexes.iter()).any(|((table, _), users)| {
                *table == table_id && users.ranges.iter().any(|&other| other != tx)
            });
            if ranged {
                st.release_one(tx, &claim, wake);
                return Ok(Attempt::Wait(Blocker::Ranges {
                    table: table_id,
                    needs: vec![Need::AnyRange],
                }));
            }
            st.claimed_tables.insert(table_id, tx);
        }
        Ok(Attempt::Done(
            (st.locks.iter())
                .filter(|(key, entry)| {
                    key.table_of_row() == Some(table_id)
                        && entry.holders.iter().any(|(holder, _)| holder != tx)
                })
                .map(|(key, _)| key.clone())
                .collect(),
        ))
    }
}

/// The canonical key of a new row.
#[derive(Clone, Debug)]
pub struct NewRow {
    pub key: Key,
    /// A table without a primary key: no one else can name the key, so it is only a touched entry.
    pub implicit: bool,
}

/// What the write of one row locks and changes. Entries are index prefix and canonical key.
#[derive(Clone, Debug, Default)]
pub struct RowWrite {
    pub table_id: u32,
    /// The canonical key that the row gets, of an inserted row or a new primary key.
    pub new_row: Option<NewRow>,
    /// The values that it gets in unique indexes, by index and prefix.
    pub unique: Vec<(u32, Key)>,
    /// The canonical key of the row that changes or goes away.
    pub old_row: Option<Key>,
    /// The entries that it adds, by index.
    pub added: Vec<(u32, Key)>,
    /// The entries that go away, by index.
    pub removed: Vec<(u32, Key)>,
    /// The indexes in which the key that the row gets is behind all others. Only `data_locks`
    /// shows it, for an insert that waits.
    pub last: Vec<LockIndex>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteStage {
    /// Only the new canonical key and the unique values, to look for duplicates before ranges
    /// are waited for.
    NewKeys,
    All,
}

/// What the writes of one row have added, so that it can be given back.
#[derive(Debug, Default)]
pub struct Taken {
    stmt: u32,
    table_id: u32,
    /// With the mode that was held before.
    keys: Vec<(LockKey, Option<LockMode>)>,
    touched: Vec<(LockIndex, Key)>,
}

impl Taken {
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.touched.is_empty()
    }
}

/// One of the keys that a write checks.
struct WriteKey {
    key: LockKey,
    /// Whether it is locked as a key. Entries are only touched.
    take: bool,
    /// Whether the row gets it: ranges are looked at apart for these, and an undo gives them up.
    new: bool,
}

impl RowWrite {
    fn keys(&self, stage: WriteStage) -> impl Iterator<Item = WriteKey> + '_ {
        let table_id = self.table_id;
        let entry = move |(index_id, key): &(u32, Key), new| WriteKey {
            key: LockKey::Entry {
                table_id,
                index_id: *index_id,
                key: key.clone(),
            },
            take: false,
            new,
        };
        let row = move |key: &Key, new| WriteKey {
            key: LockKey::PrimaryRow {
                table_id,
                key: key.clone(),
            },
            take: true,
            new,
        };
        let new_row = (self.new_row.iter())
            .filter(|row| !row.implicit)
            .map(move |new| row(&new.key, true));
        let unique = self.unique.iter().map(move |(index_id, key)| WriteKey {
            key: LockKey::UniqueKey {
                table_id,
                index_id: *index_id,
                key: key.clone(),
            },
            take: true,
            new: true,
        });
        let all = stage == WriteStage::All;
        let old = (self.old_row.iter().filter(move |_| all)).map(move |key| row(key, false));
        let removed = (self.removed.iter().filter(move |_| all)).map(move |e| entry(e, false));
        let added = (self.added.iter().filter(move |_| all)).map(move |e| entry(e, true));
        new_row.chain(unique).chain(old).chain(removed).chain(added)
    }

    /// The keys that the row gets in indexes, which no range of another may cover.
    fn inserts(&self) -> impl Iterator<Item = (LockIndex, &Key)> {
        let row = (self.new_row.iter()).map(|row| (LockIndex::Clustered, &row.key));
        row.chain((self.added.iter()).map(|(index, key)| (LockIndex::Secondary(*index), key)))
    }
}

pub(super) struct WriteRequest<'a> {
    owner: Owner,
    write: &'a RowWrite,
    stage: WriteStage,
    taken: &'a mut Taken,
    /// The key waited for, with what was held before.
    pub(super) pending: Option<(LockKey, Option<LockMode>)>,
}

impl<'a> WriteRequest<'a> {
    pub fn new(owner: Owner, write: &'a RowWrite, stage: WriteStage, taken: &'a mut Taken) -> Self {
        taken.stmt = owner.stmt;
        taken.table_id = write.table_id;
        Self {
            owner,
            write,
            stage,
            taken,
            pending: None,
        }
    }

    /// Whether `key` is as good as the write needs it.
    fn has(st: &State, tx: u64, key: &WriteKey) -> bool {
        // The lock of a new row and of each row that is written is always recorded, also under an
        // own range: whoever takes it next has to learn of the commit that gave it up.
        let mode = if key.take {
            st.held_mode(tx, &key.key)
        } else {
            st.covered(tx, &key.key)
        };
        mode == Some(LockMode::Exclusive)
    }
}

impl Request for WriteRequest<'_> {
    type Out = ();

    fn owner(&self) -> Owner {
        self.owner
    }

    fn attempt(
        &mut self,
        st: &mut State,
        max_locks: usize,
        wake: &mut Wake,
    ) -> Result<Attempt<()>, SqlError> {
        let (tx, table) = (self.owner.tx_id, self.write.table_id);
        let (write, stage) = (self.write, self.stage);
        // Whatever this has added is given up before it waits.
        let unnamed =
            stage == WriteStage::All && write.new_row.as_ref().is_some_and(|row| row.implicit);
        if st.claimed_by_other(tx, table)
            && (unnamed || write.keys(stage).any(|key| !Self::has(st, tx, &key)))
        {
            st.give_back(tx, self.taken, wake);
            return Ok(Attempt::Wait(Blocker::claim(table)));
        }
        for wanted in write.keys(stage) {
            if Self::has(st, tx, &wanted) {
                continue;
            }
            let upgrade = st.covered(tx, &wanted.key).is_some();
            // A new key is checked against ranges below, as an insert.
            if !st.is_blocked(tx, &wanted.key, LockMode::Exclusive, upgrade, !wanted.new) {
                continue;
            }
            st.give_back(tx, self.taken, wake);
            self.pending = Some((wanted.key.clone(), st.held_mode(tx, &wanted.key)));
            return Ok(Attempt::Wait(Blocker::Key {
                upgrade: st.covered(tx, &wanted.key).is_some(),
                key: wanted.key,
                mode: LockMode::Exclusive,
                by_write: wanted.new,
                ranges: !wanted.new,
            }));
        }
        if stage == WriteStage::All {
            let ranged = write.inserts().any(|(index, key)| {
                (st.range_owners(tx, table, index, |sets| sets.blocks_insert(key)))
                    .next()
                    .is_some()
            });
            if ranged {
                st.give_back(tx, self.taken, wake);
                let needs = (write.inserts())
                    .map(|(index, key)| {
                        Need::Insert(index, key.clone(), write.last.contains(&index))
                    })
                    .collect();
                return Ok(Attempt::Wait(Blocker::Ranges { table, needs }));
            }
        }

        // All of it is free: it is taken and recorded in this same critical section.
        let takes: Vec<WriteKey> = (write.keys(stage))
            .filter(|key| key.take && !Self::has(st, tx, key))
            .collect();
        let new_keys = (takes.iter())
            .filter(|key| st.held_mode(tx, &key.key).is_none())
            .count();
        if new_keys > 0 && st.counted_locks(tx).saturating_add(new_keys) > max_locks {
            st.give_back(tx, self.taken, wake);
            return Err(SqlError::lock_table_full());
        }
        for wanted in takes {
            // A row that a range or a touch has already is no other kind of lock.
            let covered = !wanted.new
                && st.held_mode(tx, &wanted.key).is_none()
                && st.covered(tx, &wanted.key).is_some();
            let prev = if covered {
                st.grant_covered(tx, &wanted.key, self.owner.stmt);
                None
            } else {
                st.grant(
                    tx,
                    &wanted.key,
                    LockMode::Exclusive,
                    self.owner.stmt,
                    wanted.new,
                )
            };
            self.taken.keys.push((wanted.key, prev));
        }
        // An undo takes back the upgrade of a key that the row gets.
        for wanted in write.keys(stage).filter(|key| key.take && key.new) {
            let upgraded = (self.taken.keys.iter())
                .any(|(key, prev)| *key == wanted.key && *prev == Some(LockMode::Shared));
            if upgraded {
                let conversions = &mut st.txs.entry(tx).or_default().conversions;
                if !conversions.iter().any(|c| c.key == wanted.key) {
                    conversions.push(Conversion {
                        stmt: self.owner.stmt,
                        key: wanted.key,
                        prev: LockMode::Shared,
                    });
                }
            }
        }
        if stage == WriteStage::All {
            let implicit = (write.new_row.iter())
                .filter(|row| row.implicit)
                .map(|row| (LockIndex::Clustered, &row.key));
            let entries = (write.removed.iter().chain(&write.added))
                .map(|(index, key)| (LockIndex::Secondary(*index), key));
            for (index, key) in implicit.chain(entries) {
                st.add_touched(tx, table, index, key.clone(), self.owner.stmt);
                self.taken.touched.push((index, key.clone()));
            }
        }
        Ok(Attempt::Done(()))
    }

    fn granted(&mut self) -> Option<()> {
        // The queue has given the key to this request, so it is one of the things to give back.
        if let Some((key, prev)) = self.pending.take()
            && !matches!(key, LockKey::NewKeys { .. })
        {
            self.taken.keys.push((key, prev));
        }
        None
    }
}

impl State {
    /// Gives up all that writes of one row have added.
    pub(super) fn give_back(&mut self, tx: u64, taken: &mut Taken, wake: &mut Wake) {
        let table = taken.table_id;
        for (index, key) in taken.touched.drain(..).rev() {
            self.forget_touched(tx, table, index, &key, wake);
        }
        for (key, prev) in taken.keys.drain(..).rev() {
            if let Some(locks) = self.txs.get_mut(&tx) {
                (locks.conversions).retain(|c| c.stmt != taken.stmt || c.key != key);
            }
            match prev {
                None => self.release_one(tx, &key, wake),
                Some(mode) => self.downgrade(tx, &key, mode, wake),
            }
        }
    }
}

impl RowLockManager {
    /// The locks of the write of one row, all or nothing: see [`RowWrite`]. Duplicates are the
    /// caller's to find, after [`WriteStage::NewKeys`] and again if `wait` says that this waited.
    /// Before he locks a duplicate that he has found, he gives back what was taken.
    /// What it has added before it waits or fails is given up, and `taken` lists what it holds.
    pub fn write_row(
        &self,
        owner: Owner,
        write: &RowWrite,
        stage: WriteStage,
        taken: &mut Taken,
        wait: &mut LockWait<'_>,
    ) -> Result<(), SqlError> {
        let mut request = WriteRequest::new(owner, write, stage, taken);
        let result = self.run(&mut request, wait);
        if result.is_err() {
            self.give_back(owner.tx_id, taken);
        }
        result
    }

    /// Gives up what the writes of a row have added, before a wait for something else.
    pub fn give_back(&self, tx_id: u64, taken: &mut Taken) {
        let mut wake = Vec::new();
        self.lock_state().give_back(tx_id, taken, &mut wake);
        super::wait::notify(wake);
    }
}
