//! Clients that follow the protocol of LOCKING.md on a tiny table, and a check of what the locks
//! promise them, whatever the rules of the manager are: no two have what conflicts on a row that
//! exists, nothing is written into what another has locked, and whoever takes a row that was
//! written learns of the commit.
//!
//! Each client is a thread, but only one runs at a time and the seed says which is next. A request
//! that has to wait is left in its queue and its client is passed over until it is let on, so a
//! seed gives the same steps each time.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use super::request::{ClaimRequest, PointRequest, WriteRequest};
use super::scan::ScanRun;
use super::testing::*;
use super::wait::{Request, Step, WaitOutcome, WaiterSlot};
use super::*;
use crate::error::SqlError;

const ROWS: u8 = 10;
const VALUES: u8 = 3;
const CLIENTS: usize = 5;
const TRANSACTIONS: usize = 24;

/// What a transaction has been promised until it ends.
#[derive(Clone, Debug)]
struct Promise {
    tx: u64,
    /// In the secondary index, else in the clustered one.
    secondary: bool,
    /// Where nobody else writes.
    lo: Cut,
    hi: Cut,
    mode: LockMode,
    /// The rows or entries that exist and that it has locked.
    keys: BTreeSet<Vec<u8>>,
}

/// An uncommitted change of a row, from one value to another.
#[derive(Clone, Debug)]
struct Change {
    tx: u64,
    stmt: u32,
    pk: u8,
    old: Option<u8>,
    new: Option<u8>,
}

impl Change {
    /// The keys that it writes, each with whether it is an entry.
    fn keys(&self) -> Vec<(bool, Vec<u8>)> {
        let mut keys = vec![(false, vec![self.pk])];
        if self.old != self.new {
            keys.extend(self.old.map(|v| (true, vec![v, self.pk])));
            keys.extend(self.new.map(|v| (true, vec![v, self.pk])));
        }
        keys
    }
}

/// The table as it is committed, with what runs.
#[derive(Default)]
struct World {
    rows: BTreeMap<u8, u8>,
    commits: u64,
    /// The commit that wrote a row last.
    written: BTreeMap<u8, u64>,
    changes: Vec<Change>,
    promises: Vec<Promise>,
    /// The first promise that was broken.
    broken: Option<String>,
    done: BTreeMap<&'static str, u64>,
}

impl World {
    fn broken(&mut self, what: String) {
        self.broken.get_or_insert(what);
    }

    fn count(&mut self, what: &'static str) {
        *self.done.entry(what).or_default() += 1;
    }

    /// The latest rows as `tx` sees them.
    fn view(&self, tx: u64) -> BTreeMap<u8, u8> {
        let mut rows = self.rows.clone();
        for change in self.changes.iter().filter(|c| c.tx == tx) {
            match change.new {
                Some(value) => rows.insert(change.pk, value),
                None => rows.remove(&change.pk),
            };
        }
        rows
    }

    fn promise(&mut self, promise: Promise) {
        for c in self.changes.iter().filter(|c| c.tx != promise.tx) {
            let inside = |(secondary, key): &(bool, Vec<u8>)| {
                *secondary == promise.secondary && Cut::holds_between(&promise.lo, &promise.hi, key)
            };
            if c.keys().iter().any(inside) {
                let what = format!("locked over a change of another: {promise:?} {c:?}");
                self.broken.get_or_insert(what);
            }
        }
        let others = (self.promises.iter()).filter(|o| {
            o.tx != promise.tx
                && o.secondary == promise.secondary
                && o.mode.conflicts_with(promise.mode)
        });
        for other in others {
            if !other.keys.is_disjoint(&promise.keys) {
                let what = format!("two holders: {promise:?} {other:?}");
                self.broken.get_or_insert(what);
            }
        }
        self.promises.push(promise);
    }

    /// `read` is the value that the writer saw.
    fn change(&mut self, change: Change, read: Option<u8>) {
        let latest = self.view(change.tx).get(&change.pk).copied();
        if latest != read {
            self.broken(format!("a lost update: {change:?}, the row is {latest:?}"));
        }
        if let Some(other) = (self.changes.iter()).find(|o| o.tx != change.tx && o.pk == change.pk)
        {
            let what = format!("two writers: {change:?} {other:?}");
            self.broken(what);
        }
        let inside = |p: &Promise| {
            p.tx != change.tx
                && (change.keys().iter()).any(|(secondary, key)| {
                    *secondary == p.secondary && Cut::holds_between(&p.lo, &p.hi, key)
                })
        };
        if let Some(promise) = self.promises.iter().find(|p| inside(p)) {
            let what = format!("written into what is locked: {change:?} {promise:?}");
            self.broken(what);
        }
        self.changes.push(change);
    }

    /// Ends `tx` and returns the number of its commit, or 0.
    fn end(&mut self, tx: u64, commit: bool) -> u64 {
        let mine: Vec<Change> = (self.changes.iter())
            .filter(|c| c.tx == tx)
            .cloned()
            .collect();
        self.changes.retain(|c| c.tx != tx);
        self.promises.retain(|p| p.tx != tx);
        if !commit || mine.is_empty() {
            return 0;
        }
        self.commits += 1;
        for change in mine {
            match change.new {
                Some(value) => self.rows.insert(change.pk, value),
                None => self.rows.remove(&change.pk),
            };
            self.written.insert(change.pk, self.commits);
        }
        self.commits
    }
}

/// Who runs, and what the others wait for.
struct Turns {
    now: usize,
    rng: Rng,
    asleep: Vec<Option<Arc<WaiterSlot>>>,
    ended: Vec<bool>,
    /// All that have not ended sleep, or one of them has panicked.
    stuck: bool,
}

struct Schedule<'a> {
    mgr: &'a RowLockManager,
    turns: Mutex<Turns>,
    wake: Vec<Condvar>,
}

impl Schedule<'_> {
    fn turns(&self) -> MutexGuard<'_, Turns> {
        self.turns.lock().unwrap_or_else(|held| held.into_inner())
    }

    fn draw(&self, turns: &mut Turns) {
        // Now and then a wait runs out of time.
        if turns.rng.one_in(200) {
            let asleep = turns.asleep.iter().flatten();
            let mut waiting = asleep.filter(|slot| super::testing::waiting(slot));
            if let Some(slot) = waiting.next() {
                give_up_waiting(self.mgr, slot);
            }
        }
        let ready: Vec<usize> = (0..CLIENTS)
            .filter(|&at| !turns.ended[at])
            .filter(|&at| turns.asleep[at].as_ref().is_none_or(|s| !waiting(s)))
            .collect();
        if ready.is_empty() {
            turns.stuck = turns.ended.iter().any(|ended| !ended);
            self.wake.iter().for_each(Condvar::notify_one);
            return;
        }
        turns.now = ready[turns.rng.below(ready.len())];
        self.wake[turns.now].notify_one();
    }

    fn wait_for_turn(&self, mut turns: MutexGuard<'_, Turns>, me: usize) {
        while turns.now != me && !turns.stuck {
            turns = self.wake[me]
                .wait(turns)
                .unwrap_or_else(|held| held.into_inner());
        }
        assert!(!turns.stuck, "a wait that nobody ends");
    }

    fn pass(&self, me: usize) {
        let mut turns = self.turns();
        self.draw(&mut turns);
        self.wait_for_turn(turns, me);
    }

    fn sleep(&self, me: usize, slot: &Arc<WaiterSlot>) {
        self.turns().asleep[me] = Some(Arc::clone(slot));
        self.pass(me);
        self.turns().asleep[me] = None;
    }
}

/// Passes the turn on when its client ends, also by a panic.
struct Leave<'a, 'b>(&'a Schedule<'b>, usize);

impl Drop for Leave<'_, '_> {
    fn drop(&mut self) {
        let mut turns = self.0.turns();
        turns.ended[self.1] = true;
        if std::thread::panicking() {
            turns.stuck = true;
            self.0.wake.iter().for_each(Condvar::notify_one);
        } else {
            self.0.draw(&mut turns);
        }
    }
}

struct Client<'a> {
    mgr: &'a RowLockManager,
    world: &'a Mutex<World>,
    schedule: &'a Schedule<'a>,
    at: usize,
    rng: Rng,
    owner: Owner,
    waited: bool,
}

type Res<T> = Result<T, SqlError>;

/// The keys of an index, in order.
fn index_of(rows: &BTreeMap<u8, u8>, secondary: bool) -> Vec<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = (rows.iter())
        .map(|(&pk, &v)| if secondary { vec![v, pk] } else { vec![pk] })
        .collect();
    keys.sort();
    keys
}

fn excluded(key: Option<&Vec<u8>>) -> Bound<Key> {
    key.map_or(Bound::Unbounded, |key| Bound::Excluded(Key::from(&key[..])))
}

/// The neighbours of `around`.
fn neighbours(keys: &[Vec<u8>], around: &[u8]) -> (Bound<Key>, Bound<Key>) {
    let below = keys.iter().rfind(|key| &key[..] < around);
    let above = keys.iter().find(|key| &key[..] > around);
    (excluded(below), excluded(above))
}

impl<'a> Client<'a> {
    fn world(&self) -> MutexGuard<'a, World> {
        self.world.lock().unwrap()
    }

    fn pause(&mut self) {
        if self.rng.one_in(3) {
            self.schedule.pass(self.at);
        }
    }

    /// A request to its end.
    fn run<R: Request>(&mut self, request: &mut R) -> Res<R::Out> {
        let mut step = start(self.mgr, request)?;
        loop {
            let slot = match step {
                Step::Done(out) => return Ok(out),
                Step::Sleep(slot) => slot,
            };
            self.waited = true;
            self.schedule.sleep(self.at, &slot);
            match slot.outcome() {
                WaitOutcome::Granted => step = resume(self.mgr, request)?,
                WaitOutcome::DeadlockVictim => return Err(SqlError::deadlock()),
                _ => return Err(SqlError::lock_wait_timeout()),
            }
        }
    }

    fn lock_row(&mut self, pk: u8, mode: LockMode) -> Res<AcquireResult> {
        let owner = self.owner;
        self.run(&mut PointRequest::new(owner, row(pk), mode, true))
    }

    fn write_row(&mut self, write: &RowWrite, stage: WriteStage, taken: &mut Taken) -> Res<()> {
        let owner = self.owner;
        let result = self.run(&mut WriteRequest::new(owner, write, stage, taken));
        if result.is_err() {
            self.mgr.give_back(owner.tx_id, taken);
        }
        result
    }

    /// A row that is locked may have been written by a commit that is not published.
    fn check_release(&self, world: &mut World, pk: u8) {
        let at = world.written.get(&pk).copied().unwrap_or(0);
        let told = self.mgr.released_by_commit(&row(pk));
        if told < at {
            world.broken(format!("row {pk} of commit {at} is released at {told}"));
        }
    }

    /// Promises one key, which exists or not.
    fn promise_key(&self, world: &mut World, secondary: bool, key: &[u8], mode: LockMode) {
        let at: Key = Key::from(key);
        let exists = index_of(&world.view(self.owner.tx_id), secondary)
            .iter()
            .any(|k| k == key);
        world.promise(Promise {
            tx: self.owner.tx_id,
            secondary,
            lo: Cut::before(&at),
            hi: Cut::after(&at),
            mode,
            keys: exists.then(|| key.to_vec()).into_iter().collect(),
        });
    }

    /// `SELECT ... WHERE pk = ? FOR ...`. Returns the value.
    fn point(&mut self, pk: u8, mode: LockMode) -> Res<Option<u8>> {
        let taken = self.lock_row(pk, mode)?;
        self.pause();
        let (value, gap) = {
            let mut w = self.world();
            self.check_release(&mut w, pk);
            let rows = w.view(self.owner.tx_id);
            self.promise_key(&mut w, false, &[pk], mode);
            let (from, to) = neighbours(&index_of(&rows, false), &[pk]);
            let gap = Gap {
                table_id: 1,
                index: LockIndex::Clustered,
                from,
                to,
                around: k(pk),
            };
            (rows.get(&pk).copied(), gap)
        };
        if value.is_none() {
            self.mgr
                .gap_lock(self.owner, Some(&gap), Some((&row(pk), taken)))?;
        }
        Ok(value)
    }

    /// An `UPDATE` or `DELETE` of one row.
    fn change(&mut self, pk: u8) -> Res<()> {
        let Some(old) = self.point(pk, LockMode::Exclusive)? else {
            return Ok(());
        };
        let new = (!self.rng.one_in(4)).then(|| self.rng.below(VALUES as usize) as u8);
        let mut write = RowWrite {
            table_id: 1,
            old_row: Some(k(pk)),
            ..RowWrite::default()
        };
        if new != Some(old) {
            write.removed = vec![(0, entry(old, pk))];
            write.added = new.map(|new| (0, entry(new, pk))).into_iter().collect();
        }
        self.write_row(&write, WriteStage::All, &mut Taken::default())?;
        let change = Change {
            tx: self.owner.tx_id,
            stmt: self.owner.stmt,
            pk,
            old: Some(old),
            new,
        };
        let mut w = self.world();
        w.count("change");
        w.change(change, Some(old));
        self.owner.rows_changed += 1;
        Ok(())
    }

    fn insert_row(&mut self, pk: u8) -> Res<()> {
        let value = self.rng.below(VALUES as usize) as u8;
        let tx = self.owner.tx_id;
        let write = insert(pk, &[value]);
        loop {
            let mut taken = Taken::default();
            self.write_row(&write, WriteStage::NewKeys, &mut taken)?;
            self.pause();
            let mut duplicate = self.world().view(tx).contains_key(&pk);
            if !duplicate {
                self.waited = false;
                self.write_row(&write, WriteStage::All, &mut taken)?;
                duplicate = self.waited && self.world().view(tx).contains_key(&pk);
            }
            if !duplicate {
                let change = Change {
                    tx,
                    stmt: self.owner.stmt,
                    pk,
                    old: None,
                    new: Some(value),
                };
                let mut w = self.world();
                w.count("insert");
                w.change(change, None);
                self.owner.rows_changed += 1;
                return Ok(());
            }
            self.mgr.give_back(tx, &mut taken);
            self.pause();
            self.lock_row(pk, LockMode::Shared)?;
            let mut w = self.world();
            self.check_release(&mut w, pk);
            if w.view(tx).contains_key(&pk) {
                w.count("duplicate");
                self.promise_key(&mut w, false, &[pk], LockMode::Shared);
                return Ok(());
            }
        }
    }

    /// A range of one of the indexes, read again until what it has read is locked.
    fn scan(&mut self) -> Res<()> {
        let secondary = self.rng.one_in(2);
        let mode = if self.rng.one_in(2) {
            LockMode::Shared
        } else {
            LockMode::Exclusive
        };
        let (lower, upper) = if secondary {
            let value = self.rng.below(VALUES as usize) as u8;
            (Bound::Included(k(value)), Bound::Excluded(k(value + 1)))
        } else if self.rng.one_in(5) {
            (Bound::Unbounded, Bound::Unbounded)
        } else {
            let lo = self.rng.below(ROWS as usize) as u8;
            let hi = lo + self.rng.below(5) as u8;
            (Bound::Included(k(lo)), Bound::Included(k(hi)))
        };
        let (lo, hi) = (Cut::lower(&lower), Cut::upper(&upper));
        let reverse = self.rng.one_in(4);
        let gaps = !self.rng.one_in(5);
        let skip = gaps && self.rng.one_in(6);
        let with_rows = secondary && !self.rng.one_in(4);
        let unknown = gaps && !skip && !with_rows && self.rng.one_in(6);
        let with_next = secondary && gaps && self.rng.one_in(3);
        let tx = self.owner.tx_id;
        // What was read before the last request.
        let mut asked: Option<BTreeSet<Vec<u8>>> = None;
        for _ in 0..200 {
            let (seen, keys, from, to) = {
                let w = self.world();
                let all = index_of(&w.view(tx), secondary);
                let inside = all.iter().filter(|key| Cut::holds_between(&lo, &hi, key));
                let keys: Vec<Vec<u8>> = inside.cloned().collect();
                let from = excluded(all.iter().rfind(|key| !lo.is_before(key)));
                let to = excluded(all.iter().find(|key| hi.is_before(key)));
                (w.commits, keys, from, to)
            };
            if asked.is_some_and(|asked| keys.iter().all(|key| asked.contains(key))) {
                self.accept(secondary, (lo, hi), mode, keys, with_rows);
                return Ok(());
            }
            // What was read gets old: others run for a while.
            if self.rng.one_in(3) {
                for _ in 0..self.rng.below(20) {
                    self.schedule.pass(self.at);
                }
            }
            let mut list = keys.clone();
            if reverse {
                list.reverse();
            }
            let next = match if reverse { &from } else { &to } {
                Bound::Excluded(next) if with_next => Some(next.clone()),
                _ => None,
            };
            let rows = list.iter().map(|key| k(key[key.len() - 1])).collect();
            let scan = Scan {
                index: if secondary {
                    SECONDARY
                } else {
                    LockIndex::Clustered
                },
                mode,
                lower: lower.clone(),
                upper: upper.clone(),
                gap_from: from,
                gap_to: to,
                next,
                next_row: None,
                gaps,
                keys: (!unknown).then(|| list.iter().map(|key| Key::from(&key[..])).collect()),
                rows: (with_rows && !unknown).then_some(rows),
                reverse,
                on_conflict: if skip {
                    OnConflict::Skip
                } else {
                    OnConflict::Wait
                },
            };
            let owner = self.owner;
            let scanned = self.run(&mut ScanRun::new(owner, scan.request()))?;
            if scanned.end != ScanEnd::Complete {
                asked = None;
                continue;
            }
            if skip || !gaps {
                // Only the rows are locked, or only they are promised.
                let mut w = self.world();
                w.count(if skip { "skip locked" } else { "without gaps" });
                if skip && w.commits != seen {
                    return Ok(());
                }
                let now = index_of(&w.view(tx), secondary);
                for (at, key) in list.iter().enumerate() {
                    if !scanned.skipped.contains(&at) && now.contains(key) {
                        self.promise_key(&mut w, secondary, key, mode);
                    }
                }
                return Ok(());
            }
            if self.world().commits == seen {
                self.accept(secondary, (lo, hi), mode, keys, with_rows);
                return Ok(());
            }
            asked = Some(keys.into_iter().collect());
        }
        self.world().broken("a scan that never ends".into());
        Ok(())
    }

    /// The scan is done: `keys` is what there is in the range.
    fn accept(
        &mut self,
        secondary: bool,
        (lo, hi): (Cut, Cut),
        mode: LockMode,
        keys: Vec<Vec<u8>>,
        with_rows: bool,
    ) {
        let tx = self.owner.tx_id;
        self.pause();
        let mut w = self.world();
        w.count("scan");
        let now: Vec<Vec<u8>> = (index_of(&w.view(tx), secondary).into_iter())
            .filter(|key| Cut::holds_between(&lo, &hi, key))
            .collect();
        if now != keys {
            w.broken(format!("rows changed under a lock: {tx} {now:?} {keys:?}"));
        }
        for key in &keys {
            if with_rows || !secondary {
                self.check_release(&mut w, key[key.len() - 1]);
            }
            if with_rows {
                self.promise_key(&mut w, false, &key[1..], mode);
            }
        }
        w.promise(Promise {
            tx,
            secondary,
            lo,
            hi,
            mode,
            keys: keys.into_iter().collect(),
        });
    }

    /// `ROLLBACK TO SAVEPOINT`, up to two statements back.
    fn undo(&mut self) {
        let back = self.rng.below(3) as u32;
        let from = self.owner.stmt.saturating_sub(back).max(1);
        let tx = self.owner.tx_id;
        let gaps: Vec<Gap> = {
            let mut w = self.world();
            w.count("undo");
            let gone: Vec<Change> = (w.changes.iter())
                .filter(|c| c.tx == tx && c.stmt >= from)
                .cloned()
                .collect();
            w.changes.retain(|c| !(c.tx == tx && c.stmt >= from));
            let rows = w.view(tx);
            let mut gaps = Vec::new();
            for change in gone {
                for (secondary, key) in change.keys() {
                    let all = index_of(&rows, secondary);
                    if all.contains(&key) {
                        continue;
                    }
                    let (from, to) = neighbours(&all, &key);
                    gaps.push(Gap {
                        table_id: 1,
                        index: if secondary {
                            SECONDARY
                        } else {
                            LockIndex::Clustered
                        },
                        from,
                        to,
                        around: Key::from(&key[..]),
                    });
                }
            }
            gaps
        };
        self.pause();
        self.mgr.undo_statement(tx, from, &gaps);
    }

    /// A bulk load: it claims the table and inserts what nobody else has locked.
    fn load(&mut self) -> Res<()> {
        let tx = self.owner.tx_id;
        let owner = self.owner;
        let held: BTreeSet<LockKey> = (self.run(&mut ClaimRequest { owner, table_id: 1 })?)
            .into_iter()
            .collect();
        self.pause();
        let chosen = self.rng.below(1 << ROWS);
        let mut w = self.world();
        w.count("load");
        for pk in 0..ROWS {
            if chosen >> pk & 1 == 0 || w.view(tx).contains_key(&pk) || held.contains(&row(pk)) {
                continue;
            }
            let change = Change {
                tx,
                stmt: self.owner.stmt,
                pk,
                old: None,
                new: Some(pk % VALUES),
            };
            w.change(change, None);
        }
        Ok(())
    }

    fn transaction(&mut self) -> Res<()> {
        for _ in 0..=self.rng.below(5) {
            self.owner.stmt += 1;
            let pk = self.rng.below(ROWS as usize) as u8;
            match self.rng.below(20) {
                0..4 => {
                    let mode = if self.rng.one_in(2) {
                        LockMode::Shared
                    } else {
                        LockMode::Exclusive
                    };
                    self.point(pk, mode)?;
                }
                4..8 => self.change(pk)?,
                8..12 => self.insert_row(pk)?,
                12..18 => self.scan()?,
                18 => self.undo(),
                _ => {
                    if self.rng.one_in(3) {
                        return self.load();
                    }
                }
            }
            self.pause();
        }
        Ok(())
    }

    fn work(mut self) {
        let _leave = Leave(self.schedule, self.at);
        self.schedule.wait_for_turn(self.schedule.turns(), self.at);
        for _ in 0..TRANSACTIONS {
            self.owner = Owner::from(self.mgr.alloc_tx_id());
            let result = self.transaction();
            let commit = match result {
                Ok(()) => !self.rng.one_in(3),
                Err(error) => {
                    let what = if error.errno == 1213 { "1213" } else { "1205" };
                    self.world().count(what);
                    false
                }
            };
            let tx = self.owner.tx_id;
            let seq = {
                let mut w = self.world();
                w.count(if commit { "commit" } else { "rollback" });
                w.end(tx, commit)
            };
            self.mgr.release_all_after_commit(tx, seq);
            self.pause();
        }
    }
}

/// What one schedule comes to.
fn run_seed(seed: u64) -> BTreeMap<&'static str, u64> {
    let mgr = RowLockManager::new();
    let world = Mutex::new(World::default());
    let schedule = Schedule {
        mgr: &mgr,
        turns: Mutex::new(Turns {
            now: 0,
            rng: Rng::new(seed),
            asleep: vec![None; CLIENTS],
            ended: vec![false; CLIENTS],
            stuck: false,
        }),
        wake: (0..CLIENTS).map(|_| Condvar::new()).collect(),
    };
    std::thread::scope(|scope| {
        for at in 0..CLIENTS {
            let client = Client {
                mgr: &mgr,
                world: &world,
                schedule: &schedule,
                at,
                rng: Rng::new(seed * CLIENTS as u64 + at as u64 + 1),
                owner: Owner::default(),
                waited: false,
            };
            scope.spawn(move || client.work());
        }
    });
    let world = world.into_inner().unwrap();
    assert!(world.broken.is_none(), "seed {seed}: {:?}", world.broken);
    assert_empty(&mgr);
    world.done
}

#[test]
fn what_the_locks_promise_holds() {
    let started = std::time::Instant::now();
    let seeds: u64 = std::env::var("LOCK_PROMISE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let mut done: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in 1..=seeds {
        for (what, times) in run_seed(seed) {
            *done.entry(what).or_default() += times;
        }
    }
    println!("{done:?} in {:?}", started.elapsed());
    for what in [
        "change",
        "insert",
        "duplicate",
        "scan",
        "skip locked",
        "without gaps",
        "undo",
        "load",
        "1213",
        "1205",
    ] {
        assert!(done.get(what).is_some_and(|&times| times > 10), "{what}");
    }
}
