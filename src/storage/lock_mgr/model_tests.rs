//! The lock manager next to a model of it that is as simple as it can be: lists, no indexes, and
//! the few keys of a tiny table. Both take the same random steps, and after each one they must have
//! granted the same, make the same wait for the same, and have the same left. No waiter may be left
//! with nothing in its way, and no circle may stay.
//!
//! All is one thread: a request that has to wait is left in its queue, so a seed gives the same
//! steps each time.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

use super::request::{ClaimRequest, PointRequest, WriteRequest};
use super::scan::ScanRun;
use super::state::Space;
use super::testing::*;
use super::wait::{Step, WaitOn, WaitOutcome, WaiterSlot, notify};
use super::*;
use crate::error::SqlError;

const TABLE: u32 = 1;
const ROWS: u8 = 4;
const VALUES: u8 = 2;
const SHARED: u8 = 1;
const EXCLUSIVE: u8 = 2;
const CLAIM_WEIGHT: u64 = 1 << 32;

type Tx = u64;
/// A set of places of one index: `2i + 1` is its `i`th key, `2i` the gap before it.
type Mask = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MKey {
    Row(u8),
    /// A value and the primary key.
    Entry(u8, u8),
    Unique(u8),
    Claim,
}

/// The two indexes with ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Idx {
    Rows,
    Entries,
}

impl Idx {
    fn index(self) -> LockIndex {
        match self {
            Self::Rows => LockIndex::Clustered,
            Self::Entries => SECONDARY,
        }
    }

    fn len(self) -> usize {
        match self {
            Self::Rows => ROWS as usize,
            Self::Entries => (VALUES * ROWS) as usize,
        }
    }

    fn key(self, at: usize) -> MKey {
        match self {
            Self::Rows => MKey::Row(at as u8),
            Self::Entries => MKey::Entry(at as u8 / ROWS, at as u8 % ROWS),
        }
    }

    fn bytes(self, at: usize) -> Key {
        match self.key(at) {
            MKey::Row(pk) => k(pk),
            MKey::Entry(value, pk) => entry(value, pk),
            _ => unreachable!(),
        }
    }

    /// A key at a place: what a look at the real ranges asks about.
    fn probe(self, place: usize) -> Key {
        if place % 2 == 1 {
            self.bytes(place / 2)
        } else if place == 0 {
            Key::from([])
        } else {
            let mut before = self.bytes(place / 2 - 1).to_vec();
            before.push(0);
            Key::from(before)
        }
    }

    fn end(self) -> usize {
        2 * self.len() + 1
    }
}

impl MKey {
    fn lock_key(self) -> LockKey {
        match self {
            Self::Row(pk) => row(pk),
            Self::Entry(value, pk) => entry_key(value, pk),
            Self::Unique(value) => LockKey::UniqueKey {
                table_id: TABLE,
                index_id: 1,
                key: k(value),
            },
            Self::Claim => LockKey::NewKeys { table_id: TABLE },
        }
    }

    fn of(key: &LockKey) -> Self {
        match key {
            LockKey::PrimaryRow { key, .. } => Self::Row(key[0]),
            LockKey::Entry { key, .. } => Self::Entry(key[0], key[1]),
            LockKey::UniqueKey { key, .. } => Self::Unique(key[0]),
            LockKey::NewKeys { .. } => Self::Claim,
            LockKey::Table { .. } => unreachable!(),
        }
    }

    fn place(self) -> Option<(Idx, usize)> {
        match self {
            Self::Row(pk) => Some((Idx::Rows, pk as usize)),
            Self::Entry(value, pk) => Some((Idx::Entries, (value * ROWS + pk) as usize)),
            _ => None,
        }
    }

    /// The namespace in which the manager counts the modes.
    fn group(self) -> u8 {
        match self {
            Self::Row(_) => 0,
            Self::Entry(..) => 1,
            Self::Unique(_) => 2,
            Self::Claim => 3,
        }
    }
}

fn bit(mode: LockMode) -> u8 {
    if mode == LockMode::Shared {
        SHARED
    } else {
        EXCLUSIVE
    }
}

fn conflicts(a: LockMode, b: LockMode) -> bool {
    a == LockMode::Exclusive || b == LockMode::Exclusive
}

fn union(a: LockMode, b: LockMode) -> LockMode {
    if a == b { a } else { LockMode::Exclusive }
}

fn span(lo: usize, hi: usize) -> Mask {
    if lo >= hi { 0 } else { (1 << hi) - (1 << lo) }
}

#[derive(Clone, Copy, Debug)]
struct Hold {
    tx: Tx,
    key: MKey,
    mode: LockMode,
    stmt: u32,
    by_write: bool,
}

#[derive(Clone, Copy, Debug)]
struct Waiter {
    tx: Tx,
    key: MKey,
    mode: LockMode,
    upgrade: bool,
    stmt: u32,
    by_write: bool,
    ranges: bool,
    rows: u64,
}

#[derive(Clone, Debug)]
enum MNeed {
    Insert(Idx, usize),
    Overlap(Idx, Mask, LockMode),
    AnyRange,
}

#[derive(Clone, Debug)]
struct Parked {
    needs: Vec<MNeed>,
    rows: u64,
}

#[derive(Clone, Copy, Debug)]
struct Touch {
    tx: Tx,
    key: MKey,
    stmt: u32,
    count: u32,
    /// Set if an `X` lock was made from it, with the mode held before.
    made: Option<Option<LockMode>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Ranges {
    gap: Mask,
    gap_shared: Mask,
    shared: Mask,
    exclusive: Mask,
}

impl Ranges {
    fn all(self) -> Mask {
        self.gap | self.gap_shared | self.shared | self.exclusive
    }

    fn gaps_mut(&mut self, mode: LockMode) -> &mut Mask {
        if mode == LockMode::Shared {
            &mut self.gap_shared
        } else {
            &mut self.gap
        }
    }

    /// How many intervals, and how many kinds of them.
    fn count(self) -> (usize, u64) {
        let sets = [self.gap, self.gap_shared, self.shared, self.exclusive];
        let intervals = sets.iter().map(|m| (m & !(m << 1)).count_ones() as usize);
        (
            intervals.sum(),
            sets.iter().filter(|m| **m != 0).count() as u64,
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct Convert {
    tx: Tx,
    stmt: u32,
    key: MKey,
    prev: LockMode,
}

enum MBlocker {
    Key {
        key: MKey,
        mode: LockMode,
        upgrade: bool,
        by_write: bool,
        ranges: bool,
    },
    Park(Vec<MNeed>),
}

fn wait_for_claim() -> MBlocker {
    MBlocker::Key {
        key: MKey::Claim,
        mode: LockMode::Shared,
        upgrade: false,
        by_write: false,
        ranges: true,
    }
}

#[derive(Clone, Debug, Default)]
struct Model {
    holds: Vec<Hold>,
    /// All queues in one list; the waiters of one key are in the order of its queue.
    queue: Vec<Waiter>,
    parked: BTreeMap<Tx, Parked>,
    touched: Vec<Touch>,
    ranges: BTreeMap<(Tx, Idx), Ranges>,
    converts: Vec<Convert>,
    /// Modes in which a transaction has locked in a namespace.
    modes: BTreeMap<(Tx, u8), u8>,
    claimed: Option<Tx>,
    granted: BTreeSet<Tx>,
}

impl Model {
    fn held(&self, tx: Tx, key: MKey) -> Option<LockMode> {
        (self.holds.iter())
            .find(|h| h.tx == tx && h.key == key)
            .map(|h| h.mode)
    }

    fn masks(&self, tx: Tx, idx: Idx) -> Ranges {
        self.ranges.get(&(tx, idx)).copied().unwrap_or_default()
    }

    fn touches(&self, tx: Tx, key: MKey) -> bool {
        self.touched.iter().any(|t| t.tx == tx && t.key == key)
    }

    fn covered(&self, tx: Tx, key: MKey) -> Option<LockMode> {
        let mut mode = self.held(tx, key);
        let mut add = |more| mode = Some(mode.map_or(more, |mode| union(mode, more)));
        if self.touches(tx, key) {
            add(LockMode::Exclusive);
        }
        if let Some((idx, at)) = key.place() {
            let masks = self.masks(tx, idx);
            if masks.exclusive & (1 << (2 * at + 1)) != 0 {
                add(LockMode::Exclusive);
            } else if masks.shared & (1 << (2 * at + 1)) != 0 {
                add(LockMode::Shared);
            }
        }
        mode
    }

    fn has_any(&self, tx: Tx) -> bool {
        self.holds.iter().any(|h| h.tx == tx)
            || self.touched.iter().any(|t| t.tx == tx)
            || self.ranges.keys().any(|(t, _)| *t == tx)
            || self.converts.iter().any(|c| c.tx == tx)
    }

    fn forget_if_empty(&mut self, tx: Tx) {
        if !self.has_any(tx) {
            self.modes.retain(|(t, _), _| *t != tx);
        }
    }

    fn weight(&self, tx: Tx) -> u64 {
        let rows = (self.queue.iter().find(|w| w.tx == tx))
            .map(|w| w.rows)
            .or_else(|| self.parked.get(&tx).map(|p| p.rows))
            .unwrap_or_default();
        rows + self.kinds(tx)
    }

    fn kinds(&self, tx: Tx) -> u64 {
        let keys: u64 = (self.modes.iter())
            .filter(|((t, group), _)| *t == tx && *group != MKey::Claim.group())
            .map(|(_, modes)| u64::from(modes.count_ones()))
            .sum();
        let claim = if self.held(tx, MKey::Claim).is_some() {
            CLAIM_WEIGHT
        } else {
            0
        };
        let ranges: u64 = (self.ranges.iter())
            .filter(|((t, _), _)| *t == tx)
            .map(|(_, masks)| masks.count().1)
            .sum();
        keys + claim + ranges
    }

    fn locks(&self, tx: Tx) -> usize {
        let keys = self.holds.iter().filter(|h| h.tx == tx).count();
        let ranges: usize = (self.ranges.iter())
            .filter(|((t, _), _)| *t == tx)
            .map(|(_, masks)| masks.count().0)
            .sum();
        keys + ranges
    }

    /// Who is in the way of `key` for `tx`; `ahead` are the waiters before it.
    fn in_the_way(
        &self,
        tx: Tx,
        key: MKey,
        mode: LockMode,
        ahead: &[Waiter],
        ranges: bool,
    ) -> BTreeSet<Tx> {
        let mut out = BTreeSet::new();
        let holders = self.holds.iter().filter(|h| h.key == key);
        out.extend(holders.filter(|h| conflicts(mode, h.mode)).map(|h| h.tx));
        out.extend(self.touched.iter().filter(|t| t.key == key).map(|t| t.tx));
        if let Some((idx, at)) = key.place()
            && ranges
        {
            for (&(other, _), masks) in self.ranges.iter().filter(|((_, i), _)| *i == idx) {
                let mut covers = masks.exclusive;
                if mode != LockMode::Shared {
                    covers |= masks.shared;
                }
                if covers & (1 << (2 * at + 1)) != 0 {
                    out.insert(other);
                }
            }
        }
        out.extend(
            ahead
                .iter()
                .filter(|w| conflicts(mode, w.mode))
                .map(|w| w.tx),
        );
        out.remove(&tx);
        out
    }

    fn queue_of(&self, key: MKey) -> Vec<Waiter> {
        self.queue
            .iter()
            .filter(|w| w.key == key)
            .copied()
            .collect()
    }

    fn is_blocked(&self, tx: Tx, key: MKey, mode: LockMode, upgrade: bool, ranges: bool) -> bool {
        let ahead = if upgrade {
            Vec::new()
        } else {
            self.queue_of(key)
        };
        !self.in_the_way(tx, key, mode, &ahead, ranges).is_empty()
    }

    fn would_wait(&self, tx: Tx, key: MKey, mode: LockMode) -> bool {
        match self.covered(tx, key) {
            Some(held) if union(held, mode) == held => false,
            held => {
                let mode = held.map_or(mode, |held| union(held, mode));
                self.is_blocked(tx, key, mode, held.is_some(), true)
            }
        }
    }

    fn blockers(&self, tx: Tx) -> BTreeSet<Tx> {
        if let Some(waiter) = self.queue.iter().find(|w| w.tx == tx) {
            let mut ahead = self.queue_of(waiter.key);
            ahead.truncate(ahead.iter().position(|w| w.tx == tx).unwrap());
            if waiter.upgrade {
                ahead.clear();
            }
            return self.in_the_way(tx, waiter.key, waiter.mode, &ahead, waiter.ranges);
        }
        let mut out = BTreeSet::new();
        for need in self
            .parked
            .get(&tx)
            .map(|p| &p.needs[..])
            .unwrap_or_default()
        {
            for (&(other, idx), masks) in &self.ranges {
                let in_the_way = match *need {
                    MNeed::Insert(i, at) => i == idx && masks.all() & (1 << (2 * at + 1)) != 0,
                    MNeed::Overlap(i, rest, mode) => {
                        let mut covers = masks.exclusive;
                        if mode != LockMode::Shared {
                            covers |= masks.shared;
                        }
                        i == idx && covers & rest != 0
                    }
                    MNeed::AnyRange => true,
                };
                if in_the_way && other != tx {
                    out.insert(other);
                }
            }
        }
        out
    }

    fn waiting(&self) -> BTreeSet<Tx> {
        let queued = self.queue.iter().map(|w| w.tx);
        queued.chain(self.parked.keys().copied()).collect()
    }

    fn claimed_by_other(&self, tx: Tx) -> bool {
        self.claimed.is_some_and(|holder| holder != tx)
    }

    fn grant(&mut self, tx: Tx, key: MKey, mode: LockMode, stmt: u32, by_write: bool) {
        match self.holds.iter_mut().find(|h| h.tx == tx && h.key == key) {
            Some(hold) => hold.mode = mode,
            None => self.holds.push(Hold {
                tx,
                key,
                mode,
                stmt,
                by_write,
            }),
        }
        if !by_write {
            *self.modes.entry((tx, key.group())).or_default() |= bit(mode);
        }
    }

    fn grant_key(&mut self, key: MKey) {
        let mut at = 0;
        loop {
            let queue = self.queue_of(key);
            let Some(waiter) = queue.get(at).copied() else {
                return;
            };
            let ahead = if waiter.upgrade {
                &[][..]
            } else {
                &queue[..at]
            };
            let blocked =
                !(self.in_the_way(waiter.tx, key, waiter.mode, ahead, waiter.ranges)).is_empty();
            if blocked {
                at += 1;
                continue;
            }
            self.queue.retain(|w| w.tx != waiter.tx);
            // Who waits for a claim to go takes nothing.
            if !(key == MKey::Claim && waiter.mode == LockMode::Shared) {
                self.grant(waiter.tx, key, waiter.mode, waiter.stmt, waiter.by_write);
            }
            self.granted.insert(waiter.tx);
        }
    }

    fn remove_waiter(&mut self, tx: Tx) {
        self.parked.remove(&tx);
        if let Some(waiter) = self.queue.iter().find(|w| w.tx == tx).copied() {
            self.queue.retain(|w| w.tx != tx);
            self.grant_key(waiter.key);
        }
    }

    fn release_one(&mut self, tx: Tx, key: MKey) {
        if self.held(tx, key).is_none() {
            return;
        }
        self.holds.retain(|h| !(h.tx == tx && h.key == key));
        self.converts.retain(|c| !(c.tx == tx && c.key == key));
        self.grant_key(key);
        self.forget_if_empty(tx);
    }

    fn downgrade(&mut self, tx: Tx, key: MKey, mode: LockMode) {
        if let Some(hold) = self.holds.iter_mut().find(|h| h.tx == tx && h.key == key) {
            hold.mode = mode;
            self.grant_key(key);
        }
    }

    fn add_touched(&mut self, tx: Tx, key: MKey, stmt: u32) {
        match self.touched.iter_mut().find(|t| t.tx == tx && t.key == key) {
            Some(touch) => touch.count += 1,
            None => self.touched.push(Touch {
                tx,
                key,
                stmt,
                count: 1,
                made: None,
            }),
        }
    }

    fn forget_touched(&mut self, tx: Tx, key: MKey) {
        let Some(at) = (self.touched.iter()).position(|t| t.tx == tx && t.key == key) else {
            return;
        };
        self.touched[at].count -= 1;
        if self.touched[at].count > 0 {
            return;
        }
        let touch = self.touched.remove(at);
        match touch.made {
            None => {}
            Some(None) => self.release_one(tx, key),
            Some(Some(mode)) => {
                (self.converts).retain(|c| !(c.tx == tx && c.stmt == touch.stmt && c.key == key));
                self.downgrade(tx, key, mode);
            }
        }
        self.forget_if_empty(tx);
        self.grant_key(key);
    }

    /// Whether ranges of others keep `tx` from a lock of `mode` on `key`.
    fn range_blocks(&self, tx: Tx, key: MKey, mode: LockMode) -> bool {
        key.place().is_some_and(|(idx, at)| {
            (self.ranges.iter()).any(|(&(other, i), masks)| {
                let mut covers = masks.exclusive;
                if mode != LockMode::Shared {
                    covers |= masks.shared;
                }
                other != tx && i == idx && covers & (1 << (2 * at + 1)) != 0
            })
        })
    }

    /// What is held already, so that a request for it takes nothing.
    fn has_enough(&self, tx: Tx, key: MKey, mode: LockMode) -> bool {
        (self.covered(tx, key)).is_some_and(|have| union(have, mode) == have)
            && !self.range_blocks(tx, key, mode)
    }

    fn release_all(&mut self, tx: Tx) {
        self.remove_waiter(tx);
        self.granted.remove(&tx);
        if self.claimed == Some(tx) {
            self.claimed = None;
        }
        self.ranges.retain(|(t, _), _| *t != tx);
        self.touched.retain(|t| t.tx != tx);
        self.converts.retain(|c| c.tx != tx);
        self.modes.retain(|(t, _), _| *t != tx);
        let keys: Vec<MKey> = (self.holds.iter().filter(|h| h.tx == tx))
            .map(|h| h.key)
            .collect();
        self.holds.retain(|h| h.tx != tx);
        let queued: BTreeSet<MKey> = self.queue.iter().map(|w| w.key).collect();
        for key in keys.into_iter().chain(queued) {
            self.grant_key(key);
        }
        let free: Vec<Tx> = (self.parked.keys().copied())
            .filter(|&tx| self.blockers(tx).is_empty())
            .collect();
        for tx in free {
            self.parked.remove(&tx);
            self.granted.insert(tx);
        }
    }

    fn make_explicit(&mut self, tx: Tx, key: MKey) {
        let Some(owner) = (self.touched.iter())
            .find(|t| t.key == key && t.tx != tx)
            .map(|t| t.tx)
        else {
            return;
        };
        let prev = self.held(owner, key);
        if prev == Some(LockMode::Exclusive) {
            return;
        }
        let touch = (self.touched.iter_mut())
            .find(|t| t.tx == owner && t.key == key)
            .unwrap();
        touch.made = Some(prev);
        let stmt = touch.stmt;
        self.grant(owner, key, LockMode::Exclusive, stmt, true);
        *self.modes.entry((owner, key.group())).or_default() |= EXCLUSIVE;
        if let Some(prev) = prev {
            self.converts.push(Convert {
                tx: owner,
                stmt,
                key,
                prev,
            });
        }
    }

    /// Puts a request into its queue. The circles are for the caller.
    fn enqueue(&mut self, tx: Tx, stmt: u32, rows: u64, blocker: MBlocker) {
        match blocker {
            MBlocker::Key {
                key,
                mode,
                upgrade,
                by_write,
                ranges,
            } => {
                self.make_explicit(tx, key);
                let holders: Vec<Hold> = (self.holds.iter())
                    .filter(|h| h.key == key && h.tx != tx && conflicts(mode, h.mode))
                    .copied()
                    .collect();
                for h in holders {
                    *self.modes.entry((h.tx, key.group())).or_default() |= bit(h.mode);
                }
                let waiter = Waiter {
                    tx,
                    key,
                    mode,
                    upgrade,
                    stmt,
                    by_write,
                    ranges,
                    rows,
                };
                let at = (self.queue.iter())
                    .position(|w| upgrade && w.key == key && !w.upgrade)
                    .unwrap_or(self.queue.len());
                self.queue.insert(at, waiter);
            }
            MBlocker::Park(needs) => {
                self.parked.insert(tx, Parked { needs, rows });
            }
        }
    }

    /// Whether `victim` is the right one of some circle through `tx`.
    fn may_be_victim(&self, tx: Tx, victim: Tx, path: &mut Vec<Tx>) -> bool {
        for next in self.blockers(*path.last().unwrap()) {
            if next == tx {
                // `tx` on a tie, else the one next to it among those that wait for it.
                let mut chosen = tx;
                let mut lightest = u64::MAX;
                for &other in path[1..].iter().chain(&path[..1]) {
                    if self.weight(other) <= lightest {
                        (chosen, lightest) = (other, self.weight(other));
                    }
                }
                if chosen == victim {
                    return true;
                }
            } else if !path.contains(&next) {
                path.push(next);
                let found = self.may_be_victim(tx, victim, path);
                path.pop();
                if found {
                    return true;
                }
            }
        }
        false
    }

    /// What is left after `tx` has closed circles and `victims` were taken out of their waits, and
    /// `tx` itself if it has `failed`: in some order each must be the right one of a circle, and no
    /// circle through `tx` may be left.
    fn without(&self, tx: Tx, victims: &[Tx], failed: bool) -> Option<Self> {
        if victims.is_empty() {
            if failed {
                if !self.may_be_victim(tx, tx, &mut vec![tx]) {
                    return None;
                }
                let mut model = self.clone();
                model.remove_waiter(tx);
                return Some(model);
            }
            return Some(self.clone());
        }
        (0..victims.len()).find_map(|at| {
            let gone = victims[at];
            if !self.may_be_victim(tx, gone, &mut vec![tx]) {
                return None;
            }
            let mut model = self.clone();
            model.remove_waiter(gone);
            let mut rest = victims.to_vec();
            rest.remove(at);
            model.without(tx, &rest, failed)
        })
    }

    fn has_circle(&self) -> bool {
        // Takes away whoever waits for nobody that waits, until none is left to take.
        let mut left = self.waiting();
        loop {
            let done: Vec<Tx> = (left.iter().copied())
                .filter(|&tx| self.blockers(tx).iter().all(|b| !left.contains(b)))
                .collect();
            if done.is_empty() {
                return !left.is_empty();
            }
            for tx in done {
                left.remove(&tx);
            }
        }
    }
}

// The requests.

#[derive(Clone, Debug)]
struct MScan {
    idx: Idx,
    mode: LockMode,
    /// The predicate, the gap around it, as places.
    lo: usize,
    hi: usize,
    gap_lo: usize,
    gap_hi: usize,
    next: Option<usize>,
    /// Whether the row of `next` is locked too.
    next_row: bool,
    gaps: bool,
    keys: Option<Vec<usize>>,
    rows: bool,
    reverse: bool,
    on_conflict: OnConflict,
}

struct MConflict {
    at: usize,
    what: Option<MKey>,
    row: bool,
    before: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MScanned {
    end: MEnd,
    locked: usize,
    skipped: Vec<usize>,
    taken: Vec<(MKey, AcquireResult)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MEnd {
    Complete,
    Waited(MKey),
    Blocked(Option<MKey>),
}

fn row_of(key: MKey) -> MKey {
    match key {
        MKey::Entry(_, pk) => MKey::Row(pk),
        other => other,
    }
}

impl MScan {
    fn len(&self) -> usize {
        self.keys.as_ref().map_or(0, Vec::len) + usize::from(self.next.is_some())
    }

    /// Whether the row of the `at`th key is locked with it.
    fn has_row(&self, at: usize) -> bool {
        if at < self.keys.as_ref().map_or(0, Vec::len) {
            self.rows
        } else {
            self.next_row
        }
    }

    /// The position in the index of the `at`th key of the scan.
    fn at(&self, at: usize) -> usize {
        let keys = self.keys.as_deref().unwrap_or_default();
        keys.get(at).copied().or(self.next).unwrap()
    }

    /// The places of `mask` in the order of the scan.
    fn walk(&self, mask: Mask) -> Vec<usize> {
        let mut places: Vec<usize> = (0..64).filter(|p| mask & (1 << p) != 0).collect();
        if self.reverse {
            places.reverse();
        }
        places
    }

    fn earlier(&self, a: usize, best: Option<&MConflict>) -> bool {
        best.is_none_or(|best| {
            if self.reverse {
                a > best.at
            } else {
                a < best.at
            }
        })
    }

    fn keys_before(&self, key: usize, from: usize) -> usize {
        let keys = self.keys.as_deref().unwrap_or_default();
        let from = from.min(keys.len());
        let behind = |k: &&usize| if self.reverse { **k > key } else { **k < key };
        from + keys[from..].iter().take_while(behind).count()
    }

    fn first_conflict(&self, m: &Model, tx: Tx, rest: Mask, from: usize) -> Option<MConflict> {
        let conflict_at = |at: usize| if self.reverse { 2 * at + 2 } else { 2 * at + 1 };
        let mut best: Option<MConflict> = None;
        for at in from..self.len() {
            let key = self.idx.key(self.at(at));
            let mut conflict = |what, row| {
                best = Some(MConflict {
                    at: conflict_at(self.at(at)),
                    what: Some(what),
                    row,
                    before: at + usize::from(row),
                });
            };
            if m.would_wait(tx, key, self.mode) {
                conflict(key, false);
                break;
            }
            if self.has_row(at) && m.would_wait(tx, row_of(key), self.mode) {
                conflict(row_of(key), true);
                break;
            }
        }
        // The rest before the best, and the first of the keys in it that `test` picks.
        let first = |best: &Option<MConflict>, test: &dyn Fn(MKey) -> bool| {
            let mask = rest
                & match best {
                    Some(best) if self.reverse => span(best.at, 63),
                    Some(best) => span(0, best.at),
                    None => !0,
                };
            (self.walk(mask).into_iter())
                .filter(|place| place % 2 == 1)
                .map(|place| place / 2)
                .find(|&at| test(self.idx.key(at)))
        };
        let others = |key: MKey| {
            (m.holds.iter().any(|h| h.tx != tx && h.key == key)
                || m.touched.iter().any(|t| t.tx != tx && t.key == key))
                && m.would_wait(tx, key, self.mode)
        };
        let take = |at: usize, best: &mut Option<MConflict>| {
            *best = Some(MConflict {
                at: conflict_at(at),
                what: Some(self.idx.key(at)),
                row: false,
                before: self.keys_before(at, from),
            });
        };
        if let Some(at) = first(&best, &others) {
            take(at, &mut best);
        }
        if self.keys.is_some() {
            return best;
        }
        let queued =
            |key: MKey| m.queue.iter().any(|w| w.key == key) && m.would_wait(tx, key, self.mode);
        if let Some(at) = first(&best, &queued) {
            take(at, &mut best);
        }
        let mask = rest
            & match &best {
                Some(best) if self.reverse => span(best.at, 63),
                Some(best) => span(0, best.at),
                None => !0,
            };
        let own = m.masks(tx, self.idx);
        let covered = own.exclusive & mask == mask
            || (self.mode == LockMode::Shared && own.shared & mask == mask);
        if covered {
            return best;
        }
        let mut foreign = 0;
        for (&(other, idx), masks) in &m.ranges {
            if other != tx && idx == self.idx {
                foreign |= masks.exclusive;
                if self.mode != LockMode::Shared {
                    foreign |= masks.shared;
                }
            }
        }
        if let Some(&place) = self.walk(foreign & mask).first() {
            let at = if self.reverse { place + 1 } else { place };
            if self.earlier(at, best.as_ref()) {
                best = Some(MConflict {
                    at,
                    what: None,
                    row: false,
                    before: 0,
                });
            }
        }
        best
    }

    fn add_ranges(
        &self,
        m: &mut Model,
        tx: Tx,
        part: (usize, usize),
        gap: (usize, usize),
        predicate: (usize, usize),
        records: bool,
    ) {
        let own = m.masks(tx, self.idx);
        let held = |mask: Mask| {
            own.exclusive & mask == mask
                || (self.mode == LockMode::Shared && own.shared & mask == mask)
        };
        let record = span(part.0, part.1);
        let around = span(gap.0, gap.1);
        if records && record != 0 && !held(record) {
            // Where others have the keys, only the gap.
            let mut foreign = 0;
            for (&(other, idx), masks) in &m.ranges {
                if other != tx && idx == self.idx {
                    foreign |= masks.exclusive;
                    if self.mode != LockMode::Shared {
                        foreign |= masks.shared;
                    }
                }
            }
            let masks = m.ranges.entry((tx, self.idx)).or_default();
            *masks.gaps_mut(self.mode) |= record & foreign;
            if self.mode == LockMode::Shared {
                masks.shared |= record & !foreign;
            } else {
                masks.exclusive |= record & !foreign;
            }
            // Nothing is noted that is empty.
            if masks.all() == 0 {
                m.ranges.remove(&(tx, self.idx));
            }
        }
        let gap_held = own.gap & around == around
            || (self.mode == LockMode::Shared && own.gap_shared & around == around);
        if around != 0
            && !held(around)
            && !gap_held
            && !(records && part.0 <= gap.0 && gap.1 <= part.1)
        {
            add_gap(m, tx, self.idx, self.mode, gap, predicate);
        }
    }
}

/// The gap, but not beyond the keys that others have added outside of `inner`.
fn add_gap(
    m: &mut Model,
    tx: Tx,
    idx: Idx,
    mode: LockMode,
    gap: (usize, usize),
    inner: (usize, usize),
) {
    let added = |at: &usize| {
        let key = idx.key(*at);
        m.holds
            .iter()
            .any(|h| h.tx != tx && h.key == key && h.by_write)
            || m.touched.iter().any(|t| t.tx != tx && t.key == key)
    };
    let (mut from, mut to) = gap;
    let keys =
        |lo: usize, hi: usize| (0..idx.len()).filter(move |at| lo <= 2 * at + 1 && 2 * at + 1 < hi);
    if from < inner.0
        && let Some(at) = keys(from, inner.0).rev().find(added)
    {
        from = 2 * at + 2;
    }
    if to > inner.1
        && let Some(at) = keys(inner.1, to).find(added)
    {
        to = 2 * at + 1;
    }
    if span(from, to) != 0 {
        *m.ranges.entry((tx, idx)).or_default().gaps_mut(mode) |= span(from, to);
    }
}

/// The state of a scan between its tries.
#[derive(Debug, Default)]
struct MScanState {
    taken: Vec<(MKey, AcquireResult)>,
    pending: Option<(MKey, AcquireResult)>,
    locked: usize,
    skipped: Vec<usize>,
}

fn lock_for_scan(
    m: &mut Model,
    tx: Tx,
    stmt: u32,
    key: MKey,
    mode: LockMode,
    run: &mut MScanState,
) {
    let have = m.covered(tx, key);
    if have.is_some_and(|have| union(have, mode) == have) {
        return;
    }
    let mode = have.map_or(mode, |have| union(have, mode));
    let result = match m.held(tx, key) {
        Some(_) => AcquireResult::Upgraded,
        None => AcquireResult::NewlyAcquired,
    };
    m.grant(tx, key, mode, stmt, false);
    run.taken.push((key, result));
}

fn scan_attempt(
    m: &mut Model,
    tx: Tx,
    stmt: u32,
    s: &MScan,
    run: &mut MScanState,
) -> Result<MScanned, MBlocker> {
    run.locked = 0;
    run.skipped.clear();
    if m.claimed_by_other(tx) {
        return Err(wait_for_claim());
    }
    let (mut lo, mut hi) = (s.lo, s.hi);
    if let Some(next) = s.next {
        if s.reverse {
            lo = lo.min(2 * next + 1);
        } else {
            hi = hi.max(2 * next + 2);
        }
    }
    let ranges = s.gaps || s.keys.is_none();
    let (mut rest, mut rest_gap) = ((lo, hi), (s.gap_lo, s.gap_hi));
    let mut from = 0;
    let finish = |run: &mut MScanState, end| MScanned {
        end,
        locked: run.locked,
        skipped: std::mem::take(&mut run.skipped),
        taken: std::mem::take(&mut run.taken),
    };
    loop {
        let conflict = s.first_conflict(m, tx, span(rest.0, rest.1), from);
        let until = conflict.as_ref().map_or(s.len(), |c| c.before);
        let skips = s.on_conflict == OnConflict::Skip
            && conflict.as_ref().is_some_and(|c| c.what.is_some());
        let row_conflict = conflict.as_ref().is_some_and(|c| c.row);
        if ranges {
            let behind = |at: usize| if s.reverse { 2 * at + 1 } else { 2 * at + 2 };
            let end = match &conflict {
                None => None,
                Some(c) if c.row => Some(behind(s.at(c.before - 1))),
                Some(_) if skips => Some(if until > from {
                    behind(s.at(until - 1))
                } else if s.reverse {
                    rest.1
                } else {
                    rest.0
                }),
                Some(c) => Some(c.at),
            };
            let (mut part, mut part_gap) = (rest, rest_gap);
            if let Some(end) = end {
                if s.reverse {
                    (part.0, part_gap.0) = (end, end);
                } else {
                    (part.1, part_gap.1) = (end, end);
                }
            }
            let records = s.keys.is_none() || until > from;
            if !(skips && until == from) {
                s.add_ranges(m, tx, part, part_gap, (lo, hi), records);
            }
        }
        for at in from..until {
            let key = s.idx.key(s.at(at));
            if !ranges {
                lock_for_scan(m, tx, stmt, key, s.mode, run);
            }
            if s.has_row(at) && !(row_conflict && at + 1 == until) {
                lock_for_scan(m, tx, stmt, row_of(key), s.mode, run);
            }
            run.locked = at + 1;
        }
        if row_conflict {
            run.locked = until - 1;
        }
        let Some(conflict) = conflict else {
            return Ok(finish(run, MEnd::Complete));
        };
        let Some(key) = conflict.what else {
            return match s.on_conflict {
                OnConflict::Wait => Err(MBlocker::Park(vec![MNeed::Overlap(
                    s.idx,
                    span(rest.0, rest.1),
                    s.mode,
                )])),
                _ => Ok(finish(run, MEnd::Blocked(None))),
            };
        };
        match s.on_conflict {
            OnConflict::Wait => {
                let have = m.covered(tx, key);
                let result = match m.held(tx, key) {
                    Some(_) => AcquireResult::Upgraded,
                    None => AcquireResult::NewlyAcquired,
                };
                run.pending = Some((key, result));
                return Err(MBlocker::Key {
                    key,
                    mode: have.map_or(s.mode, |have| union(have, s.mode)),
                    upgrade: have.is_some(),
                    by_write: false,
                    ranges: true,
                });
            }
            OnConflict::Fail => return Ok(finish(run, MEnd::Blocked(Some(key)))),
            OnConflict::Skip => {
                let skipped = if conflict.row {
                    from = until;
                    run.skipped.push(until - 1);
                    s.at(until - 1)
                } else {
                    let at = key.place().unwrap().1;
                    from = until;
                    if until < s.len() && s.at(until) == at {
                        run.skipped.push(until);
                        from += 1;
                    }
                    at
                };
                run.locked = from;
                if s.reverse {
                    let behind = 2 * skipped + 1;
                    (rest.1, rest_gap.1) = (behind, behind);
                } else {
                    let behind = 2 * skipped + 2;
                    (rest.0, rest_gap.0) = (behind, behind);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct MWrite {
    new_row: Option<(u8, bool)>,
    unique: Option<u8>,
    old_row: Option<u8>,
    added: Option<(u8, u8)>,
    removed: Option<(u8, u8)>,
}

impl MWrite {
    fn real(&self) -> RowWrite {
        let entries = |e: Option<(u8, u8)>| {
            (e.into_iter())
                .map(|(value, pk)| (0, entry(value, pk)))
                .collect()
        };
        RowWrite {
            table_id: TABLE,
            new_row: self.new_row.map(|(pk, implicit)| NewRow {
                key: k(pk),
                implicit,
            }),
            unique: self.unique.iter().map(|&v| (1, k(v))).collect(),
            old_row: self.old_row.map(k),
            added: entries(self.added),
            removed: entries(self.removed),
            ..RowWrite::default()
        }
    }

    /// Each key with whether it is locked as a key and whether the row gets it.
    fn keys(&self, stage: WriteStage) -> Vec<(MKey, bool, bool)> {
        let mut keys = Vec::new();
        if let Some((pk, false)) = self.new_row {
            keys.push((MKey::Row(pk), true, true));
        }
        keys.extend(self.unique.map(|v| (MKey::Unique(v), true, true)));
        if stage == WriteStage::All {
            keys.extend(self.old_row.map(|pk| (MKey::Row(pk), true, false)));
            keys.extend(
                self.removed
                    .map(|(v, pk)| (MKey::Entry(v, pk), false, false)),
            );
            keys.extend(self.added.map(|(v, pk)| (MKey::Entry(v, pk), false, true)));
        }
        keys
    }

    fn inserts(&self) -> Vec<(Idx, usize)> {
        let row = self.new_row.map(|(pk, _)| (Idx::Rows, pk as usize));
        let added = self
            .added
            .map(|(v, pk)| (Idx::Entries, (v * ROWS + pk) as usize));
        row.into_iter().chain(added).collect()
    }
}

/// What the writes of one row have added, in the model.
#[derive(Debug, Default)]
struct MTaken {
    stmt: u32,
    keys: Vec<(MKey, Option<LockMode>)>,
    touched: Vec<MKey>,
}

fn give_back(m: &mut Model, tx: Tx, taken: &mut MTaken) {
    for key in taken.touched.drain(..).rev() {
        m.forget_touched(tx, key);
    }
    for (key, prev) in taken.keys.drain(..).rev() {
        (m.converts).retain(|c| !(c.tx == tx && c.stmt == taken.stmt && c.key == key));
        match prev {
            None => m.release_one(tx, key),
            Some(mode) => m.downgrade(tx, key, mode),
        }
    }
}

fn write_attempt(
    m: &mut Model,
    tx: Tx,
    stmt: u32,
    write: &MWrite,
    stage: WriteStage,
    taken: &mut MTaken,
    pending: &mut Option<(MKey, Option<LockMode>)>,
) -> Result<(), MBlocker> {
    let x = LockMode::Exclusive;
    let has = |m: &Model, (key, take, _): (MKey, bool, bool)| {
        let mode = if take {
            m.held(tx, key)
        } else {
            m.covered(tx, key)
        };
        mode == Some(x)
    };
    let keys = write.keys(stage);
    let unnamed = stage == WriteStage::All && matches!(write.new_row, Some((_, true)));
    if m.claimed_by_other(tx) && (unnamed || keys.iter().any(|&key| !has(m, key))) {
        give_back(m, tx, taken);
        return Err(wait_for_claim());
    }
    for &(key, take, new) in &keys {
        if has(m, (key, take, new)) {
            continue;
        }
        let upgrade = m.covered(tx, key).is_some();
        if !m.is_blocked(tx, key, x, upgrade, !new) {
            continue;
        }
        give_back(m, tx, taken);
        *pending = Some((key, m.held(tx, key)));
        return Err(MBlocker::Key {
            key,
            mode: x,
            upgrade: m.covered(tx, key).is_some(),
            by_write: new,
            ranges: !new,
        });
    }
    if stage == WriteStage::All {
        let ranged = write.inserts().into_iter().any(|(idx, at)| {
            (m.ranges.iter()).any(|(&(other, i), masks)| {
                other != tx && i == idx && masks.all() & (1 << (2 * at + 1)) != 0
            })
        });
        if ranged {
            give_back(m, tx, taken);
            let needs = (write.inserts().into_iter())
                .map(|(idx, at)| MNeed::Insert(idx, at))
                .collect();
            return Err(MBlocker::Park(needs));
        }
    }
    let takes: Vec<(MKey, bool, bool)> = (keys.iter().copied())
        .filter(|&key| key.1 && !has(m, key))
        .collect();
    for (key, _, new) in takes {
        let prev = m.held(tx, key);
        if !new && prev.is_none() && m.covered(tx, key).is_some() {
            // A row that is written is recorded, but is no other kind of lock.
            m.holds.push(Hold {
                tx,
                key,
                mode: x,
                stmt,
                by_write: false,
            });
        } else {
            m.grant(tx, key, x, stmt, new);
        }
        taken.keys.push((key, prev));
    }
    for &(key, take, new) in &keys {
        let upgraded =
            (taken.keys.iter()).any(|&(k, prev)| k == key && prev == Some(LockMode::Shared));
        if take && new && upgraded && !m.converts.iter().any(|c| c.tx == tx && c.key == key) {
            m.converts.push(Convert {
                tx,
                stmt,
                key,
                prev: LockMode::Shared,
            });
        }
    }
    if stage == WriteStage::All {
        let implicit = write
            .new_row
            .filter(|row| row.1)
            .map(|row| MKey::Row(row.0));
        let entries = [write.removed, write.added];
        let entries = entries
            .into_iter()
            .flatten()
            .map(|(v, pk)| MKey::Entry(v, pk));
        for key in implicit.into_iter().chain(entries) {
            m.add_touched(tx, key, stmt);
            taken.touched.push(key);
        }
    }
    Ok(())
}

/// Returns the keys of rows that others hold.
fn claim_attempt(m: &mut Model, tx: Tx, stmt: u32) -> Result<BTreeSet<MKey>, MBlocker> {
    let x = LockMode::Exclusive;
    if m.claimed != Some(tx) {
        let have = m.held(tx, MKey::Claim);
        if have != Some(x) {
            if m.is_blocked(tx, MKey::Claim, x, have.is_some(), true) {
                return Err(MBlocker::Key {
                    key: MKey::Claim,
                    mode: x,
                    upgrade: have.is_some(),
                    by_write: false,
                    ranges: true,
                });
            }
            m.grant(tx, MKey::Claim, x, stmt, false);
        }
        if m.ranges.keys().any(|(other, _)| *other != tx) {
            m.release_one(tx, MKey::Claim);
            return Err(MBlocker::Park(vec![MNeed::AnyRange]));
        }
        m.claimed = Some(tx);
    }
    Ok((m.holds.iter())
        .filter(|h| h.tx != tx && h.key != MKey::Claim)
        .map(|h| h.key)
        .collect())
}

/// Returns `None` if it has to wait, and then says for what.
fn point_attempt(
    m: &mut Model,
    tx: Tx,
    stmt: u32,
    key: MKey,
    mode: LockMode,
    for_claim: &mut bool,
    result: &mut AcquireResult,
) -> Result<AcquireResult, MBlocker> {
    let have = m.covered(tx, key);
    *for_claim = m.claimed_by_other(tx) && key != MKey::Claim && have.is_none();
    if *for_claim {
        return Err(wait_for_claim());
    }
    if m.has_enough(tx, key, mode) {
        return Ok(AcquireResult::AlreadyHeld);
    }
    let mode = have.map_or(mode, |have| union(have, mode));
    *result = match m.held(tx, key) {
        Some(_) => AcquireResult::Upgraded,
        None => AcquireResult::NewlyAcquired,
    };
    if !m.is_blocked(tx, key, mode, have.is_some(), true) {
        m.grant(tx, key, mode, stmt, false);
        return Ok(*result);
    }
    Err(MBlocker::Key {
        key,
        mode,
        upgrade: have.is_some(),
        by_write: false,
        ranges: true,
    })
}

// The driver.

/// A request that both are at, with what each keeps between its tries.
enum Pending {
    Point {
        key: MKey,
        mode: LockMode,
        real: Box<PointRequest>,
        for_claim: bool,
        result: AcquireResult,
    },
    Write {
        write: MWrite,
        stage: WriteStage,
        taken: Taken,
        real_pending: Option<(LockKey, Option<LockMode>)>,
        model_taken: MTaken,
        model_pending: Option<(MKey, Option<LockMode>)>,
    },
    Scan {
        scan: Box<MScan>,
        real: Box<Scan>,
        real_taken: Vec<(LockKey, AcquireResult)>,
        real_pending: Option<(LockKey, AcquireResult)>,
        /// Where the real scan was, and what it had left out.
        real_at: (usize, Vec<usize>),
        model: MScanState,
    },
    Claim,
}

/// What a request came to.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    Point(AcquireResult),
    Write,
    Scan(MScanned),
    Claim(BTreeSet<MKey>),
}

#[derive(Default)]
struct Client {
    stmt: u32,
    rows: u64,
    slot: Option<Arc<WaiterSlot>>,
    pending: Option<Pending>,
    /// What a write of new keys has left for the write of the whole row.
    staged: Option<(MWrite, Taken, MTaken)>,
}

#[derive(Default, Debug)]
struct Seen {
    waits: usize,
    victims: usize,
    parked: usize,
    skips: usize,
    claims: usize,
}

struct Both {
    mgr: RowLockManager,
    model: Model,
    clients: Vec<Client>,
    seen: Seen,
    log: Vec<String>,
}

impl Both {
    fn new(clients: usize) -> Self {
        Self {
            mgr: RowLockManager::new(),
            model: Model::default(),
            clients: (0..clients).map(|_| Client::default()).collect(),
            seen: Seen::default(),
            log: Vec::new(),
        }
    }

    fn owner(&self, at: usize) -> Owner {
        Owner {
            tx_id: at as u64 + 1,
            stmt: self.clients[at].stmt,
            rows_changed: self.clients[at].rows,
        }
    }

    /// Tries or goes on with the request of a client, in both, and compares what comes of it.
    fn advance(&mut self, at: usize, resumed: bool) {
        let owner = self.owner(at);
        let (tx, stmt) = (owner.tx_id, owner.stmt);
        let mut pending = self.clients[at].pending.take().expect("a request");
        let mut wake = Vec::new();
        let real: Result<Step<Out>, SqlError> = {
            let mut st = self.mgr.lock_state();
            macro_rules! run {
                ($request:expr, $out:expr) => {{
                    let step = if resumed {
                        st.resume($request, usize::MAX, &mut wake)
                    } else {
                        st.start($request, usize::MAX, &mut wake)
                    };
                    step.map(|step| match step {
                        Step::Done(out) => Step::Done($out(out)),
                        Step::Sleep(slot) => Step::Sleep(slot),
                    })
                }};
            }
            match &mut pending {
                Pending::Point { real, .. } => run!(&mut **real, Out::Point),
                Pending::Write {
                    write,
                    stage,
                    taken,
                    real_pending,
                    ..
                } => {
                    let write = write.real();
                    let mut request = WriteRequest::new(owner, &write, *stage, taken);
                    request.pending = real_pending.take();
                    let step = run!(&mut request, |()| Out::Write);
                    *real_pending = request.pending.take();
                    step
                }
                Pending::Scan {
                    real,
                    real_taken,
                    real_pending,
                    real_at,
                    ..
                } => {
                    let mut request = ScanRun::new(owner, real.request());
                    request.taken = std::mem::take(real_taken);
                    request.pending = real_pending.take();
                    (request.locked, request.skipped) = std::mem::take(real_at);
                    let step = run!(&mut request, |scanned: Scanned| {
                        Out::Scan(MScanned {
                            end: match scanned.end {
                                ScanEnd::Complete => MEnd::Complete,
                                ScanEnd::Waited(key) => MEnd::Waited(MKey::of(&key)),
                                ScanEnd::Blocked(key) => MEnd::Blocked(key.as_ref().map(MKey::of)),
                            },
                            locked: scanned.locked,
                            skipped: scanned.skipped,
                            taken: (scanned.taken.iter())
                                .map(|(key, result)| (MKey::of(key), *result))
                                .collect(),
                        })
                    });
                    *real_taken = std::mem::take(&mut request.taken);
                    *real_pending = request.pending.take();
                    *real_at = (request.locked, std::mem::take(&mut request.skipped));
                    step
                }
                Pending::Claim => {
                    let mut request = ClaimRequest {
                        owner,
                        table_id: TABLE,
                    };
                    run!(&mut request, |keys: Vec<LockKey>| {
                        Out::Claim(keys.iter().map(MKey::of).collect())
                    })
                }
            }
        };
        notify(wake);

        // The model does the same.
        let m = &mut self.model;
        m.granted.remove(&tx);
        let model: Result<Out, MBlocker> = match &mut pending {
            Pending::Point {
                key,
                mode,
                for_claim,
                result,
                ..
            } => {
                if resumed && !*for_claim {
                    Ok(Out::Point(*result))
                } else {
                    point_attempt(m, tx, stmt, *key, *mode, for_claim, result).map(Out::Point)
                }
            }
            Pending::Write {
                write,
                stage,
                model_taken,
                model_pending,
                ..
            } => {
                model_taken.stmt = stmt;
                if let Some((key, prev)) = model_pending.take()
                    && key != MKey::Claim
                {
                    model_taken.keys.push((key, prev));
                }
                write_attempt(m, tx, stmt, write, *stage, model_taken, model_pending)
                    .map(|()| Out::Write)
            }
            Pending::Scan { scan, model, .. } => match model.pending.take() {
                Some((key, result)) if resumed => {
                    model.taken.push((key, result));
                    Ok(Out::Scan(MScanned {
                        end: MEnd::Waited(key),
                        locked: model.locked,
                        skipped: std::mem::take(&mut model.skipped),
                        taken: std::mem::take(&mut model.taken),
                    }))
                }
                _ => scan_attempt(m, tx, stmt, scan, model).map(Out::Scan),
            },
            Pending::Claim => claim_attempt(m, tx, stmt).map(Out::Claim),
        };

        match (real, model) {
            (Ok(Step::Done(real)), Ok(model)) => {
                assert_eq!(real, model, "{:#?}", self.log);
                if let Out::Scan(scanned) = &model {
                    self.seen.skips += scanned.skipped.len();
                }
                self.seen.claims += usize::from(matches!(model, Out::Claim(_)));
                self.finished(at, pending);
            }
            (real, Err(blocker)) => {
                self.seen.waits += 1;
                self.seen.parked += usize::from(matches!(blocker, MBlocker::Park(_)));
                let rows = owner.rows_changed;
                self.model.enqueue(tx, stmt, rows, blocker);
                let (slot, failed) = match real {
                    Ok(Step::Sleep(slot)) => (Some(slot), false),
                    Err(error) => {
                        assert_eq!(error.errno, 1213, "{:#?}", self.log);
                        (None, true)
                    }
                    Ok(Step::Done(out)) => panic!("{out:?} without a wait\n{:#?}", self.log),
                };
                self.break_circles(tx, failed);
                if failed {
                    self.log.push(format!("{tx} is the victim"));
                } else {
                    self.clients[at].slot = slot;
                    self.clients[at].pending = Some(pending);
                }
            }
            (real, Ok(model)) => {
                let real = real.map(|step| match step {
                    Step::Done(out) => Some(out),
                    Step::Sleep(_) => None,
                });
                panic!("{real:?} and {model:?} of the model\n{:#?}", self.log)
            }
        }
    }

    /// A row of a table without a primary key gets a key that nobody else has. With the few keys
    /// here that has to be looked for.
    fn is_unused(&self, pk: u8) -> bool {
        let key = MKey::Row(pk);
        let m = &self.model;
        !(m.holds.iter().any(|h| h.key == key)
            || m.touched.iter().any(|t| t.key == key)
            || m.queue.iter().any(|w| w.key == key))
    }

    fn finished(&mut self, at: usize, pending: Pending) {
        if let Pending::Write {
            write,
            stage: WriteStage::NewKeys,
            taken,
            model_taken,
            ..
        } = pending
        {
            self.clients[at].staged = Some((write, taken, model_taken));
        }
    }

    /// Takes the victims of the manager out of the model, each of which must be the right one of a
    /// circle.
    fn break_circles(&mut self, tx: Tx, failed: bool) {
        let victims: Vec<Tx> = (self.clients.iter())
            .filter_map(|c| c.slot.as_ref())
            .filter(|slot| victim(slot))
            .map(|slot| slot.tx_id)
            .collect();
        let model = (self.model.without(tx, &victims, failed)).unwrap_or_else(|| {
            panic!(
                "wrong victims of {tx}: {victims:?}, {failed}\n{:#?}\n{:#?}",
                self.model, self.log
            )
        });
        self.model = model;
        self.seen.victims += victims.len() + usize::from(failed);
        for gone in victims {
            let client = &mut self.clients[gone as usize - 1];
            (client.slot, client.pending) = (None, None);
        }
    }

    /// Both must have the same.
    fn compare(&self) {
        let st = self.mgr.lock_state();
        let m = &self.model;
        let log = &self.log;

        let mut holds = BTreeSet::new();
        let mut queues: BTreeMap<MKey, Vec<(Tx, u8)>> = BTreeMap::new();
        for (key, lock) in &st.locks {
            let key = MKey::of(key);
            holds.extend((lock.holders.iter()).map(|(tx, mode)| (key, tx, bit(mode))));
            let waiters = lock.waiters.iter().map(|w| (w.tx_id, bit(w.mode)));
            if !lock.waiters.is_empty() {
                queues.insert(key, waiters.collect());
            }
            assert!(
                !lock.waiters.is_empty() || !lock.holders.is_empty(),
                "an empty key {key:?}\n{log:#?}"
            );
        }
        let model_holds: BTreeSet<_> = (m.holds.iter())
            .map(|h| (h.key, h.tx, bit(h.mode)))
            .collect();
        assert_eq!(holds, model_holds, "holders\n{log:#?}");
        let mut model_queues: BTreeMap<MKey, Vec<(Tx, u8)>> = BTreeMap::new();
        for w in &m.queue {
            model_queues
                .entry(w.key)
                .or_default()
                .push((w.tx, bit(w.mode)));
        }
        assert_eq!(queues, model_queues, "queues\n{log:#?}");

        // One holds a key alone or all share it; an entry has one who has touched it, and nobody
        // else holds it.
        for h in &m.holds {
            for other in m.holds.iter().filter(|o| o.key == h.key && o.tx != h.tx) {
                assert!(!conflicts(h.mode, other.mode), "{h:?} {other:?}\n{log:#?}");
            }
        }
        // Nor do the ranges of two keep the same key in modes that conflict.
        for (&(tx, idx), masks) in &m.ranges {
            for (&(other, i), theirs) in &m.ranges {
                let both = masks.exclusive & (theirs.shared | theirs.exclusive);
                assert!(tx == other || idx != i || both == 0, "{m:#?}\n{log:#?}");
            }
        }
        for t in &m.touched {
            let others = (m.holds.iter().any(|h| h.key == t.key && h.tx != t.tx))
                || m.touched.iter().any(|o| o.key == t.key && o.tx != t.tx);
            assert!(!others, "{t:?}\n{log:#?}");
        }

        let waiting: BTreeSet<Tx> = st.waiting.keys().copied().collect();
        assert_eq!(waiting, m.waiting(), "who waits\n{log:#?}");
        for &tx in &waiting {
            let parked = matches!(st.waiting[&tx].on, WaitOn::Ranges { .. });
            assert_eq!(parked, m.parked.contains_key(&tx), "{log:#?}");
            let edges: BTreeSet<Tx> = st.blockers(tx).into_iter().collect();
            assert_eq!(edges, m.blockers(tx), "edges of {tx}\n{m:#?}\n{log:#?}");
            assert!(!edges.is_empty(), "a lost wakeup of {tx}\n{m:#?}\n{log:#?}");
        }
        assert!(!m.has_circle(), "a circle\n{m:#?}\n{log:#?}");

        for (at, client) in self.clients.iter().enumerate() {
            let tx = at as u64 + 1;
            if let Some(slot) = &client.slot {
                assert_eq!(
                    granted(slot),
                    m.granted.contains(&tx),
                    "grant of {tx}\n{log:#?}"
                );
                assert_eq!(
                    slot.outcome() == WaitOutcome::Waiting,
                    waiting.contains(&tx)
                );
            }
            let own = st.txs.get(&tx);
            assert_eq!(own.is_some(), m.has_any(tx), "anything of {tx}\n{log:#?}");
            assert_eq!(
                own.map_or(0, state::TxLocks::locks),
                m.locks(tx),
                "locks of {tx}\n{m:#?}\n{log:#?}"
            );
            assert_eq!(
                own.map_or(0, state::TxLocks::kinds),
                m.kinds(tx),
                "weight of {tx}\n{m:#?}\n{log:#?}"
            );
            let mut held = Vec::new();
            let mut touched = Vec::new();
            let mut converts = BTreeSet::new();
            if let Some(own) = own {
                for group in own.held.iter() {
                    for item in group.runs.iter() {
                        let key = MKey::of(&LockKey::join(group.group, item.key.clone()));
                        held.push((key, item.stmt, item.by_write()));
                    }
                    assert_ne!(group.group.1, Space::Table);
                }
                for (_, index, runs) in &own.touched {
                    for item in runs.iter() {
                        let key = LockKey::of_index(TABLE, *index, item.key.clone());
                        touched.push((MKey::of(&key), item.stmt));
                    }
                }
                converts.extend(
                    (own.conversions.iter()).map(|c| (MKey::of(&c.key), c.stmt, bit(c.prev))),
                );
            }
            let mut model_held: Vec<_> = (m.holds.iter().filter(|h| h.tx == tx))
                .map(|h| (h.key, h.stmt, h.by_write))
                .collect();
            let mut model_touched: Vec<_> = (m.touched.iter().filter(|t| t.tx == tx))
                .map(|t| (t.key, t.stmt))
                .collect();
            let model_converts: BTreeSet<_> = (m.converts.iter().filter(|c| c.tx == tx))
                .map(|c| (c.key, c.stmt, bit(c.prev)))
                .collect();
            held.sort_unstable();
            touched.sort_unstable();
            model_held.sort_unstable();
            model_touched.sort_unstable();
            assert_eq!(held, model_held, "keys of {tx}\n{log:#?}");
            assert_eq!(touched, model_touched, "touched by {tx}\n{log:#?}");
            assert_eq!(converts, model_converts, "upgrades of {tx}\n{log:#?}");

            for idx in [Idx::Rows, Idx::Entries] {
                let sets = own.and_then(|own| own.ranges_of(TABLE, idx.index()));
                let mut real = Ranges::default();
                if let Some(sets) = sets {
                    for place in 0..idx.end() {
                        let key = idx.probe(place);
                        real.gap |= Mask::from(sets.gap.covers(&key)) << place;
                        real.gap_shared |= Mask::from(sets.gap_shared.covers(&key)) << place;
                        real.shared |= Mask::from(sets.shared.covers(&key)) << place;
                        real.exclusive |= Mask::from(sets.exclusive.covers(&key)) << place;
                    }
                }
                let model = m.masks(tx, idx);
                assert_eq!(
                    (real.gap, real.gap_shared, real.shared, real.exclusive),
                    (model.gap, model.gap_shared, model.shared, model.exclusive),
                    "ranges of {tx} in {idx:?}\n{log:#?}"
                );
                let users = st.indexes.get(&(TABLE, idx.index()));
                let listed = |list: &[Tx]| list.iter().filter(|&&t| t == tx).count();
                assert_eq!(
                    users.map_or(0, |u| listed(&u.ranges)),
                    usize::from(sets.is_some()),
                    "{log:#?}"
                );
                let has_touched = own.is_some_and(|o| o.touched_of(TABLE, idx.index()).is_some());
                assert_eq!(
                    users.map_or(0, |u| listed(&u.touched)),
                    usize::from(has_touched),
                    "{log:#?}"
                );
            }
        }
        for users in st.indexes.values() {
            assert!(!users.ranges.is_empty() || !users.touched.is_empty());
        }
        let queued: BTreeSet<(LockIndex, Key)> = (st.queued.values().flatten()).cloned().collect();
        let model_queued: BTreeSet<(LockIndex, Key)> = (m.queue.iter())
            .filter_map(|w| w.key.place())
            .map(|(idx, at)| (idx.index(), idx.bytes(at)))
            .collect();
        assert_eq!(queued, model_queued, "{log:#?}");
        assert_eq!(
            st.claimed_tables.get(&TABLE).copied(),
            m.claimed,
            "{log:#?}"
        );
    }

    fn release_all(&mut self, at: usize) {
        let tx = at as u64 + 1;
        self.log.push(format!("{tx} ends"));
        self.mgr.release_all(tx);
        self.model.release_all(tx);
        let stmt = self.clients[at].stmt;
        self.clients[at] = Client {
            stmt,
            ..Client::default()
        };
    }

    /// Goes on with the request of a client whose wait is over.
    fn go_on(&mut self, at: usize) {
        self.log.push(format!("{} goes on", at + 1));
        self.clients[at].slot = None;
        if let Some(Pending::Write { write, .. }) = &self.clients[at].pending
            && let Some((pk, true)) = write.new_row
            && !self.is_unused(pk)
        {
            // Another has that key meanwhile: the statement ends here.
            self.clients[at].pending = None;
            self.model.granted.remove(&(at as u64 + 1));
            return;
        }
        self.advance(at, true);
    }

    fn step(&mut self, rng: &mut Rng) {
        let at = rng.below(self.clients.len());
        let tx = at as u64 + 1;
        if let Some(slot) = self.clients[at].slot.clone() {
            if granted(&slot) {
                if rng.one_in(30) {
                    self.release_all(at);
                } else {
                    self.go_on(at);
                }
            } else if rng.one_in(8) {
                // A timeout.
                self.log.push(format!("{tx} gives up waiting"));
                give_up_waiting(&self.mgr, &slot);
                self.model.remove_waiter(tx);
                let client = &mut self.clients[at];
                (client.slot, client.pending) = (None, None);
            } else if rng.one_in(40) {
                self.release_all(at);
            }
            return;
        }
        match rng.below(100) {
            0..9 => self.release_all(at),
            9..15 => {
                // The next statement, which has perhaps changed rows.
                self.clients[at].stmt += 1;
                self.clients[at].rows += rng.below(3) as u64;
            }
            15..35 => self.point(at, rng),
            35..57 => self.write(at, rng),
            57..78 => self.scan(at, rng),
            78..81 => {
                if self.model.claimed == Some(tx) {
                    self.log.push(format!("{tx} releases its claim"));
                    self.mgr.release_claim(tx, TABLE);
                    self.model.claimed = None;
                    self.model.release_one(tx, MKey::Claim);
                } else if rng.one_in(2) {
                    self.log.push(format!("{tx} claims"));
                    self.clients[at].pending = Some(Pending::Claim);
                    self.advance(at, false);
                }
            }
            81..87 => self.undo(at, rng),
            87..91 => self.gap_lock(at, rng),
            91..95 => self.release_key(at, rng),
            _ => self.look(at, rng),
        }
    }

    fn some_key(rng: &mut Rng) -> MKey {
        match rng.below(10) {
            0..5 => MKey::Row(rng.below(ROWS as usize) as u8),
            5..9 => {
                let value = rng.below(VALUES as usize) as u8;
                MKey::Entry(value, rng.below(ROWS as usize) as u8)
            }
            _ => MKey::Unique(rng.below(VALUES as usize) as u8),
        }
    }

    fn some_mode(rng: &mut Rng) -> LockMode {
        if rng.one_in(2) {
            LockMode::Shared
        } else {
            LockMode::Exclusive
        }
    }

    fn point(&mut self, at: usize, rng: &mut Rng) {
        let (key, mode) = (Self::some_key(rng), Self::some_mode(rng));
        let owner = self.owner(at);
        let tx = owner.tx_id;
        if rng.one_in(5) {
            self.log.push(format!("{tx} tries {key:?} {mode:?}"));
            let real = self
                .mgr
                .try_acquire_lock(owner, key.lock_key(), mode)
                .unwrap();
            let m = &mut self.model;
            let claimed =
                m.claimed_by_other(tx) && m.covered(tx, key).is_none() && key != MKey::Claim;
            let have = m.covered(tx, key);
            let model = if claimed {
                TryLockResult::Contended
            } else if m.has_enough(tx, key, mode) {
                TryLockResult::AlreadyHeld
            } else {
                let mode = have.map_or(mode, |have| union(have, mode));
                if m.is_blocked(tx, key, mode, have.is_some(), true) {
                    TryLockResult::Contended
                } else {
                    let held = m.held(tx, key);
                    m.grant(tx, key, mode, owner.stmt, false);
                    match held {
                        Some(_) => TryLockResult::Upgraded,
                        None => TryLockResult::NewlyAcquired,
                    }
                }
            };
            assert_eq!(real, model, "{:#?}", self.log);
            return;
        }
        self.log.push(format!("{tx} wants {key:?} {mode:?}"));
        self.clients[at].pending = Some(Pending::Point {
            key,
            mode,
            real: Box::new(PointRequest::new(owner, key.lock_key(), mode, true)),
            for_claim: false,
            result: AcquireResult::NewlyAcquired,
        });
        self.advance(at, false);
    }

    fn some_write(rng: &mut Rng) -> MWrite {
        let mut below = |n: u8| rng.below(n as usize) as u8;
        let (pk, other) = (below(ROWS), below(ROWS));
        let (v, w) = (below(VALUES), below(VALUES));
        let none = MWrite {
            new_row: None,
            unique: None,
            old_row: None,
            added: None,
            removed: None,
        };
        match below(6) {
            // An insert, with and without a primary key.
            0 => MWrite {
                new_row: Some((pk, false)),
                unique: Some(w),
                added: Some((v, pk)),
                ..none
            },
            1 => MWrite {
                new_row: Some((pk, true)),
                added: Some((v, pk)),
                ..none
            },
            // An update of an indexed value, and one of nothing indexed.
            2 => MWrite {
                old_row: Some(pk),
                removed: Some((v, pk)),
                added: Some((w, pk)),
                ..none
            },
            3 => MWrite {
                old_row: Some(pk),
                ..none
            },
            // A delete, and an update of the primary key.
            4 => MWrite {
                old_row: Some(pk),
                removed: Some((v, pk)),
                ..none
            },
            _ => MWrite {
                old_row: Some(pk),
                new_row: Some((other, false)),
                removed: Some((v, pk)),
                added: Some((v, other)),
                ..none
            },
        }
    }

    fn write(&mut self, at: usize, rng: &mut Rng) {
        let tx = at as u64 + 1;
        let (write, stage, taken, model_taken) = match self.clients[at].staged.take() {
            Some((_, mut taken, mut model_taken)) if rng.one_in(4) => {
                self.log.push(format!("{tx} gives back"));
                self.mgr.give_back(tx, &mut taken);
                give_back(&mut self.model, tx, &mut model_taken);
                return;
            }
            Some((write, taken, model_taken)) => (write, WriteStage::All, taken, model_taken),
            None => {
                let write = Self::some_write(rng);
                let stage = if rng.one_in(5) {
                    WriteStage::NewKeys
                } else {
                    WriteStage::All
                };
                (write, stage, Taken::default(), MTaken::default())
            }
        };
        if let Some((pk, true)) = write.new_row
            && !self.is_unused(pk)
        {
            return;
        }
        self.log.push(format!("{tx} writes {write:?} {stage:?}"));
        self.clients[at].pending = Some(Pending::Write {
            write,
            stage,
            taken,
            real_pending: None,
            model_taken,
            model_pending: None,
        });
        self.advance(at, false);
    }

    fn some_scan(rng: &mut Rng) -> (MScan, Scan) {
        let idx = if rng.one_in(2) {
            Idx::Rows
        } else {
            Idx::Entries
        };
        let n = idx.len();
        // The keys `first..end` are in the predicate.
        let first = rng.below(n);
        let end = first + rng.below(n - first + 1);
        let (mut lo, mut hi) = (
            2 * first + 1,
            if end > first { 2 * end } else { 2 * first + 1 },
        );
        let mut lower = Bound::Included(idx.bytes(first));
        let mut upper = if end > first {
            Bound::Included(idx.bytes(end - 1))
        } else {
            Bound::Excluded(idx.bytes(first))
        };
        if rng.one_in(6) {
            (lower, lo) = (Bound::Unbounded, 0);
        }
        if end == n && rng.one_in(2) {
            (upper, hi) = (Bound::Unbounded, idx.end());
        }
        let first = if lo == 0 { 0 } else { first };
        let below = (first > 0 && !rng.one_in(4)).then(|| first - 1);
        let above = (end < n && !rng.one_in(4)).then_some(end);
        let reverse = rng.one_in(3);
        let next = if reverse { below } else { above };
        let next = next.filter(|_| rng.one_in(3));
        let (gap_from, gap_lo) = match below {
            Some(p) => (Bound::Excluded(idx.bytes(p)), 2 * p + 2),
            None => (Bound::Unbounded, 0),
        };
        let (gap_to, gap_hi) = match above {
            Some(q) => (Bound::Excluded(idx.bytes(q)), 2 * q + 1),
            None => (Bound::Unbounded, idx.end()),
        };
        let gaps = !rng.one_in(5);
        let keys = (!gaps || !rng.one_in(4)).then(|| {
            let mut keys: Vec<usize> = (first..end).filter(|_| !rng.one_in(3)).collect();
            if reverse {
                keys.reverse();
            }
            keys
        });
        let rows = idx == Idx::Entries && keys.is_some() && rng.one_in(2);
        let on_conflict = match rng.below(6) {
            0 => OnConflict::Fail,
            1 if keys.is_some() => OnConflict::Skip,
            _ => OnConflict::Wait,
        };
        let mode = Self::some_mode(rng);
        let next_row = idx == Idx::Entries && next.is_some() && rng.one_in(2);
        let row_keys = keys.as_ref().filter(|_| rows).map(|keys| {
            (keys.iter())
                .map(|&at| k(at as u8 % ROWS))
                .collect::<Vec<_>>()
        });
        let real = Scan {
            index: idx.index(),
            mode,
            lower,
            upper,
            gap_from,
            gap_to,
            next: next.map(|at| idx.bytes(at)),
            next_row: (next.filter(|_| next_row)).map(|at| k(at as u8 % ROWS)),
            gaps,
            keys: (keys.as_ref()).map(|keys| keys.iter().map(|&at| idx.bytes(at)).collect()),
            rows: row_keys,
            reverse,
            on_conflict,
        };
        let model = MScan {
            idx,
            mode,
            lo,
            hi,
            gap_lo,
            gap_hi,
            next,
            next_row,
            gaps,
            keys,
            rows,
            reverse,
            on_conflict,
        };
        (model, real)
    }

    fn scan(&mut self, at: usize, rng: &mut Rng) {
        let tx = at as u64 + 1;
        let (scan, real) = Self::some_scan(rng);
        self.log.push(format!("{tx} scans {scan:?}"));
        self.clients[at].pending = Some(Pending::Scan {
            scan: Box::new(scan),
            real: Box::new(real),
            real_taken: Vec::new(),
            real_pending: None,
            real_at: (0, Vec::new()),
            model: MScanState::default(),
        });
        self.advance(at, false);
    }

    fn some_gap(rng: &mut Rng) -> (Gap, Idx, (usize, usize), usize) {
        let idx = if rng.one_in(2) {
            Idx::Rows
        } else {
            Idx::Entries
        };
        let around = rng.below(idx.len());
        let below = (around > 0 && !rng.one_in(3)).then(|| rng.below(around));
        let above = (around + 1 < idx.len() && !rng.one_in(3))
            .then(|| around + 1 + rng.below(idx.len() - around - 1));
        let gap = Gap {
            table_id: TABLE,
            index: idx.index(),
            from: below.map_or(Bound::Unbounded, |p| Bound::Excluded(idx.bytes(p))),
            to: above.map_or(Bound::Unbounded, |q| Bound::Excluded(idx.bytes(q))),
            around: idx.bytes(around),
        };
        let places = (
            below.map_or(0, |p| 2 * p + 2),
            above.map_or(idx.end(), |q| 2 * q + 1),
        );
        (gap, idx, places, around)
    }

    fn model_gap(
        &mut self,
        tx: Tx,
        mode: LockMode,
        (idx, places, around): (Idx, (usize, usize), usize),
    ) {
        let inner = (2 * around + 1, 2 * around + 2);
        add_gap(&mut self.model, tx, idx, mode, places, inner);
    }

    fn undo(&mut self, at: usize, rng: &mut Rng) {
        let tx = at as u64 + 1;
        let from = self.clients[at].stmt.saturating_sub(rng.below(2) as u32);
        let gap = rng.one_in(2).then(|| Self::some_gap(rng));
        self.log
            .push(format!("{tx} undoes from {from}, gap {gap:?}"));
        let gaps: Vec<Gap> = gap.iter().map(|g| g.0.clone()).collect();
        self.mgr.undo_statement(tx, from, &gaps);
        self.clients[at].staged = None;
        if let Some((_, idx, places, around)) = gap {
            self.model_gap(tx, LockMode::Exclusive, (idx, places, around));
        }
        let m = &mut self.model;
        if !m.has_any(tx) {
            return;
        }
        let upgrades: Vec<Convert> = (m.converts.iter())
            .filter(|c| c.tx == tx && c.stmt >= from)
            .copied()
            .collect();
        m.converts.retain(|c| c.tx != tx || c.stmt < from);
        let gone = |h: &Hold| h.tx == tx && h.by_write && h.stmt >= from;
        let given_up: Vec<MKey> = (m.holds.iter().filter(|h| gone(h)))
            .map(|h| h.key)
            .collect();
        let untouched: Vec<MKey> = (m.touched.iter())
            .filter(|t| t.tx == tx && t.stmt >= from)
            .map(|t| t.key)
            .collect();
        m.touched.retain(|t| t.tx != tx || t.stmt < from);
        for upgrade in upgrades.into_iter().rev() {
            m.downgrade(tx, upgrade.key, upgrade.prev);
        }
        for key in given_up {
            m.holds.retain(|h| !(h.tx == tx && h.key == key));
            m.grant_key(key);
        }
        for key in untouched {
            m.grant_key(key);
        }
        m.forget_if_empty(tx);
    }

    fn gap_lock(&mut self, at: usize, rng: &mut Rng) {
        let owner = self.owner(at);
        let tx = owner.tx_id;
        let key = MKey::Row(rng.below(ROWS as usize) as u8);
        let gap = (!rng.one_in(3)).then(|| Self::some_gap(rng));
        // A row is locked to look for it, and given back.
        let held = self.model.held(tx, key);
        let mode = Self::some_mode(rng);
        let taken = self
            .mgr
            .try_acquire_lock(owner, key.lock_key(), mode)
            .unwrap();
        let taken = match taken {
            TryLockResult::Contended => return,
            TryLockResult::NewlyAcquired => AcquireResult::NewlyAcquired,
            TryLockResult::Upgraded => AcquireResult::Upgraded,
            TryLockResult::AlreadyHeld => AcquireResult::AlreadyHeld,
        };
        if taken != AcquireResult::AlreadyHeld {
            let have = self.model.covered(tx, key);
            let mode = have.map_or(mode, |have| union(have, mode));
            self.model.grant(tx, key, mode, owner.stmt, false);
        }
        self.log
            .push(format!("{tx} looks at {key:?} {held:?}, gap {gap:?}"));
        self.compare();
        let lock = key.lock_key();
        let real_gap = gap.as_ref().map(|g| &g.0);
        self.mgr
            .gap_lock(owner, real_gap, Some((&lock, taken)))
            .unwrap();
        if let Some((_, idx, places, around)) = gap {
            // The gap is of the mode of the lock that looked.
            let mode = self.model.covered(tx, key).unwrap_or(LockMode::Exclusive);
            self.model_gap(tx, mode, (idx, places, around));
        }
        match taken {
            AcquireResult::NewlyAcquired => self.model.release_one(tx, key),
            AcquireResult::Upgraded => self.model.downgrade(tx, key, LockMode::Shared),
            AcquireResult::AlreadyHeld => {}
        }
    }

    fn release_key(&mut self, at: usize, rng: &mut Rng) {
        let tx = at as u64 + 1;
        let held: Vec<MKey> = (self.model.holds.iter())
            .filter(|h| h.tx == tx && h.key != MKey::Claim)
            .map(|h| h.key)
            .collect();
        if held.is_empty() {
            return;
        }
        let key = held[rng.below(held.len())];
        self.log.push(format!("{tx} releases {key:?}"));
        self.clients[at].staged = None;
        self.mgr.release_key(tx, &key.lock_key());
        self.model.release_one(tx, key);
    }

    /// The questions that change nothing.
    fn look(&mut self, at: usize, rng: &mut Rng) {
        let tx = at as u64 + 1;
        let (key, mode) = (Self::some_key(rng), Self::some_mode(rng));
        let m = &self.model;
        let covered = m.covered(tx, key);
        assert_eq!(
            self.mgr.holds(tx, &key.lock_key(), mode),
            covered.is_some_and(|held| union(held, mode) == held),
            "{:#?}",
            self.log
        );
        let written = m
            .holds
            .iter()
            .any(|h| h.tx != tx && h.key == key && h.mode == LockMode::Exclusive)
            || m.touched.iter().any(|t| t.tx != tx && t.key == key);
        assert_eq!(
            self.mgr.write_locked_by_other(tx, &key.lock_key()),
            written,
            "{:#?}",
            self.log
        );
        assert_eq!(self.mgr.held_locks(tx), m.locks(tx), "{:#?}", self.log);
        let waiting = m.waiting().len();
        assert_eq!(
            self.mgr.metrics().active_waiters,
            waiting,
            "{:#?}",
            self.log
        );
        assert!(self.mgr.snapshot_active_locks(10_000).len() >= waiting);
        assert!(self.mgr.snapshot_lock_waits(10_000).len() >= waiting);
    }

    /// Ends all, letting whoever is let on go on first. Then nothing may be left.
    fn drain(&mut self) {
        loop {
            if let Some(at) =
                (self.clients.iter()).position(|c| c.slot.as_ref().is_some_and(|s| granted(s)))
            {
                self.go_on(at);
            } else if let Some(at) = (0..self.clients.len())
                .find(|&at| self.clients[at].slot.is_none() && self.model.has_any(at as u64 + 1))
            {
                self.release_all(at);
            } else {
                break;
            }
            self.compare();
        }
        assert!(
            self.clients.iter().all(|c| c.slot.is_none()),
            "somebody is left waiting\n{:#?}",
            self.log
        );
        assert_empty(&self.mgr);
    }
}

#[test]
fn the_manager_does_what_the_model_does() {
    let mut seen = Seen::default();
    let started = std::time::Instant::now();
    let seeds: u64 = std::env::var("LOCK_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    for seed in 1..=seeds {
        let mut rng = Rng::new(seed);
        let mut both = Both::new(2 + rng.below(4));
        for _ in 0..600 {
            both.step(&mut rng);
            both.compare();
            if both.log.len() > 40 {
                both.log.drain(..20);
            }
        }
        both.drain();
        seen.waits += both.seen.waits;
        seen.victims += both.seen.victims;
        seen.parked += both.seen.parked;
        seen.skips += both.seen.skips;
        seen.claims += both.seen.claims;
    }
    // The steps meet all that can happen.
    println!("{seen:?} in {:?}", started.elapsed());
    assert!(seen.waits > 500 && seen.victims > 50 && seen.parked > 100);
    assert!(seen.skips > 20 && seen.claims > 20);
}
