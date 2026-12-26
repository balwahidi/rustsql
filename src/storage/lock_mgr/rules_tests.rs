//! The rules of `docs/LOCKING.md`, one interleaving at a time.

use std::ops::Bound;
use std::time::Duration;

use super::request::{ClaimRequest, PointRequest, WriteRequest};
use super::scan::ScanRun;
use super::testing::*;
use super::*;

const LONG: Duration = Duration::from_secs(20);

fn lock(mgr: &RowLockManager, tx: u64, key: LockKey, mode: LockMode) -> AcquireResult {
    done(start(
        mgr,
        &mut PointRequest::new(owner(tx), key, mode, true),
    ))
}

fn x(mgr: &RowLockManager, tx: u64, key: LockKey) -> AcquireResult {
    lock(mgr, tx, key, LockMode::Exclusive)
}

fn s(mgr: &RowLockManager, tx: u64, key: LockKey) -> AcquireResult {
    lock(mgr, tx, key, LockMode::Shared)
}

fn point(tx: u64, key: LockKey, mode: LockMode) -> PointRequest {
    PointRequest::new(owner(tx), key, mode, true)
}

fn scan(mgr: &RowLockManager, tx: u64, scan: &Scan) -> Scanned {
    done(start(mgr, &mut ScanRun::new(owner(tx), scan.request())))
}

fn write(mgr: &RowLockManager, tx: u64, write: &RowWrite) -> Taken {
    let mut taken = Taken::default();
    done(start(
        mgr,
        &mut WriteRequest::new(owner(tx), write, WriteStage::All, &mut taken),
    ));
    taken
}

fn can(mgr: &RowLockManager, tx: u64, key: LockKey, mode: LockMode) -> bool {
    let result = mgr.try_acquire_lock(tx, key.clone(), mode).unwrap();
    if result == TryLockResult::NewlyAcquired {
        mgr.release_key(tx, &key);
    }
    result != TryLockResult::Contended
}

/// Whether `tx` could insert the row `pk` now.
fn may_insert(mgr: &RowLockManager, tx: u64, pk: u8) -> bool {
    let st = mgr.lock_state();
    !(st.range_owners(tx, 1, LockIndex::Clustered, |sets| {
        sets.blocks_insert(&k(pk))
    }))
    .any(|_| true)
}

fn txs<const N: usize>(mgr: &RowLockManager) -> [u64; N] {
    std::array::from_fn(|_| mgr.alloc_tx_id())
}

fn release(mgr: &RowLockManager, txs: &[u64]) {
    for &tx in txs {
        mgr.release_all(tx);
    }
    assert_empty(mgr);
}

#[test]
fn ranges_conflict_with_inserts_and_keys_but_not_with_ranges() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    assert_eq!(
        scan(&mgr, a, &Scan::between(10, 20, 30, 40, &[20, 30])).end,
        ScanEnd::Complete
    );
    // A range is one lock of each kind, not one for each row.
    assert_eq!(mgr.held_locks(a), 2);
    for (pk, inserts) in [
        (10, true),
        (11, false),
        (25, false),
        (39, false),
        (40, true),
    ] {
        assert_eq!(may_insert(&mgr, b, pk), inserts, "{pk}");
    }
    // The keys in it are locked, the neighbours and the gaps are not.
    assert!(!can(&mgr, b, row(20), LockMode::Shared));
    assert!(!can(&mgr, b, row(30), LockMode::Exclusive));
    for pk in [10, 35, 40] {
        assert!(can(&mgr, b, row(pk), LockMode::Exclusive), "{pk}");
    }
    // Gaps are compatible with gaps: a scan of keys that are not there takes its own.
    assert_eq!(
        scan(&mgr, b, &Scan::between(30, 33, 35, 40, &[])).end,
        ScanEnd::Complete
    );
    assert!(!may_insert(&mgr, a, 34) && !may_insert(&mgr, b, 34));
    // Shared ranges share the rows too.
    let shared = Scan {
        mode: LockMode::Shared,
        ..Scan::between(40, 50, 60, 70, &[50])
    };
    assert_eq!(scan(&mgr, a, &shared).end, ScanEnd::Complete);
    assert_eq!(scan(&mgr, c, &shared).end, ScanEnd::Complete);
    assert!(can(&mgr, b, row(50), LockMode::Shared));
    assert!(!can(&mgr, b, row(50), LockMode::Exclusive));
    release(&mgr, &[a, b, c]);
}

#[test]
fn what_an_own_range_covers_is_held_and_not_recorded() {
    let mgr = RowLockManager::new();
    let [a] = txs(&mgr);
    let shared = Scan {
        mode: LockMode::Shared,
        ..Scan::between(10, 20, 30, 40, &[20, 30])
    };
    scan(&mgr, a, &shared);
    let before = mgr.held_locks(a);
    assert_eq!(s(&mgr, a, row(20)), AcquireResult::AlreadyHeld);
    assert!(mgr.holds(a, &row(30), LockMode::Shared));
    assert!(!mgr.holds(a, &row(30), LockMode::Exclusive));
    assert_eq!(mgr.held_locks(a), before);
    // More than the range gives is a lock of its own.
    assert_eq!(x(&mgr, a, row(20)), AcquireResult::NewlyAcquired);
    assert_eq!(mgr.held_locks(a), before + 1);
    // The lock of a new row is recorded also under an own range.
    let all = Scan::all(&[]);
    scan(&mgr, a, &all);
    let taken = write(&mgr, a, &insert(25, &[]));
    assert!(!taken.is_empty());
    assert_eq!(
        mgr.lock_state().held_mode(a, &row(25)),
        Some(LockMode::Exclusive)
    );
    release(&mgr, &[a]);
}

#[test]
fn a_write_is_taken_as_a_whole_and_gives_up_what_it_added_before_it_waits() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    // B changes a row that it has locked before. A has locked the new entry.
    x(&mgr, b, row(1));
    x(&mgr, a, entry_key(9, 1));
    let change = update(1, 5, 9);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(b), &change, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    assert_eq!(blockers(&mgr, b), [a]);
    // What it held before stays, and nothing of the write is recorded.
    assert_eq!(
        mgr.lock_state().held_mode(b, &row(1)),
        Some(LockMode::Exclusive)
    );
    assert!(mgr.lock_state().indexes.is_empty());
    assert!(can(&mgr, c, entry_key(5, 1), LockMode::Exclusive));
    mgr.release_all(a);
    assert!(granted(&slot));
    done(resume(&mgr, &mut request));
    // Both entries are locked implicitly now.
    assert!(!can(&mgr, c, entry_key(5, 1), LockMode::Shared));
    assert!(!can(&mgr, c, entry_key(9, 1), LockMode::Shared));
    assert!(mgr.holds(b, &entry_key(9, 1), LockMode::Exclusive));
    release(&mgr, &[b, c]);
}

#[test]
fn either_the_scan_sees_the_entry_or_the_writer_sees_the_range() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    let entries = Scan {
        index: SECONDARY,
        lower: Bound::Included(k(5)),
        upper: Bound::Excluded(k(6)),
        gap_from: Bound::Excluded(k(4)),
        gap_to: Bound::Excluded(k(7)),
        keys: Some(Vec::new()),
        ..Scan::all(&[])
    };
    // The writer first: the scan finds the entry, though the caller has not read it.
    write(&mgr, a, &insert(1, &[5]));
    let mut run = ScanRun::new(owner(b), entries.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [a]);
    mgr.release_all(a);
    assert!(granted(&slot));
    assert_eq!(
        done(resume(&mgr, &mut run)).end,
        ScanEnd::Waited(entry_key(5, 1))
    );
    mgr.release_all(b);
    // The scan first: the writer finds the range.
    assert_eq!(scan(&mgr, b, &entries).end, ScanEnd::Complete);
    let new = insert(1, &[5]);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(a), &new, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    assert_eq!(blockers(&mgr, a), [b]);
    // Waiting for ranges, it blocks nobody: it has given up the new key.
    assert_eq!(mgr.held_locks(a), 0);
    let [c] = txs(&mgr);
    assert!(can(&mgr, c, row(1), LockMode::Exclusive));
    mgr.release_all(b);
    assert!(granted(&slot));
    done(resume(&mgr, &mut request));
    release(&mgr, &[a, c]);
}

#[test]
fn duplicates_are_looked_for_before_ranges_are_waited_for() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[]));
    let mut new = insert(25, &[7]);
    new.unique = vec![(1, k(7))];
    let unique = LockKey::UniqueKey {
        table_id: 1,
        index_id: 1,
        key: k(7),
    };
    let mut taken = Taken::default();
    // The first stage takes the new keys and does not look at ranges.
    let mut keys = WriteRequest::new(owner(b), &new, WriteStage::NewKeys, &mut taken);
    done(start(&mgr, &mut keys));
    assert!(mgr.holds(b, &row(25), LockMode::Exclusive));
    assert!(mgr.holds(b, &unique, LockMode::Exclusive));
    // A `REPLACE` that met a row gives them up before it waits for that row.
    mgr.give_back(b, &mut taken);
    assert_eq!(mgr.held_locks(b), 0);
    let mut keys = WriteRequest::new(owner(b), &new, WriteStage::NewKeys, &mut taken);
    done(start(&mgr, &mut keys));
    // Then the whole write: before it waits for the range it gives up the keys of both stages.
    let mut all = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut all));
    assert_eq!(mgr.held_locks(b), 0);
    assert!(can(&mgr, c, unique.clone(), LockMode::Exclusive));
    mgr.release_all(a);
    assert!(granted(&slot));
    done(resume(&mgr, &mut all));
    assert!(mgr.holds(b, &unique, LockMode::Exclusive));
    release(&mgr, &[b, c]);
}

#[test]
fn a_key_from_the_queue_is_released_like_any_other_if_the_next_check_fails() {
    let mgr = RowLockManager::new();
    let [a, b, c, d] = txs(&mgr);
    x(&mgr, a, row(1));
    scan(&mgr, d, &Scan::between(1, 2, 2, 3, &[]));
    // B's row has the key that A holds and an entry that will meet a lock.
    let new = insert(1, &[5]);
    x(&mgr, c, entry_key(5, 1));
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    let mut next = point(d, row(1), LockMode::Exclusive);
    let behind = waits(start(&mgr, &mut next));
    assert_eq!(blockers(&mgr, d), [a, b]);
    mgr.release_all(a);
    assert!(granted(&slot) && waiting(&behind));
    // The entry is in the way: B gives the row back, so D gets it.
    let again = waits(resume(&mgr, &mut request));
    assert!(granted(&behind));
    assert_eq!(done(resume(&mgr, &mut next)), AcquireResult::NewlyAcquired);
    assert_eq!(blockers(&mgr, b), [c]);
    assert_eq!(mgr.held_locks(b), 0);
    give_up_waiting(&mgr, &again);
    release(&mgr, &[b, c, d]);
}

#[test]
fn a_scan_locks_up_to_the_first_key_in_the_way_and_the_gap_before_it() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    x(&mgr, a, row(30));
    let all = Scan::between(10, 20, 40, 50, &[20, 30, 40]);
    let mut run = ScanRun::new(owner(b), all.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [a]);
    // All before 30 is locked, the gap in front of it too, and nothing behind it.
    assert!(!can(&mgr, c, row(20), LockMode::Shared));
    for (pk, inserts) in [(15, false), (25, false), (31, true), (45, true)] {
        assert_eq!(may_insert(&mgr, c, pk), inserts, "{pk}");
    }
    assert!(can(&mgr, c, row(40), LockMode::Exclusive));
    mgr.release_all(a);
    assert!(granted(&slot));
    // A scan that had to wait returns as soon as it has the key.
    let scanned = done(resume(&mgr, &mut run));
    assert_eq!(scanned.end, ScanEnd::Waited(row(30)));
    assert_eq!(scanned.locked, 1);
    assert_eq!(scanned.taken, [(row(30), AcquireResult::NewlyAcquired)]);
    assert!(can(&mgr, c, row(40), LockMode::Exclusive));
    assert_eq!(scan(&mgr, b, &all).end, ScanEnd::Complete);
    assert!(!can(&mgr, c, row(40), LockMode::Shared));
    release(&mgr, &[a, b, c]);
}

#[test]
fn nowait_fails_and_skip_locked_leaves_out_what_is_behind_the_previous_key() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    x(&mgr, a, row(30));
    let mut all = Scan::between(10, 20, 40, 50, &[20, 30, 40]);
    all.on_conflict = OnConflict::Fail;
    let scanned = scan(&mgr, b, &all);
    assert_eq!(scanned.end, ScanEnd::Blocked(Some(row(30))));
    assert_eq!(scanned.locked, 1);
    assert!(!can(&mgr, c, row(20), LockMode::Shared) && !may_insert(&mgr, c, 25));
    mgr.release_all(b);

    all.on_conflict = OnConflict::Skip;
    let scanned = scan(&mgr, b, &all);
    assert_eq!(scanned.end, ScanEnd::Complete);
    assert_eq!((scanned.skipped, scanned.locked), (vec![1], 3));
    // `(20, 30]` is left out.
    for (pk, inserts) in [(15, false), (25, true), (31, false), (45, false)] {
        assert_eq!(may_insert(&mgr, c, pk), inserts, "{pk}");
    }
    assert!(!can(&mgr, c, row(40), LockMode::Shared));
    mgr.release_all(b);

    // Backwards it is the other way around.
    all.reverse = true;
    all.keys = Some(vec![k(40), k(30), k(20)]);
    let scanned = scan(&mgr, b, &all);
    assert_eq!((scanned.skipped, scanned.locked), (vec![1], 3));
    for (pk, inserts) in [(15, false), (31, true), (45, false)] {
        assert_eq!(may_insert(&mgr, c, pk), inserts, "{pk}");
    }
    assert!(!may_insert(&mgr, c, 25));
    release(&mgr, &[a, b, c]);
}

#[test]
fn in_a_secondary_index_the_row_lock_follows_the_entry() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    x(&mgr, a, row(2));
    let entries = Scan {
        index: SECONDARY,
        lower: Bound::Included(k(5)),
        upper: Bound::Excluded(k(6)),
        gap_from: Bound::Unbounded,
        gap_to: Bound::Excluded(entry(7, 9)),
        keys: Some(vec![entry(5, 1), entry(5, 2), entry(5, 3)]),
        rows: Some(vec![k(1), k(2), k(3)]),
        ..Scan::all(&[])
    };
    let mut run = ScanRun::new(owner(b), entries.request());
    let slot = waits(start(&mgr, &mut run));
    // The first entry and its row, the second entry, and not its row nor the third entry.
    assert!(mgr.holds(b, &row(1), LockMode::Exclusive));
    assert!(!can(&mgr, c, entry_key(5, 2), LockMode::Shared));
    assert!(can(&mgr, c, entry_key(5, 3), LockMode::Exclusive));
    mgr.release_all(a);
    assert!(granted(&slot));
    let scanned = done(resume(&mgr, &mut run));
    assert_eq!(scanned.end, ScanEnd::Waited(row(2)));
    assert_eq!(scanned.locked, 1);
    assert_eq!(scan(&mgr, b, &entries).end, ScanEnd::Complete);
    assert!(mgr.holds(b, &row(3), LockMode::Exclusive));
    release(&mgr, &[a, b, c]);
}

#[test]
fn a_neighbour_that_is_locked_itself_is_waited_for_like_any_key() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    x(&mgr, a, entry_key(7, 9));
    x(&mgr, c, row(9));
    let entries = Scan {
        index: SECONDARY,
        lower: Bound::Included(k(5)),
        upper: Bound::Excluded(k(6)),
        gap_from: Bound::Unbounded,
        gap_to: Bound::Included(entry(7, 9)),
        next: Some(entry(7, 9)),
        keys: Some(vec![entry(5, 1)]),
        rows: Some(vec![k(1)]),
        ..Scan::all(&[])
    };
    let mut run = ScanRun::new(owner(b), entries.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [a]);
    mgr.release_all(a);
    assert!(granted(&slot));
    assert_eq!(
        done(resume(&mgr, &mut run)).end,
        ScanEnd::Waited(entry_key(7, 9))
    );
    // Its row is not locked, unless the scan asks for it.
    assert_eq!(scan(&mgr, b, &entries).end, ScanEnd::Complete);
    let with_row = Scan {
        next_row: Some(k(9)),
        ..entries.clone()
    };
    let mut run = ScanRun::new(owner(b), with_row.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [c]);
    mgr.release_all(c);
    assert!(granted(&slot));
    assert_eq!(done(resume(&mgr, &mut run)).end, ScanEnd::Waited(row(9)));
    let [d] = txs(&mgr);
    assert!(!can(&mgr, d, row(9), LockMode::Shared));
    assert_eq!(scan(&mgr, b, &with_row).end, ScanEnd::Complete);
    release(&mgr, &[a, b, d]);
}

#[test]
fn the_gap_of_the_extension_ends_at_a_key_that_another_has_added() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    // MySQL: A inserts 25, B reads id=22: the gap is (20, 25).
    write(&mgr, a, &insert(25, &[]));
    let missing = Scan::between(20, 22, 22, 30, &[]);
    assert_eq!(scan(&mgr, b, &missing).end, ScanEnd::Complete);
    assert!(may_insert(&mgr, c, 27));
    assert!(!may_insert(&mgr, c, 24));
    mgr.release_all(b);
    // Below the predicate as well, and also at a touched entry.
    let above = Scan::between(20, 28, 28, 30, &[]);
    scan(&mgr, b, &above);
    assert!(may_insert(&mgr, c, 24) && !may_insert(&mgr, c, 26));
    release(&mgr, &[a, b, c]);
}

#[test]
fn without_gaps_only_keys_are_locked() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    write(&mgr, a, &insert(25, &[]));
    let mut committed = Scan::between(10, 20, 30, 40, &[20, 30]);
    committed.gaps = false;
    // An uncommitted insert that the caller does not see is waited for.
    let mut run = ScanRun::new(owner(b), committed.request());
    let slot = waits(start(&mgr, &mut run));
    assert!(may_insert(&mgr, c, 15) && may_insert(&mgr, c, 22));
    assert!(mgr.lock_state().indexes.is_empty());
    mgr.release_all(a);
    assert!(granted(&slot));
    let waited = done(resume(&mgr, &mut run));
    assert_eq!(waited.end, ScanEnd::Waited(row(25)));
    assert_eq!(waited.locked, 1);
    mgr.release_key(b, &row(25));
    let scanned = scan(&mgr, b, &committed);
    assert_eq!(scanned.taken, [(row(30), AcquireResult::NewlyAcquired)]);
    assert!(may_insert(&mgr, c, 22));
    assert_eq!(mgr.held_locks(b), 2);
    release(&mgr, &[a, b, c]);
}

#[test]
fn without_keys_any_overlap_is_in_the_way() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    scan(&mgr, a, &Scan::between(30, 40, 50, 60, &[40, 50]));
    let mut unknown = Scan::between(10, 20, 45, 60, &[]);
    unknown.keys = None;
    unknown.on_conflict = OnConflict::Fail;
    assert_eq!(scan(&mgr, b, &unknown).end, ScanEnd::Blocked(None));
    // All before the overlap is granted.
    assert!(!may_insert(&mgr, c, 39));
    unknown.on_conflict = OnConflict::Wait;
    let mut run = ScanRun::new(owner(b), unknown.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [a]);
    mgr.release_all(a);
    assert!(granted(&slot));
    assert_eq!(done(resume(&mgr, &mut run)).end, ScanEnd::Complete);
    assert!(!can(&mgr, c, row(42), LockMode::Shared));
    release(&mgr, &[a, b, c]);
}

#[test]
fn a_touched_entry_becomes_a_real_lock_when_it_is_waited_for_and_an_undo_restores_it() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    // A read the entry before (statement 1) and removed it in statement 2.
    s(&mgr, a, entry_key(5, 1));
    let mut taken = Taken::default();
    let second = Owner {
        stmt: 2,
        ..owner(a)
    };
    let remove = RowWrite {
        table_id: 1,
        removed: vec![(0, entry(5, 1))],
        ..RowWrite::default()
    };
    let mut request = WriteRequest::new(second, &remove, WriteStage::All, &mut taken);
    done(start(&mgr, &mut request));
    assert_eq!(
        mgr.lock_state().held_mode(a, &entry_key(5, 1)),
        Some(LockMode::Shared)
    );
    let mut wanted = point(b, entry_key(5, 1), LockMode::Shared);
    let slot = waits(start(&mgr, &mut wanted));
    assert_eq!(
        mgr.lock_state().held_mode(a, &entry_key(5, 1)),
        Some(LockMode::Exclusive)
    );
    // The statement fails: the entry is forgotten and A holds what it held before.
    mgr.undo_statement(a, 2, &[]);
    assert!(granted(&slot));
    assert_eq!(
        mgr.lock_state().held_mode(a, &entry_key(5, 1)),
        Some(LockMode::Shared)
    );
    assert!(mgr.lock_state().indexes.is_empty());
    release(&mgr, &[a, b]);
}

#[test]
fn undoing_a_statement_gives_up_what_it_wrote_and_keeps_the_rest() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    let first = Owner {
        stmt: 1,
        ..owner(a)
    };
    let second = Owner {
        stmt: 2,
        ..owner(a)
    };
    let mut kept = Taken::default();
    let one = insert(10, &[1]);
    done(start(
        &mgr,
        &mut WriteRequest::new(first, &one, WriteStage::All, &mut kept),
    ));
    let range = Scan::between(40, 50, 50, 60, &[50]);
    let mut run = ScanRun::new(second, range.request());
    done(start(&mgr, &mut run));
    let mut taken = Taken::default();
    let two = insert(20, &[2]);
    done(start(
        &mgr,
        &mut WriteRequest::new(second, &two, WriteStage::All, &mut taken),
    ));
    let mut waiter = point(b, row(20), LockMode::Shared);
    let slot = waits(start(&mgr, &mut waiter));
    let mut entry_waiter = point(c, entry_key(2, 20), LockMode::Shared);
    let entry_slot = waits(start(&mgr, &mut entry_waiter));
    let gap = Gap {
        table_id: 1,
        index: LockIndex::Clustered,
        from: Bound::Excluded(k(10)),
        to: Bound::Excluded(k(50)),
        around: k(20),
    };
    mgr.undo_statement(a, 2, std::slice::from_ref(&gap));
    assert!(granted(&slot) && granted(&entry_slot));
    // The statement before keeps its row and entry, the scan of this one stays.
    assert!(mgr.holds(a, &row(10), LockMode::Exclusive));
    assert!(mgr.holds(a, &entry_key(1, 10), LockMode::Exclusive));
    assert!(mgr.holds(a, &row(50), LockMode::Exclusive));
    assert!(!mgr.holds(a, &entry_key(2, 20), LockMode::Shared));
    // The gap around the key that is gone again.
    assert!(!may_insert(&mgr, b, 20) && !may_insert(&mgr, b, 11));
    assert!(may_insert(&mgr, b, 9));
    release(&mgr, &[a, b, c]);
}

#[test]
fn a_row_lock_of_a_missing_row_becomes_a_gap_lock() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    let gap = Gap {
        table_id: 1,
        index: LockIndex::Clustered,
        from: Bound::Excluded(k(10)),
        to: Bound::Excluded(k(30)),
        around: k(20),
    };
    let taken = x(&mgr, a, row(20));
    let mut waiter = point(b, row(20), LockMode::Exclusive);
    let slot = waits(start(&mgr, &mut waiter));
    mgr.gap_lock(owner(a), Some(&gap), Some((&row(20), taken)))
        .unwrap();
    assert!(granted(&slot));
    assert!(!may_insert(&mgr, b, 20) && may_insert(&mgr, b, 30));
    // Two hold the gap, and each one's insert waits for the other: MySQL's 1213.
    mgr.release_key(b, &row(20));
    mgr.gap_lock(owner(b), Some(&gap), None).unwrap();
    let (first, second) = (insert(15, &[]), insert(16, &[]));
    let (mut one, mut two) = (Taken::default(), Taken::default());
    let mut request = WriteRequest::new(owner(a), &first, WriteStage::All, &mut one);
    let waiting_a = waits(start(&mgr, &mut request));
    let mut request = WriteRequest::new(owner(b), &second, WriteStage::All, &mut two);
    let error = start(&mgr, &mut request).err().expect("a deadlock");
    assert_eq!(error.errno, 1213);
    mgr.release_all(b);
    assert!(granted(&waiting_a));
    // Given back without a gap, as under `READ COMMITTED`.
    let taken = x(&mgr, c, row(40));
    mgr.gap_lock(owner(c), None, Some((&row(40), taken)))
        .unwrap();
    assert_eq!(mgr.held_locks(c), 0);
    release(&mgr, &[a, b, c]);
}

#[test]
fn a_range_granted_over_a_waiting_write_is_an_edge_that_its_owner_closes() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    let gap = |mgr: &RowLockManager, tx| {
        scan(mgr, tx, &Scan::between(10, 20, 20, 30, &[]));
    };
    gap(&mgr, a);
    x(&mgr, c, row(1));
    x(&mgr, b, row(2));
    s(&mgr, b, row(3));
    let new = insert(25, &[]);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    assert_eq!(blockers(&mgr, b), [a]);
    // C's range is granted while B waits, and B waits for C too then.
    gap(&mgr, c);
    assert_eq!(blockers(&mgr, b), [a, c]);
    mgr.release_all(a);
    assert!(waiting(&slot));
    let mut wanted = point(c, row(2), LockMode::Exclusive);
    // The circle closes when C waits, and its search finds it. Both weigh the same: C is it.
    let error = start(&mgr, &mut wanted).err().expect("a deadlock");
    assert_eq!(error.errno, 1213);
    mgr.release_all(c);
    assert!(granted(&slot));
    release(&mgr, &[b]);
}

#[test]
fn the_victim_is_the_lightest_by_rows_changed_and_lock_kinds() {
    // What MySQL 8.4 does: rows changed plus lock structures; on a tie the one that closes the
    // circle, and else the one next to it among those that wait for it.
    let run = |rows: [u64; 3], extra: [bool; 3]| {
        let mgr = RowLockManager::new();
        let ids: [u64; 3] = txs(&mgr);
        for (i, &tx) in ids.iter().enumerate() {
            x(&mgr, tx, row(i as u8));
            if extra[i] {
                // Another kind of lock, however many keys.
                s(&mgr, tx, row(10 + i as u8));
                s(&mgr, tx, entry_key(1, 10 + i as u8));
            }
        }
        let slots: Vec<_> = (0..3)
            .map(|i| {
                let owner = Owner {
                    rows_changed: rows[i],
                    ..owner(ids[i])
                };
                let mut request =
                    PointRequest::new(owner, row((i as u8 + 1) % 3), LockMode::Exclusive, true);
                start(&mgr, &mut request)
            })
            .collect();
        let victim = slots
            .into_iter()
            .enumerate()
            .find_map(|(i, step)| match step {
                Err(_) => Some(i),
                Ok(step) => victim(&waits(Ok(step))).then_some(i),
            });
        // Slots are looked at after the last request only.
        let victim = victim.unwrap_or_else(|| {
            let st = mgr.lock_state();
            (0..3).find(|&i| !st.waiting.contains_key(&ids[i])).unwrap()
        });
        for tx in ids {
            mgr.release_all(tx);
        }
        assert_empty(&mgr);
        victim
    };
    // All alike: the third closes the circle.
    assert_eq!(run([0, 0, 0], [false; 3]), 2);
    // The closer is heavy, the others are alike: the one that waits for the closer.
    assert_eq!(run([0, 0, 3], [false; 3]), 1);
    assert_eq!(run([1, 1, 1], [false, false, true]), 1);
    assert_eq!(run([0, 5, 5], [false; 3]), 0);
    // Rows count one each, lock kinds one each.
    assert_eq!(run([2, 0, 0], [false; 3]), 2);
    assert_eq!(run([2, 1, 3], [false; 3]), 1);
    assert_eq!(run([0, 0, 1], [true, false, false]), 1);
}

#[test]
fn a_claim_waits_for_ranges_and_others_wait_for_it() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[]));
    let mut claim = ClaimRequest {
        owner: owner(b),
        table_id: 1,
    };
    let slot = waits(start(&mgr, &mut claim));
    assert_eq!(blockers(&mgr, b), [a]);
    // It does not keep the claim while it waits.
    assert_eq!(x(&mgr, c, row(1)), AcquireResult::NewlyAcquired);
    mgr.release_all(a);
    assert!(granted(&slot));
    assert_eq!(done(resume(&mgr, &mut claim)), [row(1)]);
    // Point requests, scans and writes of others wait for it.
    let mut wanted = point(a, row(2), LockMode::Shared);
    let one = waits(start(&mgr, &mut wanted));
    let [d, e] = txs(&mgr);
    let all = Scan::all(&[]);
    let mut run = ScanRun::new(owner(d), all.request());
    let two = waits(start(&mgr, &mut run));
    let new = insert(3, &[]);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(e), &new, WriteStage::All, &mut taken);
    let three = waits(start(&mgr, &mut request));
    for tx in [a, d, e] {
        assert_eq!(blockers(&mgr, tx), [b]);
    }
    // What is held stays usable.
    assert_eq!(x(&mgr, c, row(1)), AcquireResult::AlreadyHeld);
    mgr.release_claim(b, 1);
    assert!(granted(&one) && granted(&two) && granted(&three));
    assert_eq!(
        done(resume(&mgr, &mut wanted)),
        AcquireResult::NewlyAcquired
    );
    done(resume(&mgr, &mut request));
    // The scan meets the row of C.
    let slot = waits(resume(&mgr, &mut run));
    give_up_waiting(&mgr, &slot);
    release(&mgr, &[a, b, c, d, e]);
}

#[test]
fn each_key_and_each_interval_counts_against_the_limit() {
    let mgr = RowLockManager::with_max_locks_per_tx(3);
    let [a] = txs(&mgr);
    x(&mgr, a, row(1));
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[20]));
    assert_eq!(mgr.held_locks(a), 3);
    let mut more = point(a, row(2), LockMode::Shared);
    assert_eq!(start(&mgr, &mut more).err().unwrap().errno, 1206);
    let far = Scan::between(40, 50, 50, 60, &[50]);
    let mut run = ScanRun::new(owner(a), far.request());
    assert_eq!(start(&mgr, &mut run).err().unwrap().errno, 1206);
    let new = insert(70, &[]);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(a), &new, WriteStage::All, &mut taken);
    assert_eq!(start(&mgr, &mut request).err().unwrap().errno, 1206);
    // A touched entry is no lock of its own: the limit is for what is locked as such.
    let remove = RowWrite {
        table_id: 1,
        old_row: Some(k(1)),
        removed: vec![(0, entry(1, 1))],
        ..RowWrite::default()
    };
    write(&mgr, a, &remove);
    release(&mgr, &[a]);
}

#[test]
fn a_commit_that_is_not_published_is_noted_for_touched_entries_too() {
    let mgr = RowLockManager::new();
    let [a] = txs(&mgr);
    write(&mgr, a, &insert(1, &[5]));
    mgr.release_all_after_commit(a, 9);
    assert_eq!(mgr.released_by_commit(&row(1)), 9);
    assert_eq!(mgr.released_by_commit(&entry_key(5, 1)), 9);
    assert_empty(&mgr);
}

#[test]
fn a_new_row_of_a_table_without_a_primary_key_is_a_touched_entry() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    let heap = RowWrite {
        table_id: 1,
        new_row: Some(NewRow {
            key: Key::from([0xFF, 1]),
            implicit: true,
        }),
        ..RowWrite::default()
    };
    write(&mgr, a, &heap);
    assert_eq!(mgr.held_locks(a), 0);
    // A scan of all of the table meets it, though its caller has not read it.
    let all = Scan::all(&[]);
    let mut run = ScanRun::new(owner(b), all.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, b), [a]);
    mgr.release_all(a);
    assert!(granted(&slot));
    mgr.release_all(b);
    // And behind a range up to infinity it waits.
    scan(&mgr, b, &all);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(a), &heap, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    mgr.release_all(b);
    assert!(granted(&slot));
    done(resume(&mgr, &mut request));
    release(&mgr, &[a, b]);
}

#[test]
fn all_waits_for_one_row_share_one_deadline() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    scan(&mgr, a, &Scan::all(&[]));
    let mut wait = LockWait::new(Duration::from_millis(60), None);
    let new = insert(1, &[]);
    let mut taken = Taken::default();
    let started = std::time::Instant::now();
    for _ in 0..2 {
        let error = mgr
            .write_row(owner(b), &new, WriteStage::All, &mut taken, &mut wait)
            .unwrap_err();
        assert_eq!(error.errno, 1205);
    }
    assert!(started.elapsed() < Duration::from_millis(110));
    assert!(wait.waited && wait.waited_us >= 50_000);
    assert_eq!(wait.waited_for, Some(row(1)));
    assert_eq!(mgr.metrics().lock_wait_timeouts, 2);
    release(&mgr, &[a, b]);
}

#[test]
fn a_cancelled_scan_leaves_its_queue() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    x(&mgr, a, row(1));
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let all = Scan::all(&[1]);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let mut wait = LockWait::new(LONG, Some(&cancel));
            mgr.scan(owner(b), all.request(), &mut wait)
        });
        while mgr.metrics().active_waiters == 0 {
            std::thread::yield_now();
        }
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(waiting.join().unwrap().unwrap_err().errno, 1317);
    });
    assert_eq!(mgr.metrics().active_waiters, 0);
    release(&mgr, &[a, b]);
}

#[test]
fn a_point_read_can_tell_when_only_ranges_are_in_the_way() {
    let mgr = RowLockManager::new();
    let [a, b, c] = txs(&mgr);
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[20]));
    let exclusive = LockMode::Exclusive;
    assert!(mgr.blocked_only_by_ranges(b, &row(20), exclusive));
    // Not in the way at all, or the lock is held already.
    assert!(!mgr.blocked_only_by_ranges(b, &row(25), exclusive));
    assert!(!mgr.blocked_only_by_ranges(a, &row(20), exclusive));
    // Another holds the row too: it has to be waited for.
    s(&mgr, c, row(40));
    assert!(!mgr.blocked_only_by_ranges(b, &row(40), exclusive));
    mgr.release_all(a);
    assert!(!mgr.blocked_only_by_ranges(b, &row(20), exclusive));
    release(&mgr, &[b, c]);
}

#[test]
fn a_gap_is_a_lock_that_counts_against_the_limit() {
    let mgr = RowLockManager::with_max_locks_per_tx(1);
    let [a] = txs(&mgr);
    let taken = x(&mgr, a, row(1));
    let gap = Gap {
        table_id: 1,
        index: LockIndex::Clustered,
        from: Bound::Excluded(k(10)),
        to: Bound::Excluded(k(30)),
        around: k(20),
    };
    let error = mgr.gap_lock(owner(a), Some(&gap), None).unwrap_err();
    assert_eq!(error.errno, 1206);
    // Without a gap the row is just given back.
    mgr.gap_lock(owner(a), None, Some((&row(1), taken)))
        .unwrap();
    mgr.gap_lock(owner(a), Some(&gap), None).unwrap();
    assert_eq!(mgr.held_locks(a), 1);
    release(&mgr, &[a]);
}

#[test]
fn everyone_who_waits_is_in_the_snapshot_of_waits() {
    let mgr = RowLockManager::new();
    let [a, b, c, d, e] = txs(&mgr);
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[20]));
    // A write and a scan that wait for a range, in no queue.
    let new = insert(25, &[]);
    let mut taken = Taken::default();
    let mut write = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
    waits(start(&mgr, &mut write));
    let mut unknown = Scan::between(10, 20, 20, 30, &[]);
    unknown.keys = None;
    let mut run = ScanRun::new(owner(c), unknown.request());
    waits(start(&mgr, &mut run));
    // A claim that waits for ranges.
    let mut claim = ClaimRequest {
        owner: owner(d),
        table_id: 1,
    };
    waits(start(&mgr, &mut claim));
    let shown = |mgr: &RowLockManager| {
        let mut edges: Vec<(u64, u64, u32)> = (mgr.snapshot_lock_waits(100).iter())
            .map(|w| (w.requesting_tx_id, w.blocking_tx_id, w.table_id))
            .collect();
        edges.sort_unstable();
        edges
    };
    let mut expected = vec![(b, a, 1), (c, a, 1), (d, a, 1), (d, c, 1)];
    // C has locked the gap before the range of A, which is in the way of the claim too.
    assert_eq!(shown(&mgr), expected);
    // Whoever waits for a claim to go.
    let other = RowLockManager::new();
    let [f, g] = txs(&other);
    other.claim_table(f, 1, LONG, None).unwrap();
    let mut wanted = point(g, row(1), LockMode::Shared);
    waits(start(&other, &mut wanted));
    assert_eq!(shown(&other), [(g, f, 1)]);
    expected.clear();
    for tx in [b, c, d, a, e] {
        mgr.release_all(tx);
    }
    assert_eq!(shown(&mgr), expected);
    assert_empty(&mgr);
}

#[test]
fn after_a_release_of_all_the_transaction_goes_on() {
    // As `ROLLBACK TO` a savepoint from before the transaction first used a table does.
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    write(&mgr, a, &insert(1, &[5]));
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[20]));
    let mut wanted = point(b, row(20), LockMode::Exclusive);
    let slot = waits(start(&mgr, &mut wanted));
    mgr.release_all(a);
    assert!(granted(&slot));
    assert_eq!(mgr.held_locks(a), 0);
    assert_eq!(x(&mgr, a, row(1)), AcquireResult::NewlyAcquired);
    write(&mgr, a, &insert(2, &[6]));
    release(&mgr, &[a, b]);
}

#[test]
fn snapshots_name_ranges_gaps_and_waiting_inserts() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    scan(&mgr, a, &Scan::between(10, 20, 20, 30, &[20]));
    let new = insert(25, &[]);
    let mut taken = Taken::default();
    let mut request = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
    let slot = waits(start(&mgr, &mut request));
    let locks = mgr.snapshot_active_locks(100);
    let shown: Vec<_> = locks
        .iter()
        .map(|l| (l.tx_id, l.shape, l.pk_display.as_str(), l.status))
        .collect();
    assert_eq!(
        shown,
        [
            (a, LockShape::Gap, "(0a,1e)", "GRANTED"),
            (a, LockShape::NextKey, "[14,14]", "GRANTED"),
            (b, LockShape::InsertIntention, "19", "WAITING"),
        ]
    );
    assert_eq!(mgr.snapshot_active_locks(2).len(), 2);
    let waits = mgr.snapshot_lock_waits(100);
    assert_eq!(waits.len(), 1);
    assert_eq!((waits[0].requesting_tx_id, waits[0].blocking_tx_id), (b, a));
    assert_eq!(waits[0].pk_display, "19");
    give_up_waiting(&mgr, &slot);
    release(&mgr, &[a, b]);
}

#[test]
fn a_range_over_the_range_of_another_gets_only_the_gap() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    // Row 7 was committed after `a` read; `b` has locked it.
    scan(&mgr, b, &Scan::between(5, 6, 10, 11, &[7]));
    let stale = Scan::between(0, 1, 10, 11, &[5]);
    assert_eq!(scan(&mgr, a, &stale).end, ScanEnd::Complete);
    assert!(mgr.holds(a, &row(5), LockMode::Exclusive));
    assert!(!mgr.holds(a, &row(7), LockMode::Shared));
    assert!(!may_insert(&mgr, b, 8));
    // It reads again, finds the row, and has to ask for it.
    let fresh = Scan::between(0, 1, 10, 11, &[5, 7]);
    let mut run = ScanRun::new(owner(a), fresh.request());
    let slot = waits(start(&mgr, &mut run));
    assert_eq!(blockers(&mgr, a), [b]);
    mgr.release_all(b);
    assert!(granted(&slot));
    let end = done(resume(&mgr, &mut run)).end;
    assert_eq!(end, ScanEnd::Waited(row(7)));
    release(&mgr, &[a, b]);
}

#[test]
fn a_row_written_under_an_own_range_is_recorded() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    scan(&mgr, a, &Scan::between(0, 1, 10, 11, &[7]));
    let old = RowWrite {
        table_id: 1,
        old_row: Some(k(7)),
        ..RowWrite::default()
    };
    write(&mgr, a, &old);
    assert!(mgr.write_locked_by_other(b, &row(7)));
    mgr.release_all_after_commit(a, 42);
    assert_eq!(mgr.released_by_commit(&row(7)), 42);
    release(&mgr, &[a, b]);
}

#[test]
fn a_lock_made_from_a_touched_entry_goes_with_the_last_touch() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    let new = insert(1, &[5]);
    let mut first = write(&mgr, a, &new);
    let mut second = write(&mgr, a, &new);
    assert_eq!(mgr.lock_state().txs[&a].touched[0].2.len(), 1);
    let mut wanted = point(b, entry_key(5, 1), LockMode::Shared);
    let slot = waits(start(&mgr, &mut wanted));
    mgr.give_back(a, &mut second);
    assert!(waiting(&slot));
    mgr.give_back(a, &mut first);
    assert!(granted(&slot));
    release(&mgr, &[a, b]);

    // What was held before stays, in its mode.
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    s(&mgr, a, entry_key(5, 1));
    let mut taken = write(&mgr, a, &insert(1, &[5]));
    let mut wanted = point(b, entry_key(5, 1), LockMode::Shared);
    let slot = waits(start(&mgr, &mut wanted));
    mgr.give_back(a, &mut taken);
    assert!(granted(&slot));
    assert!(mgr.holds(a, &entry_key(5, 1), LockMode::Shared));
    assert!(!mgr.holds(a, &entry_key(5, 1), LockMode::Exclusive));
    release(&mgr, &[a, b]);
}

#[test]
fn an_entry_that_is_only_touched_any_more_is_handed_on_at_the_end() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    write(&mgr, a, &insert(1, &[5]));
    let mut wanted = point(b, entry_key(5, 1), LockMode::Shared);
    let slot = waits(start(&mgr, &mut wanted));
    mgr.release_key(a, &entry_key(5, 1));
    assert!(waiting(&slot));
    mgr.release_all(a);
    assert!(granted(&slot));
    release(&mgr, &[a, b]);
}

#[test]
fn a_gap_lock_forgets_the_reference_that_looked() {
    let mgr = RowLockManager::with_max_locks_per_tx(2);
    let [a] = txs(&mgr);
    let (taken, _) = mgr.acquire_reference(a, row(9), Duration::ZERO, None);
    let gap = Gap {
        table_id: 1,
        index: LockIndex::Clustered,
        from: Bound::Unbounded,
        to: Bound::Unbounded,
        around: k(9),
    };
    mgr.gap_lock(owner(a), Some(&gap), Some((&row(9), taken.unwrap())))
        .unwrap();
    assert!(mgr.lock_state().reference_keys.is_empty());
    // The gap is of the mode of the lock that looked.
    assert_eq!(mgr.snapshot_active_locks(10)[0].mode, LockMode::Shared);
    release(&mgr, &[a]);
}

#[test]
fn a_duplicate_under_a_foreign_range_is_waited_for() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    scan(&mgr, a, &Scan::between(0, 1, 10, 11, &[7]));
    let mut taken = Taken::default();
    let new = insert(7, &[]);
    let mut request = WriteRequest::new(owner(b), &new, WriteStage::NewKeys, &mut taken);
    done(start(&mgr, &mut request));
    let mut duplicate = point(b, row(7), LockMode::Shared);
    let slot = waits(start(&mgr, &mut duplicate));
    assert_eq!(blockers(&mgr, b), [a]);
    mgr.release_all(a);
    assert!(granted(&slot));
    release(&mgr, &[a, b]);
}

#[test]
fn snapshots_tell_the_mode_of_a_gap_and_where_an_insert_waits() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    let shared = Scan {
        mode: LockMode::Shared,
        ..Scan::between(10, 20, 20, 30, &[20])
    };
    scan(&mgr, a, &shared);
    let shape_and_mode = |tx: u64| -> Vec<(LockShape, LockMode)> {
        let locks = mgr.snapshot_active_locks(100).into_iter();
        (locks.filter(|l| l.tx_id == tx))
            .map(|l| (l.shape, l.mode))
            .collect()
    };
    assert_eq!(
        shape_and_mode(a),
        [
            (LockShape::Gap, LockMode::Shared),
            (LockShape::NextKey, LockMode::Shared),
        ]
    );
    for (last, shape) in [
        (vec![], LockShape::InsertIntention),
        (vec![LockIndex::Clustered], LockShape::InsertAtEnd),
    ] {
        let new = RowWrite {
            last,
            ..insert(25, &[])
        };
        let mut taken = Taken::default();
        let mut request = WriteRequest::new(owner(b), &new, WriteStage::All, &mut taken);
        let slot = waits(start(&mgr, &mut request));
        assert_eq!(shape_and_mode(b), [(shape, LockMode::Exclusive)]);
        give_up_waiting(&mgr, &slot);
    }
    release(&mgr, &[a, b]);
}

#[test]
fn a_grant_that_comes_as_the_time_runs_out_counts() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    x(&mgr, a, row(1));
    let slot = waits(start(&mgr, &mut point(b, row(1), LockMode::Exclusive)));
    std::thread::scope(|scope| {
        let mut st = mgr.lock_state();
        // The sleeper runs out of time and then finds the state taken.
        let sleeper = scope.spawn(|| {
            let mut wait = LockWait::new(Duration::ZERO, None);
            mgr.sleep(&slot, &mut wait)
        });
        std::thread::sleep(Duration::from_millis(50));
        let mut wake = Vec::new();
        st.release_one(a, &row(1), &mut wake);
        drop(st);
        super::wait::notify(wake);
        assert!(sleeper.join().unwrap().is_ok());
    });
    assert_eq!(mgr.metrics().lock_wait_timeouts, 0);
    release(&mgr, &[a, b]);
}

#[test]
fn a_wait_is_counted_once_and_a_victim_that_never_slept_not_at_all() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    x(&mgr, a, row(1));
    x(&mgr, b, row(2));
    waits(start(&mgr, &mut point(b, row(1), LockMode::Exclusive)));
    assert_eq!(mgr.metrics().total_lock_waits, 1);
    let mut closing = point(a, row(2), LockMode::Exclusive);
    assert_eq!(start(&mgr, &mut closing).err().unwrap().errno, 1213);
    assert_eq!(mgr.metrics().total_lock_waits, 1);
    release(&mgr, &[a, b]);
}

#[test]
fn a_scan_without_gaps_is_held_to_the_limit() {
    let mgr = RowLockManager::with_max_locks_per_tx(3);
    let [a] = txs(&mgr);
    let keys = Scan {
        gaps: false,
        ..Scan::all(&[1, 2, 3, 4])
    };
    let mut run = ScanRun::new(owner(a), keys.request());
    assert_eq!(start(&mgr, &mut run).err().unwrap().errno, 1206);
    assert_eq!(mgr.held_locks(a), 3);
    release(&mgr, &[a]);
}

#[test]
fn a_point_read_does_not_look_for_a_row_of_a_claimed_table() {
    let mgr = RowLockManager::new();
    let [a, b] = txs(&mgr);
    done(start(
        &mgr,
        &mut ClaimRequest {
            owner: owner(b),
            table_id: 1,
        },
    ));
    scan(&mgr, b, &Scan::between(10, 20, 20, 30, &[20]));
    assert!(!mgr.blocked_only_by_ranges(a, &row(20), LockMode::Exclusive));
    release(&mgr, &[a, b]);
}
