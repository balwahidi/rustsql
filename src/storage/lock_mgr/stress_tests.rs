//! Many threads with all kinds of requests on few keys.

use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::testing::*;
use super::*;
use crate::error::SqlError;

const THREADS: u64 = 8;
const ROWS: u8 = 12;
/// So long that a wait ends this way only if nobody woke it.
const LOST: Duration = Duration::from_secs(20);

struct Client<'a> {
    mgr: &'a RowLockManager,
    seed: u64,
    owner: Owner,
}

impl Client<'_> {
    fn below(&mut self, n: u8) -> u8 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        (self.seed % u64::from(n)) as u8
    }

    fn mode(&mut self) -> LockMode {
        if self.below(3) == 0 {
            LockMode::Exclusive
        } else {
            LockMode::Shared
        }
    }

    fn step(&mut self) -> Result<(), SqlError> {
        let mut wait = LockWait::new(LOST, None);
        let (pk, value) = (self.below(ROWS), self.below(3));
        self.owner.stmt += 1;
        let owner = self.owner;
        let tx = owner.tx_id;
        match self.below(20) {
            0..5 => {
                let mode = self.mode();
                let key = match self.below(3) {
                    0 => entry_key(value, pk),
                    _ => row(pk),
                };
                self.mgr.lock_key(owner, key, mode, &mut wait)?;
            }
            5..10 => {
                let write = match self.below(3) {
                    0 => insert(pk, &[value]),
                    1 => update(pk, value, self.below(3)),
                    _ => RowWrite {
                        table_id: 1,
                        old_row: Some(k(pk)),
                        removed: vec![(0, entry(value, pk))],
                        ..RowWrite::default()
                    },
                };
                let mut taken = Taken::default();
                if self.below(4) == 0 {
                    let stage = WriteStage::NewKeys;
                    (self.mgr).write_row(owner, &write, stage, &mut taken, &mut wait)?;
                    if self.below(4) == 0 {
                        self.mgr.give_back(tx, &mut taken);
                    }
                }
                let stage = WriteStage::All;
                (self.mgr).write_row(owner, &write, stage, &mut taken, &mut wait)?;
                self.owner.rows_changed += 1;
            }
            10..15 => {
                let hi = pk.saturating_add(self.below(4)).min(ROWS - 1);
                let keys: Vec<u8> = (pk..=hi).filter(|_| self.below(3) != 0).collect();
                let mut scan = Scan {
                    mode: self.mode(),
                    lower: Bound::Included(k(pk)),
                    upper: Bound::Included(k(hi)),
                    gap_from: match pk.checked_sub(1) {
                        Some(p) => Bound::Excluded(k(p)),
                        None => Bound::Unbounded,
                    },
                    gap_to: Bound::Excluded(k(hi + 1)),
                    gaps: self.below(4) != 0,
                    reverse: self.below(4) == 0,
                    on_conflict: match self.below(6) {
                        0 => OnConflict::Fail,
                        1 => OnConflict::Skip,
                        _ => OnConflict::Wait,
                    },
                    ..Scan::all(&keys)
                };
                if scan.reverse {
                    scan.keys.as_mut().expect("some").reverse();
                }
                if scan.gaps && self.below(5) == 0 && scan.on_conflict != OnConflict::Skip {
                    scan.keys = None;
                }
                // Again after each wait, as a statement does.
                for _ in 0..8 {
                    let scanned = self.mgr.scan(owner, scan.request(), &mut wait)?;
                    if !matches!(scanned.end, ScanEnd::Waited(_)) {
                        break;
                    }
                }
            }
            15 => {
                let gap = Gap {
                    table_id: 1,
                    index: LockIndex::Clustered,
                    from: Bound::Excluded(k(pk)),
                    to: Bound::Excluded(k(pk + 3)),
                    around: k(pk + 1),
                };
                if self.below(2) == 0 {
                    self.mgr.gap_lock(owner, Some(&gap), None)?;
                } else {
                    let from = owner.stmt.saturating_sub(u32::from(self.below(4)));
                    self.mgr.undo_statement(tx, from, &[gap]);
                }
            }
            16 if self.below(4) == 0 => {
                self.mgr.claim_table(owner, 1, LOST, None)?;
                if self.below(2) == 0 {
                    self.mgr.release_claim(tx, 1);
                }
            }
            17 => {
                let key = row(pk);
                if self
                    .mgr
                    .try_acquire_lock(owner, key.clone(), LockMode::Shared)?
                    == TryLockResult::NewlyAcquired
                {
                    self.mgr.release_key(tx, &key);
                }
            }
            18 => {
                self.mgr.snapshot_active_locks(100);
                self.mgr.snapshot_lock_waits(100);
            }
            _ => std::thread::yield_now(),
        }
        Ok(())
    }
}

#[test]
fn many_threads_never_hang_and_leave_nothing() {
    let mgr = RowLockManager::new();
    let until = Instant::now() + Duration::from_secs(3);
    let (ended, victims) = (AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (mgr, ended, victims) = (&mgr, &ended, &victims);
            scope.spawn(move || {
                let mut client = Client {
                    mgr,
                    seed: (thread + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15),
                    owner: Owner::default(),
                };
                while Instant::now() < until {
                    client.owner = Owner::from(mgr.alloc_tx_id());
                    for _ in 0..=client.below(6) {
                        if let Err(error) = client.step() {
                            assert_eq!(error.errno, 1213, "{error:?}");
                            victims.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                    let commit = u64::from(client.below(2));
                    mgr.release_all_after_commit(client.owner.tx_id, commit);
                    ended.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let metrics = mgr.metrics();
    assert_eq!(metrics.lock_wait_timeouts, 0, "a wait that nobody ended");
    assert_eq!((metrics.active_locks, metrics.active_waiters), (0, 0));
    assert!(ended.load(Ordering::Relaxed) > 100);
    assert!(metrics.total_lock_waits > 0 && victims.load(Ordering::Relaxed) > 0);
    assert_empty(&mgr);
}
