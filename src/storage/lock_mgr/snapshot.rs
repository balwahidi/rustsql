//! Bounded copies of locks and waits, for `performance_schema`.

use super::intervals::Cut;
use super::state::{LockIndex, State};
use super::wait::{Need, WaitOn};
use super::{LockKey, LockMode, RowLockManager};

/// What a lock is on, as `LOCK_MODE` of InnoDB tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockShape {
    Table,
    /// A row or entry, without the gap before it.
    Record,
    Gap,
    /// A range with the keys in it.
    NextKey,
    /// A new key that waits for the ranges over it, before a record.
    InsertIntention,
    /// The same behind all keys of the index.
    InsertAtEnd,
}

/// Block O: bounded point-in-time row for `performance_schema.data_locks`.
#[derive(Debug, Clone)]
pub struct ActiveLockSnapshot {
    pub tx_id: u64,
    pub table_id: u32,
    /// `None` for a lock on the table.
    pub index: Option<LockIndex>,
    /// Hex-encoded canonical key bytes (prefixed with `idx=<id>:` for secondary indexes), or an
    /// interval of them, truncated to <= 128 chars.
    pub pk_display: String,
    pub shape: LockShape,
    pub mode: LockMode,
    pub status: &'static str, // "GRANTED" or "WAITING"
}

/// Block O: bounded point-in-time row for `performance_schema.data_lock_waits`.
#[derive(Debug, Clone)]
pub struct LockWaitSnapshot {
    pub requesting_tx_id: u64,
    pub blocking_tx_id: u64,
    pub table_id: u32,
    pub pk_display: String,
}

const MAX_DISPLAY_LEN: usize = 128;

/// Appends `raw` in hex, as much of it as leaves the text within `max` characters.
fn push_hex(out: &mut String, raw: &[u8], max: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let room = max.saturating_sub(out.len());
    let (encode_len, truncated) = if raw.len() <= room / 2 {
        (raw.len(), false)
    } else {
        (room.saturating_sub(2) / 2, true)
    };
    for &b in &raw[..encode_len] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if truncated {
        out.push_str("..");
    }
}

fn index_prefix(index_id: Option<u32>) -> String {
    index_id.map_or_else(String::new, |id| format!("idx={id}:"))
}

pub(super) fn lock_key_display(key: &LockKey) -> (u32, String) {
    let (table_id, index_id, raw) = match key {
        LockKey::PrimaryRow { table_id, key } => (*table_id, None, &key[..]),
        LockKey::UniqueKey {
            table_id,
            index_id,
            key,
        }
        | LockKey::Entry {
            table_id,
            index_id,
            key,
        } => (*table_id, Some(*index_id), &key[..]),
        LockKey::Table { table_id } | LockKey::NewKeys { table_id } => (*table_id, None, &[][..]),
    };
    let mut out = index_prefix(index_id);
    out.reserve((raw.len() * 2).min(MAX_DISPLAY_LEN));
    push_hex(&mut out, raw, MAX_DISPLAY_LEN);
    debug_assert!(out.len() <= MAX_DISPLAY_LEN);
    (table_id, out)
}

fn key_index(key: &LockKey) -> Option<LockIndex> {
    match key {
        LockKey::PrimaryRow { .. } => Some(LockIndex::Clustered),
        LockKey::Entry { index_id, .. } | LockKey::UniqueKey { index_id, .. } => {
            Some(LockIndex::Secondary(*index_id))
        }
        LockKey::Table { .. } | LockKey::NewKeys { .. } => None,
    }
}

fn shape_of(key: &LockKey) -> LockShape {
    match key {
        LockKey::Table { .. } | LockKey::NewKeys { .. } => LockShape::Table,
        _ => LockShape::Record,
    }
}

/// `(lo, hi]` and the like.
fn interval_display(index: LockIndex, lo: &Cut, hi: &Cut) -> String {
    let mut out = index_prefix(match index {
        LockIndex::Clustered => None,
        LockIndex::Secondary(id) => Some(id),
    });
    match lo {
        Cut::Start | Cut::End => out.push_str("(-inf"),
        Cut::At(key, after) => {
            out.push(if *after { '(' } else { '[' });
            let max = (out.len() + MAX_DISPLAY_LEN) / 2;
            push_hex(&mut out, key, max);
        }
    }
    out.push(',');
    match hi {
        Cut::End | Cut::Start => out.push_str("+inf)"),
        Cut::At(key, after) => {
            push_hex(&mut out, key, MAX_DISPLAY_LEN - 1);
            out.push(if *after { ']' } else { ')' });
        }
    }
    debug_assert!(out.len() <= MAX_DISPLAY_LEN);
    out
}

impl State {
    /// All locks and waiting requests, until `add` says that it has enough.
    fn visit_locks(&self, add: &mut dyn FnMut(ActiveLockSnapshot) -> bool) {
        for (key, entry) in &self.locks {
            let (table_id, pk_display) = lock_key_display(key);
            let row = |tx_id, mode, status| ActiveLockSnapshot {
                tx_id,
                table_id,
                index: key_index(key),
                pk_display: pk_display.clone(),
                shape: shape_of(key),
                mode,
                status,
            };
            for (tx, mode) in entry.holders.iter() {
                if !add(row(tx, mode, "GRANTED")) {
                    return;
                }
            }
            for waiter in &entry.waiters {
                if !add(row(waiter.tx_id, waiter.mode, "WAITING")) {
                    return;
                }
            }
        }
        for (&tx_id, locks) in &self.txs {
            for &(table_id, index, ref sets) in &locks.ranges {
                let kinds = [
                    (&sets.gap, LockShape::Gap, LockMode::Exclusive),
                    (&sets.gap_shared, LockShape::Gap, LockMode::Shared),
                    (&sets.shared, LockShape::NextKey, LockMode::Shared),
                    (&sets.exclusive, LockShape::NextKey, LockMode::Exclusive),
                ];
                for (set, shape, mode) in kinds {
                    for (lo, hi) in set.iter() {
                        let row = ActiveLockSnapshot {
                            tx_id,
                            table_id,
                            index: Some(index),
                            pk_display: interval_display(index, lo, hi),
                            shape,
                            mode,
                            status: "GRANTED",
                        };
                        if !add(row) {
                            return;
                        }
                    }
                }
            }
        }
        for (&tx_id, waiting) in &self.waiting {
            let WaitOn::Ranges { table, needs } = &waiting.on else {
                continue;
            };
            for need in needs {
                let (index, pk_display, shape, mode) = match need {
                    Need::Insert(index, key, at_end) => {
                        let key = LockKey::of_index(*table, *index, key.clone());
                        let shape = if *at_end {
                            LockShape::InsertAtEnd
                        } else {
                            LockShape::InsertIntention
                        };
                        (
                            Some(*index),
                            lock_key_display(&key).1,
                            shape,
                            LockMode::Exclusive,
                        )
                    }
                    Need::Overlap(index, lo, hi, mode) => (
                        Some(*index),
                        interval_display(*index, lo, hi),
                        LockShape::NextKey,
                        *mode,
                    ),
                    Need::AnyRange => (None, String::new(), LockShape::Table, LockMode::Exclusive),
                };
                let row = ActiveLockSnapshot {
                    tx_id,
                    table_id: *table,
                    index,
                    pk_display,
                    shape,
                    mode,
                    status: "WAITING",
                };
                if !add(row) {
                    return;
                }
            }
        }
    }
}

impl RowLockManager {
    /// Block O: bounded snapshot of granted + waiting locks for `performance_schema.data_locks`.
    /// Takes `L1` once, copies at most `limit` rows, drops `L1`.
    pub fn snapshot_active_locks(&self, limit: usize) -> Vec<ActiveLockSnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let st = self.lock_state();
        let mut out = Vec::with_capacity(limit.min(64));
        st.visit_locks(&mut |row| {
            out.push(row);
            out.len() < limit
        });
        out
    }

    /// Block O: bounded snapshot of wait-for edges for `performance_schema.data_lock_waits`.
    /// Takes `L1` once, copies at most `limit` rows, drops `L1`.
    pub fn snapshot_lock_waits(&self, limit: usize) -> Vec<LockWaitSnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let st = self.lock_state();
        let mut out = Vec::with_capacity(limit.min(64));
        for (&requesting, waiting) in &st.waiting {
            let (table_id, pk_display) = match &waiting.on {
                WaitOn::Key(key) => lock_key_display(key),
                WaitOn::Ranges { table, needs } => {
                    let text = match needs.first() {
                        Some(Need::Insert(index, key, _)) => {
                            lock_key_display(&LockKey::of_index(*table, *index, key.clone())).1
                        }
                        Some(Need::Overlap(index, lo, hi, _)) => interval_display(*index, lo, hi),
                        _ => String::new(),
                    };
                    (*table, text)
                }
            };
            let mut blockers = st.blockers(requesting);
            // A holder that also waits ahead is named once.
            blockers.sort_unstable();
            blockers.dedup();
            for blocking in blockers {
                out.push(LockWaitSnapshot {
                    requesting_tx_id: requesting,
                    blocking_tx_id: blocking,
                    table_id,
                    pk_display: pk_display.clone(),
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
        out
    }
}
