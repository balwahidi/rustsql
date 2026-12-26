//! The keys that a transaction has locked in one index, or has touched there, in sorted runs.
//!
//! The last run takes new keys and is searched one by one. A full one is sorted, so that a search can
//! skip it by its smallest and largest key, or find a key in it by halving. An undo skips it by its
//! highest statement. No sort has more than [`RUN_LEN`] keys.

use super::intervals::{Cut, Key};

/// The most keys of one run.
pub const RUN_LEN: usize = 4096;

/// A run is compacted only if it has that many dead keys.
const MIN_DEAD: usize = 64;

/// Added by a write: undoing its statement gives it up.
const BY_WRITE: u8 = 1;
/// Given back, and still in its run.
const DEAD: u8 = 2;

#[derive(Debug)]
pub struct Item {
    /// The first bytes of the key, which order most keys without a look at the rest.
    head: u64,
    pub key: Key,
    pub stmt: u32,
    flags: u8,
}

impl Item {
    pub fn by_write(&self) -> bool {
        self.flags & BY_WRITE != 0
    }

    fn is_live(&self) -> bool {
        self.flags & DEAD == 0
    }

    fn order(&self, other: &Self) -> std::cmp::Ordering {
        (self.head.cmp(&other.head)).then_with(|| self.key.cmp(&other.key))
    }
}

fn head_of(key: &[u8]) -> u64 {
    let mut head = [0; 8];
    let len = key.len().min(8);
    head[..len].copy_from_slice(&key[..len]);
    u64::from_be_bytes(head)
}

#[derive(Debug, Default)]
struct Run {
    items: Vec<Item>,
    max_stmt: u32,
}

impl Run {
    /// Sorts the items. Keys that came in order are only checked.
    fn sort(&mut self) {
        if !self.items.is_sorted_by(|a, b| a.order(b).is_le()) {
            self.items.sort_unstable_by(Item::order);
        }
    }

    /// Whether a sorted run may have keys in `lo..hi`.
    fn meets(&self, lo: &Cut, hi: &Cut) -> bool {
        match (self.items.first(), self.items.last()) {
            (Some(first), Some(last)) => lo.is_before(&last.key) && !hi.is_before(&first.key),
            _ => false,
        }
    }

    /// Where the keys of `key` begin in a sorted run.
    fn start_of(&self, head: u64, key: &[u8]) -> usize {
        (self.items).partition_point(|i| (i.head, &i.key[..]) < (head, key))
    }
}

#[derive(Debug, Default)]
pub struct Runs {
    /// Sorted.
    full: Vec<Run>,
    last: Run,
    live: usize,
    dead: usize,
}

impl Runs {
    /// The keys that are not given back.
    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    pub fn push(&mut self, key: Key, stmt: u32, by_write: bool) {
        if self.last.items.is_empty() && !self.full.is_empty() {
            self.last.items.reserve_exact(RUN_LEN);
        }
        self.last.max_stmt = self.last.max_stmt.max(stmt);
        self.last.items.push(Item {
            head: head_of(&key),
            key,
            stmt,
            flags: if by_write { BY_WRITE } else { 0 },
        });
        self.live += 1;
        if self.last.items.len() >= RUN_LEN {
            let mut run = std::mem::take(&mut self.last);
            run.sort();
            self.full.push(run);
        }
    }

    /// Gives back one key, the newest if it is there twice.
    pub fn remove(&mut self, key: &[u8]) -> bool {
        // From the end: keys that are given back early are mostly the last ones taken.
        if let Some(at) = (self.last.items.iter()).rposition(|i| i.is_live() && i.key[..] == *key) {
            self.live -= 1;
            if at + 1 == self.last.items.len() {
                self.last.items.pop();
            } else {
                self.last.items[at].flags |= DEAD;
                self.dead += 1;
                self.compact_if_needed();
            }
            return true;
        }
        let head = head_of(key);
        for run in self.full.iter_mut().rev() {
            let (Some(first), Some(last)) = (run.items.first(), run.items.last()) else {
                continue;
            };
            if key < &first.key[..] || key > &last.key[..] {
                continue;
            }
            let start = run.start_of(head, key);
            let found = (run.items[start..].iter_mut())
                .take_while(|i| i.key[..] == *key)
                .find(|i| i.is_live());
            if let Some(item) = found {
                item.flags |= DEAD;
                self.live -= 1;
                self.dead += 1;
                self.compact_if_needed();
                return true;
            }
        }
        false
    }

    /// The lowest statement that added `key`, if it is here.
    #[cfg(test)]
    pub fn first_stmt_of(&self, key: &[u8]) -> Option<u32> {
        let head = head_of(key);
        let sorted = self.full.iter().flat_map(|run| {
            (run.items[run.start_of(head, key)..].iter()).take_while(|i| i.key[..] == *key)
        });
        let last = self.last.items.iter().filter(|i| i.key[..] == *key);
        (sorted.chain(last))
            .filter(|i| i.is_live())
            .map(|i| i.stmt)
            .min()
    }

    #[cfg(test)]
    pub fn contains(&self, key: &[u8]) -> bool {
        let is_it = |i: &Item| i.is_live() && i.key[..] == *key;
        if self.last.items.iter().any(is_it) {
            return true;
        }
        let head = head_of(key);
        self.full.iter().any(|run| {
            (run.items.last()).is_some_and(|last| key <= &last.key[..])
                && (run.items[run.start_of(head, key)..].iter())
                    .take_while(|i| i.key[..] == *key)
                    .any(is_it)
        })
    }

    /// Gives back all that statements from `from` on added, of which `only_writes` says whether it
    /// takes only what writes added. Returns their keys.
    pub fn remove_from_stmt(&mut self, from: u32, only_writes: bool) -> Vec<Key> {
        let mut keys = Vec::new();
        let runs = self.full.iter_mut().chain(std::iter::once(&mut self.last));
        for run in runs.filter(|run| run.max_stmt >= from) {
            for item in &mut run.items {
                if item.is_live() && item.stmt >= from && (!only_writes || item.by_write()) {
                    item.flags |= DEAD;
                    keys.push(item.key.clone());
                }
            }
        }
        self.live -= keys.len();
        self.dead += keys.len();
        self.compact_if_needed();
        keys
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = &Item> {
        let runs = self.full.iter().chain(std::iter::once(&self.last));
        runs.flat_map(|run| run.items.iter())
            .filter(|i| i.is_live())
    }

    /// Gives up the runs for their keys.
    pub fn into_keys(self) -> impl Iterator<Item = Key> {
        let runs = self.full.into_iter().chain(std::iter::once(self.last));
        (runs.flat_map(|run| run.items))
            .filter(Item::is_live)
            .map(|i| i.key)
    }

    /// The first key in `lo..hi`, in the order of a scan, that `accept` takes. It is not asked
    /// about keys that come behind one that it took.
    pub fn first_in(
        &self,
        lo: &Cut,
        hi: &Cut,
        reverse: bool,
        mut accept: impl FnMut(&Item) -> bool,
    ) -> Option<Key> {
        let mut best: Option<&Key> = None;
        let better = |key: &Key, best: Option<&Key>| {
            best.is_none_or(|best| if reverse { key > best } else { key < best })
        };
        for item in &self.last.items {
            if item.is_live()
                && Cut::holds_between(lo, hi, &item.key)
                && better(&item.key, best)
                && accept(item)
            {
                best = Some(&item.key);
            }
        }
        for run in self.full.iter().filter(|run| run.meets(lo, hi)) {
            let mut take = |item: &Item| item.is_live() && accept(item);
            let found = if reverse {
                let end = run.items.partition_point(|i| !hi.is_before(&i.key));
                (run.items[..end].iter().rev())
                    .take_while(|i| lo.is_before(&i.key) && better(&i.key, best))
                    .find(|i| take(i))
            } else {
                let start = run.items.partition_point(|i| !lo.is_before(&i.key));
                (run.items[start..].iter())
                    .take_while(|i| !hi.is_before(&i.key) && better(&i.key, best))
                    .find(|i| take(i))
            };
            if let Some(item) = found {
                best = Some(&item.key);
            }
        }
        best.cloned()
    }

    fn compact_if_needed(&mut self) {
        if self.dead < MIN_DEAD || self.dead <= self.live {
            return;
        }
        self.last.items.retain(Item::is_live);
        let mut merged: Vec<Run> = Vec::new();
        for mut run in std::mem::take(&mut self.full) {
            run.items.retain(Item::is_live);
            if run.items.is_empty() {
                continue;
            }
            match merged.last_mut() {
                // Together they are not more than one run, so sorting them is bounded.
                Some(prev) if prev.items.len() + run.items.len() <= RUN_LEN => {
                    prev.max_stmt = prev.max_stmt.max(run.max_stmt);
                    prev.items.append(&mut run.items);
                    prev.sort();
                }
                _ => merged.push(run),
            }
        }
        self.full = merged;
        self.dead = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(k: u32) -> Key {
        Key::from(k.to_be_bytes())
    }

    fn first(runs: &Runs, lo: u32, hi: u32, reverse: bool) -> Option<u32> {
        let (lo, hi) = (Cut::before(&key(lo)), Cut::before(&key(hi)));
        let found = runs.first_in(&lo, &hi, reverse, |_| true)?;
        Some(u32::from_be_bytes(found[..].try_into().unwrap()))
    }

    #[test]
    fn keys_are_found_in_sorted_and_open_runs() {
        let mut runs = Runs::default();
        let n = 3 * RUN_LEN as u32 + 100;
        // All even numbers, in an order that is not sorted.
        for i in 0..n {
            runs.push(key((i * 7919 % n) * 2), i, i % 2 == 0);
        }
        assert_eq!(runs.full.len(), 3);
        assert_eq!(runs.len(), n as usize);
        for k in [0, 2, 4000, 2 * (n - 1)] {
            assert!(runs.contains(&key(k)), "{k}");
            assert!(!runs.contains(&key(k + 1)), "{k}");
        }
        assert_eq!(first(&runs, 1001, 2000, false), Some(1002));
        assert_eq!(first(&runs, 1001, 2000, true), Some(1998));
        assert_eq!(first(&runs, 1001, 1002, false), None);
        assert_eq!(first(&runs, 2 * n, 3 * n, false), None);
        assert_eq!(runs.iter().count(), n as usize);

        // Half of them given back: the runs are compacted and everything else stays.
        for i in (0..n).filter(|i| i % 4 != 0) {
            assert!(runs.remove(&key(i * 2)), "{i}");
            assert!(!runs.remove(&key(i * 2)), "{i}");
        }
        assert!(runs.dead <= runs.live.max(MIN_DEAD), "{}", runs.dead);
        assert_eq!(runs.len(), n.div_ceil(4) as usize);
        assert!(runs.full.iter().all(|run| run.items.len() <= RUN_LEN));
        assert!(runs.full.len() < 3);
        assert_eq!(first(&runs, 1, 2000, false), Some(8));
    }

    #[test]
    fn a_statement_takes_back_what_it_added() {
        let mut runs = Runs::default();
        for i in 0..10_000u32 {
            runs.push(key(i), i / 1000, i % 2 == 0);
        }
        runs.push(key(5), 20, true);
        assert_eq!(runs.first_stmt_of(&key(5)), Some(0));
        assert_eq!(runs.first_stmt_of(&key(20_000)), None);
        let taken = runs.remove_from_stmt(9, true);
        assert_eq!(taken.len(), 501);
        assert_eq!(runs.len(), 10_001 - 501);
        assert_eq!(runs.remove_from_stmt(9, false).len(), 500);
        assert_eq!(runs.len(), 9000);
        assert!(runs.contains(&key(5)) && !runs.contains(&key(9001)));
        assert_eq!(runs.into_keys().count(), 9000);
    }

    #[test]
    fn compaction_keeps_the_highest_statement() {
        let mut runs = Runs::default();
        let n = 2 * RUN_LEN as u32;
        for i in 0..n {
            runs.push(key(i), if i < n / 2 { 1 } else { 5 }, true);
        }
        // Most of both runs goes, so that what is left is merged into one.
        for i in (0..n).filter(|i| i % 8 != 0) {
            assert!(runs.remove(&key(i)));
        }
        assert_eq!(runs.full.len(), 1);
        assert_eq!(runs.remove_from_stmt(5, true).len(), RUN_LEN / 8);
    }

    #[test]
    fn a_key_that_was_given_back_in_a_full_run_does_not_hide_the_one_taken_again() {
        let mut runs = Runs::default();
        for i in 0..MIN_DEAD as u32 - 1 {
            runs.push(key(7), 1, false);
            runs.push(key(100 + i), 1, false);
            // The older one, which is not the last of the run and so stays as a dead one.
            assert!(runs.remove(&key(7)));
            runs.push(key(100_000 + i), 1, false);
        }
        runs.push(key(7), 2, false);
        for i in 0..RUN_LEN as u32 {
            runs.push(key(200_000 + i), 2, false);
        }
        assert!(!runs.full.is_empty() && runs.contains(&key(7)));
        assert!(runs.remove(&key(7)));
        assert!(!runs.contains(&key(7)));
    }
}
