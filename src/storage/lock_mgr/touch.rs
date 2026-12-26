//! Touched entries: what a write has added or removed, which its transaction has locked without a
//! key in the map of keys. Who did is found in a hash map by the entry, how often it did is counted,
//! and the sorted runs hold each entry once for searches by range.

use super::LockKey;
use super::LockMode;
use super::intervals::Key;
use super::runs::Runs;
use super::state::{Conversion, LockIndex, State};
use super::wait::Wake;

/// One transaction that has touched an entry.
#[derive(Clone, Copy, Debug)]
pub(super) struct Touch {
    tx: u64,
    /// How many writes of rows did. The entry is forgotten when all of them are given back.
    count: u32,
    /// The statement that did first.
    stmt: u32,
    /// Set if an `X` lock was made from it, with the mode that was held before.
    made: Option<Option<LockMode>>,
}

/// Who has touched one entry. The checks of a write let only one at a time, which needs no memory
/// of its own.
#[derive(Debug)]
pub(super) struct Touches {
    first: Touch,
    more: Vec<Touch>,
}

impl Touches {
    fn iter(&self) -> impl Iterator<Item = &Touch> {
        std::iter::once(&self.first).chain(&self.more)
    }

    fn of_mut(&mut self, tx: u64) -> Option<&mut Touch> {
        std::iter::once(&mut self.first)
            .chain(&mut self.more)
            .find(|touch| touch.tx == tx)
    }
}

impl State {
    pub fn has_touched(&self, tx: u64, key: &LockKey) -> bool {
        (self.touched.get(key)).is_some_and(|touches| touches.iter().any(|touch| touch.tx == tx))
    }

    /// The other transaction that has touched `key`.
    pub fn touched_by_other(&self, tx: u64, key: &LockKey) -> Option<u64> {
        let touches = self.touched.get(key)?;
        touches
            .iter()
            .map(|touch| touch.tx)
            .find(|&other| other != tx)
    }

    /// Records that a write of `tx` has added or removed an entry.
    pub fn add_touched(&mut self, tx: u64, table: u32, index: LockIndex, key: Key, stmt: u32) {
        let new = Touch {
            tx,
            count: 1,
            stmt,
            made: None,
        };
        match self
            .touched
            .entry(LockKey::of_index(table, index, key.clone()))
        {
            std::collections::hash_map::Entry::Vacant(free) => {
                free.insert(Touches {
                    first: new,
                    more: Vec::new(),
                });
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                match entry.get_mut().of_mut(tx) {
                    Some(touch) => {
                        touch.count += 1;
                        return;
                    }
                    None => entry.get_mut().more.push(new),
                }
            }
        }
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

    /// Takes `tx` out of the map for `key`. The runs are the caller's.
    pub fn drop_touch(&mut self, tx: u64, key: &LockKey) -> Option<Touch> {
        let touches = self.touched.get_mut(key)?;
        if let Some(at) = touches.more.iter().position(|touch| touch.tx == tx) {
            return Some(touches.more.swap_remove(at));
        }
        if touches.first.tx != tx {
            return None;
        }
        let gone = touches.first;
        match touches.more.pop() {
            Some(next) => touches.first = next,
            None => {
                self.touched.remove(key);
            }
        }
        Some(gone)
    }

    /// Gives back one touch of one write. With the last one the entry is forgotten, and an `X` lock
    /// that was made from it goes too.
    pub fn forget_touched(
        &mut self,
        tx: u64,
        table: u32,
        index: LockIndex,
        key: &Key,
        wake: &mut Wake,
    ) {
        let entry = LockKey::of_index(table, index, key.clone());
        let Some(touch) = (self.touched.get_mut(&entry)).and_then(|touches| touches.of_mut(tx))
        else {
            return;
        };
        touch.count -= 1;
        if touch.count > 0 {
            return;
        }
        let Some(touch) = self.drop_touch(tx, &entry) else {
            return;
        };
        if let Some(locks) = self.txs.get_mut(&tx)
            && let Some(at) =
                (locks.touched.iter()).position(|(t, i, _)| *t == table && *i == index)
        {
            locks.touched[at].2.remove(key);
            if locks.touched[at].2.is_empty() {
                locks.touched.swap_remove(at);
                self.leave_index(tx, table, index, false);
            }
        }
        match touch.made {
            None => {}
            Some(None) => self.release_one(tx, &entry, wake),
            Some(Some(mode)) => {
                if let Some(locks) = self.txs.get_mut(&tx) {
                    (locks.conversions).retain(|c| c.stmt != touch.stmt || c.key != entry);
                }
                self.downgrade(tx, &entry, mode, wake);
            }
        }
        self.forget_if_empty(tx);
        // Whoever waits for the key may have waited for the touch.
        if !self.queued.is_empty() {
            self.grant_key(&entry, wake);
        }
    }

    /// Makes an entry that another transaction has touched a lock that it holds, so that one can
    /// wait for it. It remembers what the owner held before, for an undo.
    pub fn make_explicit(&mut self, tx: u64, key: &LockKey) {
        let Some(owner) = self.touched_by_other(tx, key) else {
            return;
        };
        let prev = self.held_mode(owner, key);
        if prev == Some(LockMode::Exclusive) {
            return;
        }
        let Some(touch) = (self.touched.get_mut(key)).and_then(|touches| touches.of_mut(owner))
        else {
            return;
        };
        touch.made = Some(prev);
        let stmt = touch.stmt;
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
}
