//! Sets of disjoint intervals of the keys of one index.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

/// An encoded key, shared between the maps that name it.
pub type Key = Arc<[u8]>;

/// A place between keys, where an interval begins or ends.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cut {
    /// Before all keys.
    Start,
    /// Right before the key (`false`) or right behind it (`true`).
    At(Key, bool),
    /// Behind all keys.
    End,
}

impl Cut {
    pub fn before(key: &Key) -> Self {
        Self::At(key.clone(), false)
    }

    pub fn after(key: &Key) -> Self {
        Self::At(key.clone(), true)
    }

    /// Where an interval with this lower bound begins.
    pub fn lower(bound: &Bound<Key>) -> Self {
        match bound {
            Bound::Included(key) => Self::before(key),
            Bound::Excluded(key) => Self::after(key),
            Bound::Unbounded => Self::Start,
        }
    }

    /// Where an interval with this upper bound ends.
    pub fn upper(bound: &Bound<Key>) -> Self {
        match bound {
            Bound::Included(key) => Self::after(key),
            Bound::Excluded(key) => Self::before(key),
            Bound::Unbounded => Self::End,
        }
    }

    /// Whether this place is before `key`, so that an interval from here has it.
    pub fn is_before(&self, key: &[u8]) -> bool {
        match self {
            Self::Start => true,
            Self::At(at, false) => key >= &at[..],
            Self::At(at, true) => key > &at[..],
            Self::End => false,
        }
    }

    /// Whether `key` is in the interval from `lo` to `hi`.
    pub fn holds_between(lo: &Cut, hi: &Cut, key: &[u8]) -> bool {
        lo.is_before(key) && !hi.is_before(key)
    }
}

/// The smallest key behind all keys that begin with `prefix`, or `None` if there is none.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != 0xFF)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

/// Intervals that neither overlap nor touch, by where they begin.
#[derive(Clone, Debug, Default)]
pub struct Intervals(BTreeMap<Cut, Cut>);

impl Intervals {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Cut, &Cut)> {
        self.0.iter()
    }

    /// Adds the interval from `lo` to `hi`, merged with those that it meets.
    pub fn insert(&mut self, mut lo: Cut, mut hi: Cut) {
        if lo >= hi {
            return;
        }
        if let Some((start, end)) = self.0.range(..=&lo).next_back()
            && *end >= lo
        {
            lo = start.clone();
            if *end > hi {
                hi = end.clone();
            }
        }
        while let Some((start, end)) = self.0.range(&lo..=&hi).next() {
            let (start, end) = (start.clone(), end.clone());
            if end > hi {
                hi = end;
            }
            self.0.remove(&start);
        }
        self.0.insert(lo, hi);
    }

    pub fn covers(&self, key: &Key) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let at = Cut::before(key);
        (self.0.range(..=&at).next_back()).is_some_and(|(_, end)| *end > at)
    }

    /// Whether all from `lo` to `hi` is covered.
    pub fn contains(&self, lo: &Cut, hi: &Cut) -> bool {
        (self.0.range(..=lo).next_back()).is_some_and(|(_, end)| end >= hi)
    }

    /// The first covered part of `lo..hi`.
    pub fn first_part(&self, lo: &Cut, hi: &Cut) -> Option<(Cut, Cut)> {
        let start = self.first_overlap(lo, hi, false)?;
        let (_, end) = self.0.range(..=&start).next_back()?;
        let end = end.min(hi).clone();
        Some((start, end))
    }

    /// Where the first covered part of `lo..hi` begins, in the order of a scan.
    pub fn first_overlap(&self, lo: &Cut, hi: &Cut, reverse: bool) -> Option<Cut> {
        if lo >= hi {
            return None;
        }
        if reverse {
            let (_, end) = self.0.range(..hi).next_back()?;
            return (end > lo).then(|| end.min(hi).clone());
        }
        if (self.0.range(..=lo).next_back()).is_some_and(|(_, end)| end > lo) {
            return Some(lo.clone());
        }
        let (start, _) = self.0.range(lo..hi).next()?;
        Some(start.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(k: u8) -> Key {
        Key::from([k])
    }

    fn covered(set: &Intervals) -> Vec<u8> {
        (0..12).filter(|&k| set.covers(&key(k))).collect()
    }

    fn add(set: &mut Intervals, lo: Bound<u8>, hi: Bound<u8>) {
        set.insert(Cut::lower(&lo.map(key)), Cut::upper(&hi.map(key)));
    }

    #[test]
    fn intervals_merge_where_they_touch_or_overlap() {
        use Bound::{Excluded, Included, Unbounded};
        let mut set = Intervals::default();
        add(&mut set, Excluded(2), Excluded(4));
        add(&mut set, Included(6), Included(7));
        assert_eq!((covered(&set), set.len()), (vec![3, 6, 7], 2));
        // Two open ends at one key leave it out.
        add(&mut set, Excluded(4), Excluded(6));
        assert_eq!((covered(&set), set.len()), (vec![3, 5, 6, 7], 2));
        add(&mut set, Included(4), Included(4));
        assert_eq!((covered(&set), set.len()), (vec![3, 4, 5, 6, 7], 1));
        add(&mut set, Unbounded, Excluded(1));
        add(&mut set, Excluded(9), Unbounded);
        assert_eq!(covered(&set), [0, 3, 4, 5, 6, 7, 10, 11]);
        add(&mut set, Unbounded, Unbounded);
        assert_eq!((covered(&set).len(), set.len()), (12, 1));
        // Empty intervals are nothing.
        let mut set = Intervals::default();
        add(&mut set, Excluded(3), Excluded(3));
        add(&mut set, Included(3), Excluded(3));
        add(&mut set, Included(5), Included(4));
        assert!(set.is_empty());
    }

    #[test]
    fn overlaps_are_found_in_the_order_of_the_scan() {
        let mut set = Intervals::default();
        add(&mut set, Bound::Included(3), Bound::Included(5));
        add(&mut set, Bound::Included(8), Bound::Included(9));
        let cut = |k, after| Cut::At(key(k), after);
        let first = |lo, hi, reverse| set.first_overlap(&lo, &hi, reverse);
        assert_eq!(first(Cut::Start, Cut::End, false), Some(cut(3, false)));
        assert_eq!(first(Cut::Start, Cut::End, true), Some(cut(9, true)));
        assert_eq!(first(cut(4, false), Cut::End, false), Some(cut(4, false)));
        assert_eq!(first(Cut::Start, cut(4, false), true), Some(cut(4, false)));
        assert_eq!(first(cut(5, true), cut(8, false), false), None);
        assert_eq!(first(cut(5, true), cut(8, false), true), None);
        assert!(set.contains(&cut(3, false), &cut(5, true)));
        assert!(!set.contains(&cut(3, false), &cut(8, true)));
    }

    #[test]
    fn a_prefix_ends_before_the_next_one() {
        assert_eq!(prefix_end(&[1, 2]), Some(vec![1, 3]));
        assert_eq!(prefix_end(&[1, 0xFF, 0xFF]), Some(vec![2]));
        assert_eq!(prefix_end(&[0xFF]), None);
        assert_eq!(prefix_end(&[]), None);
    }
}
