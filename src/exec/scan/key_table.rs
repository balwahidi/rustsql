//! A hash table from byte strings to the numbers `0, 1, 2, ...` in the order they were added.
//!
//! The strings stand one after the other in one buffer, so a new one needs no allocation of its own,
//! and dropping the table is one step.

use std::hash::BuildHasher;

use crate::fast_hash::FastState;

const FREE: u32 = u32::MAX;

#[derive(Default)]
pub(in crate::exec) struct KeyTable {
    bytes: Vec<u8>,
    /// Where each key ends in `bytes`.
    ends: Vec<usize>,
    hashes: Vec<u32>,
    /// Numbers of keys, found by hash and then one after the other. The length is a power of two,
    /// at least twice the number of keys.
    slots: Vec<u32>,
    state: FastState,
    /// The key that was asked for last. Rows of one group often come one after the other.
    last: u32,
}

impl KeyTable {
    /// Bytes used for a key besides its own.
    pub(super) const ENTRY_BYTES: usize = 32;

    pub(super) fn len(&self) -> usize {
        self.ends.len()
    }

    /// Memory that the keys take.
    pub(in crate::exec) fn bytes(&self) -> usize {
        self.bytes.len() + self.len() * Self::ENTRY_BYTES
    }

    fn key(&self, number: usize) -> &[u8] {
        let start = number.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.bytes[start..self.ends[number]]
    }

    /// The number of `key`, or the place for it. There has to be one.
    #[inline]
    fn look_up(&self, key: &[u8], hash: u32) -> Result<u32, usize> {
        let mask = self.slots.len() - 1;
        let mut slot = hash as usize & mask;
        loop {
            let number = self.slots[slot];
            if number == FREE {
                return Err(slot);
            }
            if self.hashes[number as usize] == hash && self.key(number as usize) == key {
                return Ok(number);
            }
            slot = (slot + 1) & mask;
        }
    }

    pub(in crate::exec) fn find(&self, key: &[u8]) -> Option<u32> {
        if self.slots.is_empty() {
            return None;
        }
        self.look_up(key, self.state.hash_one(key) as u32).ok()
    }

    /// The number of `key`, and whether it is new. `None` if there are too many keys.
    #[inline]
    pub(in crate::exec) fn insert(&mut self, key: &[u8]) -> Option<(u32, bool)> {
        if (self.last as usize) < self.len() && self.key(self.last as usize) == key {
            return Some((self.last, false));
        }
        if self.ends.len() * 2 >= self.slots.len() {
            self.grow();
        }
        let hash = self.state.hash_one(key) as u32;
        let slot = match self.look_up(key, hash) {
            Ok(number) => {
                self.last = number;
                return Some((number, false));
            }
            Err(slot) => slot,
        };
        let number = u32::try_from(self.ends.len()).ok().filter(|&n| n != FREE)?;
        self.slots[slot] = number;
        self.bytes.extend_from_slice(key);
        self.ends.push(self.bytes.len());
        self.hashes.push(hash);
        self.last = number;
        Some((number, true))
    }

    fn grow(&mut self) {
        let size = (self.slots.len() * 2).max(64);
        self.slots.clear();
        self.slots.resize(size, FREE);
        for (number, &hash) in self.hashes.iter().enumerate() {
            let mut slot = hash as usize & (size - 1);
            while self.slots[slot] != FREE {
                slot = (slot + 1) & (size - 1);
            }
            self.slots[slot] = number as u32;
        }
    }

    /// The numbers of all keys, sorted by key.
    pub(super) fn sorted(&self) -> Vec<u32> {
        self.sort((0..self.len() as u32).collect())
    }

    /// Sorts numbers of keys by key.
    pub(super) fn sort(&self, numbers: Vec<u32>) -> Vec<u32> {
        // Keys of one kind start with the same bytes; what follows tells most of them apart.
        let common = self.common_prefix(&numbers);
        let mut order: Vec<(u64, u32)> = numbers
            .into_iter()
            .map(|number| {
                let rest = &self.key(number as usize)[common..];
                let mut head = [0u8; 8];
                let len = rest.len().min(8);
                head[..len].copy_from_slice(&rest[..len]);
                (u64::from_be_bytes(head), number)
            })
            .collect();
        order.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| self.key(a.1 as usize).cmp(self.key(b.1 as usize)))
        });
        order.into_iter().map(|(_, number)| number).collect()
    }

    fn common_prefix(&self, numbers: &[u32]) -> usize {
        let Some((&first, others)) = numbers.split_first() else {
            return 0;
        };
        let first = self.key(first as usize);
        let mut common = first.len();
        for &number in others {
            let same = first.iter().zip(self.key(number as usize)).take(common);
            common = same.take_while(|(a, b)| a == b).count();
        }
        common
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn numbers_and_sorts_like_a_map() {
        let mut table = KeyTable::default();
        let mut model: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
        assert!(table.sorted().is_empty());
        let mut seed = 1u64;
        for i in 0..20_000u64 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(i);
            let n = (seed >> 33) % 7_000;
            let key = match n % 4 {
                0 => n.to_be_bytes().to_vec(),
                1 => format!("same start of a long key {n}").into_bytes(),
                2 => vec![0; (n % 40) as usize],
                _ => format!("{n}\0").into_bytes(),
            };
            let next = model.len() as u32;
            let known = model.get(&key).copied();
            assert_eq!(table.find(&key), known);
            assert_eq!(
                table.insert(&key),
                Some((known.unwrap_or(next), known.is_none()))
            );
            model.entry(key).or_insert(next);
        }
        assert_eq!(table.len(), model.len());
        assert_eq!(table.sorted(), model.into_values().collect::<Vec<_>>());
    }
}
