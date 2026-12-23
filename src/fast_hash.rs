//! Hashing for the executor's in-memory tables.
//!
//! The standard library's hasher costs more than the rest of a table lookup for the short keys the
//! executor uses. This one multiplies and folds eight bytes at a time. Its seed is random for each
//! process, so stored data cannot be chosen to make keys collide.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

pub type FastMap<K, V> = HashMap<K, V, FastState>;
pub type FastSet<K> = HashSet<K, FastState>;

#[derive(Debug, Clone, Copy)]
pub struct FastState {
    seed: u64,
    multiplier: u64,
}

impl Default for FastState {
    fn default() -> Self {
        static STATE: OnceLock<FastState> = OnceLock::new();
        *STATE.get_or_init(|| {
            let random = RandomState::new();
            FastState {
                seed: random.hash_one(0u8),
                multiplier: random.hash_one(1u8) | 1,
            }
        })
    }
}

impl BuildHasher for FastState {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> FastHasher {
        FastHasher {
            state: self.seed,
            multiplier: self.multiplier,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FastHasher {
    state: u64,
    multiplier: u64,
}

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        let product = u128::from(self.state ^ word) * u128::from(self.multiplier);
        self.state = (product as u64) ^ ((product >> 64) as u64);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.mix(u64::from_le_bytes(chunk.try_into().expect("8 bytes")));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            self.mix(u64::from_le_bytes(word) ^ ((rest.len() as u64) << 56));
        }
    }

    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.mix(u64::from(n));
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.mix(u64::from(n));
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.mix(n);
    }

    #[inline]
    fn write_i64(&mut self, n: i64) {
        self.mix(n as u64);
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.mix(n as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // One more round, so that the last word reaches the high bits, which the table uses too.
        let product =
            u128::from(self.state ^ self.multiplier.rotate_left(32)) * u128::from(self.multiplier);
        (product as u64) ^ ((product >> 64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_spread_over_low_and_high_bits() {
        let state = FastState::default();
        let mut low = [0u32; 256];
        let mut high = [0u32; 128];
        for i in 0..65_536i64 {
            let h = state.hash_one(i.to_be_bytes().as_slice());
            low[(h & 0xff) as usize] += 1;
            high[(h >> 57) as usize] += 1;
        }
        assert!(low.iter().all(|&n| (128..=512).contains(&n)), "{low:?}");
        assert!(high.iter().all(|&n| (256..=1024).contains(&n)), "{high:?}");
    }

    #[test]
    fn different_byte_strings_get_different_hashes() {
        let state = FastState::default();
        let mut seen = HashSet::new();
        for len in 0..40usize {
            assert!(seen.insert(state.hash_one(vec![0u8; len].as_slice())));
        }
    }
}
