//! Keys that do not fit in their cells, against a `BTreeMap`.

use std::collections::BTreeMap;

use super::*;
use crate::storage::pager::{MemPageStore, Pager};

type Model = BTreeMap<Vec<u8>, Vec<u8>>;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    /// A key of a length around one of the limits. Many share the bytes that fit in a cell, and
    /// some are the start of others.
    fn key(&mut self) -> Vec<u8> {
        let len = match self.below(8) {
            0 => self.below(12) + 1,
            1 => 1530 + self.below(12),
            2 | 3 => MAX_INLINE_KEY_BYTES - 2 + self.below(5),
            4 => MAX_KEY_BYTES - self.below(3),
            _ => self.below(MAX_KEY_BYTES) + 1,
        };
        let mut key = vec![b'a' + self.below(2) as u8; len];
        for _ in 0..self.below(4) {
            let at = match self.below(4) {
                0 => self.below(len),
                1 => len - 1,
                2 => (MAX_INLINE_KEY_BYTES - 1).min(len - 1),
                _ => MAX_INLINE_KEY_BYTES.min(len - 1),
            };
            key[at] = [0, b'a', b'b', 255][self.below(4)];
        }
        key
    }

    fn value(&mut self) -> Vec<u8> {
        let len = match self.below(8) {
            0..5 => 8,
            5 => 140 + self.below(60),
            6 => self.below(MAX_INLINE_VALUE_BYTES + 2),
            _ => 9000,
        };
        vec![self.below(256) as u8; len]
    }
}

/// Every page belongs to the tree or to the free list, and the tree is in order.
fn check_pages(pager: &mut Pager, root: u32, entries: usize) -> BTreeStats {
    let (stats, owned) = BTree::verify_integrity(pager, root).unwrap();
    assert_eq!(stats.entry_count, entries as u64);
    let free = pager.verify_free_list().unwrap();
    let pages = pager.superblock().total_pages as usize - 1;
    assert_eq!(owned.len() + free.len(), pages);
    stats
}

fn check_reads(pager: &mut Pager, root: u32, model: &Model, rng: &mut Rng, rounds: usize) {
    let all: Vec<KeyValuePair> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert!(BTree::scan_all(pager, root).unwrap() == all);
    let mut hint = None;
    for (key, value) in model {
        let got = BTree::get_with_leaf_hint(pager, root, key, &mut hint, |v| Ok(v.to_vec()));
        assert!(got.unwrap().as_ref() == Some(value));
        assert!(BTree::contains_key(pager, root, key).unwrap());
    }
    let mut hint = None;
    for _ in 0..rounds {
        let key = rng.key();
        let expected = model.get(&key);
        assert!(BTree::get(pager, root, &key).unwrap().as_ref() == expected);
        let found = BTree::contains_key_with_leaf_hint(pager, root, &key, &mut hint).unwrap();
        assert_eq!(found, expected.is_some());
    }
    for _ in 0..rounds {
        let mut bound = || match rng.below(5) {
            0 => None,
            1 | 2 if !all.is_empty() => Some(all[rng.below(all.len())].0.clone()),
            _ => Some(rng.key()),
        };
        let (lower, upper) = (bound(), bound());
        let bounds = ScanBounds {
            lower: lower.as_deref(),
            lower_inclusive: rng.below(2) == 0,
            upper: upper.as_deref(),
            upper_inclusive: rng.below(2) == 0,
        };
        let expected: Vec<KeyValuePair> = all
            .iter()
            .filter(|(key, _)| bounds.above_lower(key) && bounds.below_upper(key))
            .cloned()
            .collect();
        let (lo, lo_in) = (bounds.lower, bounds.lower_inclusive);
        let (hi, hi_in) = (bounds.upper, bounds.upper_inclusive);
        let any = BTree::has_key_in_range(pager, root, lo, lo_in, hi, hi_in).unwrap();
        assert_eq!(any, !expected.is_empty());
        let count = BTree::count_range(pager, root, lo, lo_in, hi, hi_in).unwrap();
        assert_eq!(count, expected.len() as u64);
        assert!(BTree::scan_range(pager, root, lo, lo_in, hi, hi_in).unwrap() == expected);
        let limit = rng.below(6);
        let some = BTree::scan_range_limit(pager, root, lo, lo_in, hi, hi_in, Some(limit));
        assert!(some.unwrap()[..] == expected[..limit.min(expected.len())]);
        let mut visited = Vec::new();
        BTree::visit_range(pager, root, lo, lo_in, hi, hi_in, |key, value| {
            visited.push((key.to_vec(), value.to_vec()));
            Ok(visited.len() < limit)
        })
        .unwrap();
        assert!(visited[..] == expected[..limit.max(1).min(expected.len())]);

        for reverse in [false, true] {
            let mut ordered = expected.clone();
            if reverse {
                ordered.reverse();
            }
            let skip = rng.below(4);
            let mut got = Vec::new();
            BTree::scan_ordered(pager, root, bounds, reverse, skip as u64, None, |k, v| {
                got.push((k.to_vec(), v.to_vec()));
                Ok(ScanStep::Next)
            })
            .unwrap();
            assert!(got[..] == ordered[skip.min(ordered.len())..]);

            // From one key to the next that starts differently.
            let start = [1, 4, MAX_INLINE_KEY_BYTES, MAX_INLINE_KEY_BYTES + 1][rng.below(4)];
            let mut got = Vec::new();
            BTree::scan_ordered(pager, root, bounds, reverse, 0, None, |key, _| {
                got.push(key.to_vec());
                let start = key[..start.min(key.len())].to_vec();
                Ok(match reverse {
                    true => ScanStep::Seek(start),
                    false => crate::storage::format::next_prefix_key(&start)
                        .map_or(ScanStep::Stop, ScanStep::Seek),
                })
            })
            .unwrap();
            let mut expected: Vec<Vec<u8>> = Vec::new();
            for (key, _) in &ordered {
                let passed = expected.last().is_some_and(|last| {
                    let start = &last[..start.min(last.len())];
                    if reverse {
                        key.as_slice() >= start
                    } else {
                        key.starts_with(start)
                    }
                });
                if !passed {
                    expected.push(key.clone());
                }
            }
            assert!(got == expected, "reverse={reverse} start={start}");
        }
    }
}

#[test]
fn random_long_keys_match_a_sorted_map() {
    for seed in 1..=6u64 {
        let mut rng = Rng(seed * 0x9E37_79B9);
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 512).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut model = Model::new();
        let (mut insert_hint, mut delete_hint) = (None, None);
        for step in 0..900 {
            if rng.below(4) == 0 && !model.is_empty() {
                let key = match rng.below(5) {
                    0 => rng.key(),
                    _ => model.keys().nth(rng.below(model.len())).unwrap().clone(),
                };
                let (new_root, deleted) =
                    BTree::delete_with_leaf_hint(&mut pager, root, &key, &mut delete_hint).unwrap();
                root = new_root;
                assert_eq!(deleted, model.remove(&key).is_some());
                insert_hint = None;
            } else {
                let (key, value) = (rng.key(), rng.value());
                let overwrite = rng.below(3) != 0;
                let (new_root, existed) = BTree::insert_with_leaf_hint(
                    &mut pager,
                    root,
                    &key,
                    &value,
                    overwrite,
                    &mut insert_hint,
                )
                .unwrap();
                root = new_root;
                assert_eq!(existed, model.contains_key(&key));
                if overwrite || !existed {
                    model.insert(key, value);
                }
                delete_hint = None;
            }
            if step % 50 == 0 {
                check_pages(&mut pager, root, model.len());
            }
        }
        let stats = check_pages(&mut pager, root, model.len());
        assert!(stats.height >= 2 && stats.overflow_pages > 50, "{stats:?}");
        check_reads(&mut pager, root, &model, &mut rng, 60);

        // Whole leaves and internal pages go, and their separators with them.
        while !model.is_empty() {
            for _ in 0..model.len().min(60) {
                let key = model.keys().nth(rng.below(model.len())).unwrap().clone();
                let (new_root, deleted) = BTree::delete(&mut pager, root, &key).unwrap();
                root = new_root;
                assert!(deleted);
                model.remove(&key);
            }
            check_pages(&mut pager, root, model.len());
            check_reads(&mut pager, root, &model, &mut rng, 4);
        }
        assert_eq!(check_pages(&mut pager, root, 0).total_pages(), 1);
    }
}

/// The largest cells next to the smallest: every split has to find room for both halves.
#[test]
fn cells_of_all_sizes_split() {
    for seed in 1..=4u64 {
        let mut rng = Rng(seed);
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 512).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut model = Model::new();
        for n in 0..1500u32 {
            let mut key = (rng.below(5000) as u32).to_be_bytes().to_vec();
            let len = [4, 4, 200, 1536, 2040, 3800, 3900][rng.below(7)];
            key.resize(len, n as u8);
            let room = MAX_CELL_BYTES - 6 - len.min(2000);
            let value = vec![1; [8, 1, room.min(MAX_INLINE_VALUE_BYTES), 0][rng.below(4)]];
            root = BTree::insert(&mut pager, root, &key, &value, true)
                .unwrap()
                .0;
            model.insert(key, value);
        }
        check_pages(&mut pager, root, model.len());
        let all: Vec<KeyValuePair> = model.into_iter().collect();
        assert!(BTree::scan_all(&mut pager, root).unwrap() == all);
    }
}

#[test]
fn a_dropped_tree_frees_the_chains_of_its_keys() {
    for in_steps in [false, true] {
        let mut rng = Rng(77);
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 512).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        for n in 0..300u32 {
            let mut key = rng.key();
            key.resize(MAX_KEY_BYTES - 4, b'k');
            key.extend_from_slice(&n.to_be_bytes());
            root = BTree::insert(&mut pager, root, &key, &rng.value(), false)
                .unwrap()
                .0;
        }
        let stats = check_pages(&mut pager, root, 300);
        assert!(stats.internal_pages > 50);
        let pages = pager.superblock().total_pages as usize - 1;
        if in_steps {
            let mut pending = vec![root];
            let mut freed = 0;
            while !pending.is_empty() {
                freed += BTree::reclaim_pending_step(&mut pager, &mut pending, 5).unwrap();
                let left = BTree::collect_pending_drop_pages(&mut pager, &pending).unwrap();
                assert_eq!(freed + left.len(), pages);
                assert_eq!(pager.verify_free_list().unwrap().len(), freed);
            }
        } else {
            BTree::drop_tree(&mut pager, root).unwrap();
        }
        assert_eq!(pager.verify_free_list().unwrap().len(), pages);
    }
}

#[test]
fn a_key_longer_than_the_limit_is_refused() {
    let mut pager = Pager::open(Box::new(MemPageStore::new()), 16).unwrap();
    let root = BTree::create(&mut pager).unwrap();
    let key = vec![1; MAX_KEY_BYTES + 1];
    assert!(matches!(
        BTree::insert(&mut pager, root, &key, b"v", false),
        Err(StorageError::KeyTooLarge { .. })
    ));
    assert_eq!(BTree::get(&mut pager, root, &key).unwrap(), None);
    assert!(BTree::insert(&mut pager, root, &key[1..], b"v", false).is_ok());
}

#[test]
fn damaged_key_tails_are_reported() {
    let key = vec![7u8; MAX_KEY_BYTES];
    let leaf = encode_tailed_leaf_cell(&key, 5, b"value", None);
    let parsed = parse_leaf_cell(&leaf, 1).unwrap();
    assert_eq!(parsed.key.tail, Some((MAX_KEY_BYTES as u32, 5)));
    assert_eq!(parsed.inline_val, b"value");
    let big = encode_tailed_leaf_cell(&key, 5, &[1; OVERFLOW_INLINE_PREFIX], Some((9000, 6)));
    assert_eq!(parse_leaf_cell(&big, 1).unwrap().overflow, Some((9000, 6)));
    // The length of the whole key, its chain, and the part in the cell.
    for (at, bytes) in [
        (6, [0u8; 4]),
        (6, [255; 4]),
        (10, [0; 4]),
        (0, [1, 0, 2, 0]),
    ] {
        let mut cell = leaf.clone();
        cell[at..at + 4].copy_from_slice(&bytes);
        assert!(parse_leaf_cell(&cell, 1).is_err(), "{at} {bytes:?}");
    }
    for len in 0..40 {
        assert!(parse_leaf_cell(&leaf[..len], 1).is_err());
        assert!(parse_leaf_cell(&big[..len], 1).is_err());
        assert!(parse_internal_cell(&leaf[..len], 1).is_err());
    }
}
