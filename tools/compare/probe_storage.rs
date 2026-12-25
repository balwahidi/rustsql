//! Random and damaged input for the B+ tree, the catalog and the log. Not part of the test suite:
//! copy it to `tests/`, set `PROBE_DB` to a checkpointed `rustsql.db`, and run
//! `cargo test --test probe_storage -- --nocapture`.
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use rustsql::storage::btree::BTree;
use rustsql::storage::format::{PAGE_SIZE, stamp_page_checksum};
use rustsql::storage::pager::{MemPageStore, Pager};

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn key_for(seed: &mut u64, space: u64) -> Vec<u8> {
    let n = rng(seed) % space;
    let mut k = format!("{n:010}").into_bytes();
    // variable key length, including maximum-length keys (deterministic per n)
    let len = match n % 7 {
        0 => 1536,
        1 => 700,
        2 => 120,
        _ => 10 + (n % 40) as usize,
    };
    k.resize(len.max(10), b'k');
    k
}

fn val_for(seed: &mut u64) -> Vec<u8> {
    let len = match rng(seed) % 12 {
        0 => 0,
        1 => 1999,
        2 => 2000,
        3 => 2001,
        4 => 8192,
        5 => 20_000,
        6 => 100_000,
        _ => (rng(seed) % 300) as usize,
    };
    let b = (rng(seed) % 251) as u8;
    vec![b; len]
}

#[test]
fn btree_fuzz_against_model_with_page_accounting() {
    for s in 1..=4u64 {
        let mut seed = 0x9E37_79B9 * s;
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 64).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let space = if s % 2 == 0 { 300 } else { 1500 };
        for op in 0..12_000u32 {
            let phase = (op / 1500) % 2; // insert-heavy, then delete-heavy
            let del_bias = if phase == 0 { 25 } else { 80 };
            let k = key_for(&mut seed, space);
            if rng(&mut seed) % 100 < del_bias {
                let k = if model.is_empty() || rng(&mut seed) % 4 == 0 {
                    k
                } else {
                    let i = (rng(&mut seed) % model.len() as u64) as usize;
                    model.keys().nth(i).unwrap().clone()
                };
                let (r, found) = BTree::delete(&mut pager, root, &k)
                    .unwrap_or_else(|e| panic!("seed {s} op {op} delete: {e}"));
                root = r;
                assert_eq!(found, model.remove(&k).is_some(), "seed {s} op {op} delete found");
            } else {
                let v = val_for(&mut seed);
                let exists = model.contains_key(&k);
                let overwrite = rng(&mut seed) % 2 == 0;
                match BTree::insert(&mut pager, root, &k, &v, overwrite) {
                    Ok((r, _)) => {
                        root = r;
                        if !exists || overwrite {
                            model.insert(k, v);
                        }
                    }
                    Err(e) => assert!(exists && !overwrite, "seed {s} op {op} insert: {e}"),
                }
            }
            if op % 500 == 499 {
                check(&mut pager, root, &model, s, op);
            }
        }
        // drain completely
        let keys: Vec<_> = model.keys().cloned().collect();
        for k in keys {
            root = BTree::delete(&mut pager, root, &k).unwrap().0;
            model.remove(&k);
        }
        check(&mut pager, root, &model, s, u32::MAX);
        eprintln!(
            "seed {s}: ok total_pages={} free={}",
            pager.superblock().total_pages,
            pager.superblock().free_page_count
        );
    }
}

fn check(pager: &mut Pager, root: u32, model: &BTreeMap<Vec<u8>, Vec<u8>>, s: u64, op: u32) {
    let (stats, owned) = BTree::verify_integrity(pager, root)
        .unwrap_or_else(|e| panic!("seed {s} op {op} verify: {e}"));
    assert_eq!(stats.entry_count, model.len() as u64, "seed {s} op {op} count");
    let all = BTree::scan_all(pager, root).unwrap();
    let got: Vec<(Vec<u8>, Vec<u8>)> = all.into_iter().map(|p| (p.0, p.1)).collect();
    let want: Vec<(Vec<u8>, Vec<u8>)> = model.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
    assert!(got == want, "seed {s} op {op} content differs");
    let free = pager.verify_free_list().unwrap();
    let total = pager.superblock().total_pages;
    let mut seen = std::collections::HashSet::new();
    for p in owned.iter().chain(free.iter()) {
        assert!(seen.insert(*p), "seed {s} op {op} page {p} referenced twice");
    }
    assert_eq!(seen.len() as u32 + 1, total, "seed {s} op {op} leaked pages");
}

/// Structurally damage a page but keep its CRC valid; every operation must return Err, never panic.
#[test]
fn btree_structural_damage_never_panics() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut panics: BTreeMap<String, u32> = BTreeMap::new();
    let mut seed = 0xDEAD_BEEFu64;
    let mut pager = Pager::open(Box::new(MemPageStore::new()), 4096).unwrap();
    let mut root = BTree::create(&mut pager).unwrap();
    for i in 0..600u64 {
        let k = format!("{:06}", i * 7 % 600).into_bytes();
        let v = vec![7u8; if i % 50 == 0 { 30_000 } else { 60 }];
        root = BTree::insert(&mut pager, root, &k, &v, true).unwrap().0;
    }
    let total = pager.superblock().total_pages;
    let images: Vec<Box<[u8; PAGE_SIZE]>> =
        (1..total).map(|p| pager.read_page_box(p).unwrap()).collect();
    let started = std::time::Instant::now();
    let mut trials = 0;
    while trials < 20_000 && started.elapsed().as_secs() < 40 {
        trials += 1;
        let pid = 1 + (rng(&mut seed) % u64::from(total - 1)) as u32;
        let orig = images[(pid - 1) as usize].clone();
        let mut bad = orig.clone();
        for _ in 0..1 + rng(&mut seed) % 3 {
            let off = match rng(&mut seed) % 3 {
                0 => 8 + (rng(&mut seed) % 24) as usize,
                1 => 32 + (rng(&mut seed) % 64) as usize,
                _ => (rng(&mut seed) as usize) % PAGE_SIZE,
            };
            if off < 4 || off >= PAGE_SIZE {
                continue;
            }
            match rng(&mut seed) % 3 {
                0 => bad[off] ^= 1 << (rng(&mut seed) % 8),
                1 => bad[off] = 0xFF,
                _ => bad[off] = 0,
            }
        }
        stamp_page_checksum(&mut bad);
        if pager.write_page(pid, bad).is_err() {
            continue;
        }
        let key = format!("{:06}", rng(&mut seed) % 600).into_bytes();
        let ops: [(&str, Box<dyn FnMut(&mut Pager)>); 4] = [
            ("get", Box::new(|p: &mut Pager| drop(BTree::get(p, root, &key)))),
            ("scan", Box::new(|p: &mut Pager| drop(BTree::scan_all(p, root)))),
            ("verify", Box::new(|p: &mut Pager| drop(BTree::verify_integrity(p, root)))),
            ("count", Box::new(|p: &mut Pager| drop(BTree::count_range(p, root, None, true, None, true)))),
        ];
        for (name, mut f) in ops {
            let t = std::time::Instant::now();
            if let Err(e) = catch_unwind(AssertUnwindSafe(|| f(&mut pager))) {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                *panics.entry(format!("{name}: {msg}")).or_default() += 1;
            }
            if t.elapsed().as_millis() > 500 {
                *panics.entry(format!("{name}: SLOW {:?}", t.elapsed())).or_default() += 1;
            }
        }
        pager.write_page(pid, orig).unwrap();
    }
    let _ = std::panic::take_hook();
    eprintln!("damage trials={trials} panics={panics:#?}");
}

/// Damage catalog / superblock pages (CRC re-stamped) and crafted WAL frames: open must not panic.
#[test]
fn catalog_and_wal_damage_never_panics_on_open() {
    use rustsql::storage::pager::PageStore;
    use rustsql::storage::wal::{MemWalStore, WalHeader, WalStore, encode_commit_frame, encode_page_delta_frame};
    use rustsql::storage::{PersistentStore, PersistentStoreConfig};
    let path = std::env::var("PROBE_DB").expect("PROBE_DB: a checkpointed rustsql.db with several tables");
    let bytes = std::fs::read(path).unwrap();
    let pages: Vec<[u8; PAGE_SIZE]> = bytes.chunks(PAGE_SIZE).map(|c| c.try_into().unwrap()).collect();
    let open = |pages: &Vec<[u8; PAGE_SIZE]>, wal: MemWalStore| -> Result<(), String> {
        let mut store = MemPageStore::new();
        for (i, p) in pages.iter().enumerate() {
            store.write_page(i as u32, p).unwrap();
        }
        let (mut s, _) = PersistentStore::open_with_stores(Box::new(store), Box::new(wal), PersistentStoreConfig::default())
            .map_err(|e| e.to_string())?;
        s.verify_integrity().map(|_| ()).map_err(|e| e.to_string())
    };
    assert_eq!(open(&pages, MemWalStore::new()), Ok(()));
    let catalog_pages: Vec<usize> = (1..pages.len()).filter(|&i| pages[i][0] == 6 || pages[i][4] == 6 || pages[i][8] == 6).collect();
    eprintln!("pages={} catalog candidates={catalog_pages:?} hdr={:02x?}", pages.len(), &pages[catalog_pages[0]][..16]);
    std::panic::set_hook(Box::new(|i| eprintln!("PANIC {i}")));
    let mut panics = 0u32;
    let mut ok = 0u32;
    let mut seed = 77u64;
    let started = std::time::Instant::now();
    let mut n = 0;
    while n < 40_000 && started.elapsed().as_secs() < 25 && panics < 8 {
        n += 1;
        let mut bad = pages.clone();
        let target = if n % 8 == 0 { 0 } else { catalog_pages[(rng(&mut seed) % catalog_pages.len() as u64) as usize] };
        for _ in 0..1 + rng(&mut seed) % 3 {
            let off = 32 + (rng(&mut seed) % if target == 0 { 64 } else { 2600 }) as usize;
            match rng(&mut seed) % 3 {
                0 => bad[target][off] ^= 1 << (rng(&mut seed) % 8),
                1 => bad[target][off] = 0xFF,
                _ => bad[target][off] = 0,
            }
        }
        stamp_page_checksum(&mut bad[target]);
        match catch_unwind(AssertUnwindSafe(|| open(&bad, MemWalStore::new()))) {
            Ok(Ok(())) => ok += 1,
            Ok(Err(_)) => {}
            Err(_) => panics += 1,
        }
    }
    eprintln!("catalog damage trials={n} opened_ok={ok} panics={panics}");

    // Crafted WAL: correctly salted CRCs, random delta payloads.
    let mut wal_panics = 0u32;
    for t in 0..3000u32 {
        let mut wal = MemWalStore::new();
        wal.reset(&WalHeader::new(1).encode()).unwrap();
        let mut frames = Vec::new();
        let len = 2 + (rng(&mut seed) % 64) as usize;
        let payload: Vec<u8> = (0..len).map(|_| (rng(&mut seed) % if t % 2 == 0 { 256 } else { 9 }) as u8).collect();
        encode_page_delta_frame(&mut frames, 1, 1000, 1, 1, &payload);
        encode_commit_frame(&mut frames, 1, 1001, 1);
        wal.append(&frames).unwrap();
        if catch_unwind(AssertUnwindSafe(|| open(&pages, wal))).is_err() {
            wal_panics += 1;
            if wal_panics > 3 {
                break;
            }
        }
    }
    let _ = std::panic::take_hook();
    eprintln!("crafted wal trials=3000 panics={wal_panics}");
}
