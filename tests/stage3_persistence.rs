use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble, read_lenenc_int,
    read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::format::{
    PAGE_SIZE, PageHeader, PageType, SUPERBLOCK_MAGIC_OFFSET, SUPERBLOCK_PAGE_SIZE_OFFSET,
    SUPERBLOCK_VERSION_OFFSET, StorageError, stamp_page_checksum,
};
use rustsql::storage::pager::DB_FILE_NAME;
use rustsql::{
    Catalog, ColumnMeta, ColumnType, ErrorCategory, LoopbackServer, PersistentStore, QueryOutput,
    ServerConfig, Session, Value,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_stage3_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn db_path(&self) -> PathBuf {
        self.path.join(DB_FILE_NAME)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[test]
fn first_script_persists_across_reopen() {
    let dir = TempDir::new("first_script");

    // Run FIRST.md steps 1..=6.
    {
        let mut session = Session::open(dir.path()).expect("open fresh persistent db");
        assert_eq!(
            session.execute_one("SELECT 1;").unwrap(),
            QueryOutput::Rows {
                columns: vec![ColumnMeta::new("1", "", ColumnType::BigInt, true, false)],
                rows: vec![vec![Value::BigInt(1)]],
            }
        );
        session
            .execute_one(
                "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
            )
            .unwrap();
        session
            .execute_one("INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);")
            .unwrap();
        session
            .execute_one("INSERT INTO stock (id, item, qty) VALUES (2, 'Tea', 5);")
            .unwrap();
        assert_eq!(
            session
                .execute_one("UPDATE stock SET qty = qty - 3 WHERE id = 1;")
                .unwrap(),
            QueryOutput::Exec {
                matched_rows: 1,
                changed_rows: 1,
                affected_rows: 1,
            }
        );
        assert_eq!(
            session
                .execute_one("SELECT item, qty FROM stock WHERE id = 1;")
                .unwrap(),
            QueryOutput::Rows {
                columns: vec![
                    ColumnMeta::new("item", "stock", ColumnType::Varchar(64), true, false),
                    ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
                ],
                rows: vec![vec![Value::Text("Coffee".into()), Value::Int(7)]],
            }
        );
        session.with_catalog_mut(|c| c.verify_integrity().unwrap());
        session.flush().unwrap();
    }

    // Reopen same data_dir: verify schema + rows survived, run steps 7..=8 + failure checks.
    {
        let mut session = Session::open(dir.path()).expect("reopen persistent db #1");

        // SHOW CREATE TABLE must survive reopen.
        let QueryOutput::Rows { rows, .. } =
            session.execute_one("SHOW CREATE TABLE stock;").unwrap()
        else {
            panic!("expected SHOW CREATE TABLE rows");
        };
        assert_eq!(rows[0][0], Value::Text("stock".into()));
        let Value::Text(ref ddl) = rows[0][1] else {
            panic!("expected DDL text");
        };
        assert!(ddl.contains("PRIMARY KEY (`id`)"));

        // Step 7: DELETE Tea
        assert_eq!(
            session
                .execute_one("DELETE FROM stock WHERE id = 2;")
                .unwrap(),
            QueryOutput::Exec {
                matched_rows: 1,
                changed_rows: 1,
                affected_rows: 1,
            }
        );

        // Step 8: SELECT Tea -> empty preserving columns
        assert_eq!(
            session
                .execute_one("SELECT item, qty FROM stock WHERE id = 2;")
                .unwrap(),
            QueryOutput::Rows {
                columns: vec![
                    ColumnMeta::new("item", "stock", ColumnType::Varchar(64), true, false),
                    ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
                ],
                rows: vec![],
            }
        );

        // All 4 FIRST.md failure statements + multi-row atomicity checks must leave Coffee / 7 untouched.
        assert_eq!(
            session
                .execute_one("INSERT INTO stock (id, item, qty) VALUES (1, 'Duplicate', 99);")
                .unwrap_err()
                .errno,
            1062
        );
        assert_eq!(
            session
                .execute_one("UPDATE stock SET qty = 2147483648 WHERE id = 1;")
                .unwrap_err()
                .errno,
            1264
        );
        assert_eq!(
            session
                .execute_one("SELECT missing FROM stock WHERE id = 1;")
                .unwrap_err()
                .errno,
            1054
        );
        assert_eq!(
            session
                .execute_one("DELETE FROM stock WHERE id = 1 unexpected;")
                .unwrap_err()
                .errno,
            1064
        );
        // Atomic multi-row insert duplicate 2nd key: key 3 must NOT persist!
        assert_eq!(
            session
                .execute_one(
                    "INSERT INTO stock (id, item, qty) VALUES (3, 'Milk', 1), (1, 'Dup', 99);",
                )
                .unwrap_err()
                .errno,
            1062
        );

        session.with_catalog_mut(|c| c.verify_integrity().unwrap());
        session.flush().unwrap();
    }

    // Reopen a second time and verify ONLY (1, 'Coffee', 7) remains!
    {
        let mut session = Session::open(dir.path()).expect("reopen persistent db #2");
        let out = session
            .execute_one("SELECT id, item, qty FROM stock ORDER BY id;")
            .unwrap();
        assert_eq!(
            out,
            QueryOutput::Rows {
                columns: vec![
                    ColumnMeta::new("id", "stock", ColumnType::Int, true, true),
                    ColumnMeta::new("item", "stock", ColumnType::Varchar(64), true, false),
                    ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
                ],
                rows: vec![vec![
                    Value::Int(1),
                    Value::Text("Coffee".into()),
                    Value::Int(7),
                ]],
            }
        );
        session.with_catalog_mut(|c| c.verify_integrity().unwrap());
    }
}

#[test]
fn randomized_btree_model_check_with_reopens() {
    let dir = TempDir::new("random_model");
    let mut rng = XorShift64::new(0x57A6_E300_1729_0001);

    let mut int_oracle: BTreeMap<i32, (String, i32)> = BTreeMap::new();
    let mut str_oracle: BTreeMap<String, (String, i32)> = BTreeMap::new();

    let mut session = Session::open(dir.path()).unwrap();
    session
        .execute_one(
            "CREATE TABLE int_tbl (id INT PRIMARY KEY, tag VARCHAR(128) NOT NULL, val INT NOT NULL);",
        )
        .unwrap();
    session
        .execute_one(
            "CREATE TABLE str_tbl (k VARCHAR(64) PRIMARY KEY, payload VARCHAR(256) NOT NULL, seq INT NOT NULL);",
        )
        .unwrap();

    // Also exercise a heap (RowID) table across reopens.
    session
        .execute_one("CREATE TABLE heap_log (tag VARCHAR(32) NOT NULL, note VARCHAR(64));")
        .unwrap();
    session
        .execute_one("INSERT INTO heap_log (tag, note) VALUES ('boot', 'ok'), ('run', 'active');")
        .unwrap();

    let mut max_int_height = 0u32;
    let mut max_str_height = 0u32;
    let mut saw_free_pages = false;

    for op in 1..=3000usize {
        let use_int = (op % 2) == 1;
        let action = rng.gen_range(100);

        if use_int {
            // Key domain [-250..250) creates plenty of inserts, updates, deletes, reinserts, and splits.
            let key = (rng.gen_range(500) as i32) - 250;
            let payload_len = 24 + rng.gen_range(96);
            let tag = format!("t{op:04}_{}", "a".repeat(payload_len.saturating_sub(6)));
            let val = (rng.next_u64() as i32) % 100_000;

            if action < 48 {
                // INSERT (or duplicate PK rejection if key already exists)
                let res = session.execute_with_params(
                    "INSERT INTO int_tbl (id, tag, val) VALUES (?, ?, ?);",
                    &[Value::Int(key), Value::Text(tag.clone()), Value::Int(val)],
                );
                if let Entry::Vacant(e) = int_oracle.entry(key) {
                    res.unwrap();
                    e.insert((tag, val));
                } else {
                    assert_eq!(res.unwrap_err().errno, 1062);
                }
            } else if action < 74 {
                // UPDATE existing or missing key
                let res = session
                    .execute_with_params(
                        "UPDATE int_tbl SET tag = ?, val = ? WHERE id = ?;",
                        &[Value::Text(tag.clone()), Value::Int(val), Value::Int(key)],
                    )
                    .unwrap();
                let QueryOutput::Exec { matched_rows, .. } = res else {
                    panic!("expected exec");
                };
                if let Some(entry) = int_oracle.get_mut(&key) {
                    assert_eq!(matched_rows, 1);
                    *entry = (tag, val);
                } else {
                    assert_eq!(matched_rows, 0);
                }
            } else if action < 94 {
                // DELETE existing or missing key
                let res = session
                    .execute_with_params("DELETE FROM int_tbl WHERE id = ?;", &[Value::Int(key)])
                    .unwrap();
                let QueryOutput::Exec { affected_rows, .. } = res else {
                    panic!("expected exec");
                };
                if int_oracle.remove(&key).is_some() {
                    assert_eq!(affected_rows, 1);
                } else {
                    assert_eq!(affected_rows, 0);
                }
            } else {
                // Burst delete a slice of keys to force empty-leaf reclamation!
                let start = (rng.gen_range(400) as i32) - 200;
                for dk in start..start + 40 {
                    let res = session
                        .execute_with_params("DELETE FROM int_tbl WHERE id = ?;", &[Value::Int(dk)])
                        .unwrap();
                    let QueryOutput::Exec { affected_rows, .. } = res else {
                        panic!("expected exec");
                    };
                    let expected = u64::from(int_oracle.remove(&dk).is_some());
                    assert_eq!(affected_rows, expected);
                }
            }
        } else {
            let bucket = rng.gen_range(420);
            let key = format!(
                "k-{bucket:04}-{}",
                if bucket.is_multiple_of(3) { "α" } else { "z" }
            );
            let plen = 40 + rng.gen_range(160);
            let payload = format!("p{op:04}_{}", "b".repeat(plen));
            let seq = op as i32;

            if action < 48 {
                let res = session.execute_with_params(
                    "INSERT INTO str_tbl (k, payload, seq) VALUES (?, ?, ?);",
                    &[
                        Value::Text(key.clone()),
                        Value::Text(payload.clone()),
                        Value::Int(seq),
                    ],
                );
                if let Entry::Vacant(e) = str_oracle.entry(key) {
                    res.unwrap();
                    e.insert((payload, seq));
                } else {
                    assert_eq!(res.unwrap_err().errno, 1062);
                }
            } else if action < 74 {
                let res = session
                    .execute_with_params(
                        "UPDATE str_tbl SET payload = ?, seq = ? WHERE k = ?;",
                        &[
                            Value::Text(payload.clone()),
                            Value::Int(seq),
                            Value::Text(key.clone()),
                        ],
                    )
                    .unwrap();
                let QueryOutput::Exec { matched_rows, .. } = res else {
                    panic!("expected exec");
                };
                if let Some(entry) = str_oracle.get_mut(&key) {
                    assert_eq!(matched_rows, 1);
                    *entry = (payload, seq);
                } else {
                    assert_eq!(matched_rows, 0);
                }
            } else if action < 94 {
                let res = session
                    .execute_with_params(
                        "DELETE FROM str_tbl WHERE k = ?;",
                        &[Value::Text(key.clone())],
                    )
                    .unwrap();
                let QueryOutput::Exec { affected_rows, .. } = res else {
                    panic!("expected exec");
                };
                if str_oracle.remove(&key).is_some() {
                    assert_eq!(affected_rows, 1);
                } else {
                    assert_eq!(affected_rows, 0);
                }
            } else {
                // Burst delete to empty VARCHAR leaves and feed free-list.
                let start = rng.gen_range(360);
                for b in start..start + 45 {
                    let dk = format!("k-{b:04}-{}", if b.is_multiple_of(3) { "α" } else { "z" });
                    let res = session
                        .execute_with_params(
                            "DELETE FROM str_tbl WHERE k = ?;",
                            &[Value::Text(dk.clone())],
                        )
                        .unwrap();
                    let QueryOutput::Exec { affected_rows, .. } = res else {
                        panic!("expected exec");
                    };
                    let expected = u64::from(str_oracle.remove(&dk).is_some());
                    assert_eq!(affected_rows, expected);
                }
            }
        }

        // Every 500 operations: verify full DB integrity, close, reopen from disk, and verify
        // 100% agreement with both ordered BTreeMap oracles on full scan AND point lookups!
        if op.is_multiple_of(500) {
            let stats = session
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
            if stats.free_pages > 0 {
                saw_free_pages = true;
            }
            max_int_height = max_int_height.max(stats.tables["int_tbl"].height);
            max_str_height = max_str_height.max(stats.tables["str_tbl"].height);

            session.flush().unwrap();
            drop(session);

            // Reopen fresh from disk.
            session = Session::open(dir.path()).expect("reopen after 500 ops");
            let reopened_stats = session
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
            assert_eq!(
                reopened_stats.tables["int_tbl"].entry_count,
                int_oracle.len() as u64
            );
            assert_eq!(
                reopened_stats.tables["str_tbl"].entry_count,
                str_oracle.len() as u64
            );

            // Verify full ordered scan on int_tbl (natural B+ tree leaf-chain order matches BTreeMap!).
            let QueryOutput::Rows { rows, .. } = session
                .execute_one("SELECT id, tag, val FROM int_tbl;")
                .unwrap()
            else {
                panic!("expected int_tbl rows");
            };
            let expected_int: Vec<Vec<Value>> = int_oracle
                .iter()
                .map(|(&id, (tag, val))| {
                    vec![Value::Int(id), Value::Text(tag.clone()), Value::Int(*val)]
                })
                .collect();
            assert_eq!(rows, expected_int, "int_tbl scan mismatch at op {op}");

            // Point lookup every existing int_tbl key + sample absent keys.
            for (&id, (tag, val)) in &int_oracle {
                let QueryOutput::Rows { rows, .. } = session
                    .execute_with_params(
                        "SELECT tag, val FROM int_tbl WHERE id = ?;",
                        &[Value::Int(id)],
                    )
                    .unwrap()
                else {
                    panic!("expected point lookup rows");
                };
                assert_eq!(rows, vec![vec![Value::Text(tag.clone()), Value::Int(*val)]]);
            }
            for absent in [-999, 999, 12345] {
                let QueryOutput::Rows { rows, .. } = session
                    .execute_with_params(
                        "SELECT tag FROM int_tbl WHERE id = ?;",
                        &[Value::Int(absent)],
                    )
                    .unwrap()
                else {
                    panic!("expected absent lookup rows");
                };
                assert!(rows.is_empty());
            }

            // Verify full ordered scan on str_tbl.
            let QueryOutput::Rows { rows, .. } = session
                .execute_one("SELECT k, payload, seq FROM str_tbl;")
                .unwrap()
            else {
                panic!("expected str_tbl rows");
            };
            let expected_str: Vec<Vec<Value>> = str_oracle
                .iter()
                .map(|(k, (payload, seq))| {
                    vec![
                        Value::Text(k.clone()),
                        Value::Text(payload.clone()),
                        Value::Int(*seq),
                    ]
                })
                .collect();
            assert_eq!(rows, expected_str, "str_tbl scan mismatch at op {op}");

            // Point lookup every existing str_tbl key.
            for (k, (payload, seq)) in &str_oracle {
                let QueryOutput::Rows { rows, .. } = session
                    .execute_with_params(
                        "SELECT payload, seq FROM str_tbl WHERE k = ?;",
                        &[Value::Text(k.clone())],
                    )
                    .unwrap()
                else {
                    panic!("expected str point lookup");
                };
                assert_eq!(
                    rows,
                    vec![vec![Value::Text(payload.clone()), Value::Int(*seq)]]
                );
            }
        }
    }

    // Verify heap table survived all 6 reopens intact.
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT tag, note FROM heap_log;")
        .unwrap()
    else {
        panic!("expected heap_log rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("boot".into()), Value::Text("ok".into())],
            vec![Value::Text("run".into()), Value::Text("active".into())],
        ]
    );

    assert!(
        max_int_height >= 1 && max_str_height >= 1,
        "expected multi-level B+ tree splits (int_h={max_int_height}, str_h={max_str_height})"
    );
    assert!(
        saw_free_pages,
        "expected burst deletes to reclaim pages onto the free-list"
    );
}

#[test]
fn sequential_append_fill_factor_beats_symmetric_split() {
    let dir = TempDir::new("seq_append_fill");
    let count = 2000i32;

    {
        let mut session = Session::open(dir.path()).unwrap();
        session
            .execute_one(
                "CREATE TABLE seq_items (id INT PRIMARY KEY, body VARCHAR(128) NOT NULL, qty INT NOT NULL);",
            )
            .unwrap();

        for i in 1..=count {
            let body = format!("sequential-item-{i:05}-{}", "x".repeat(88));
            session
                .execute_with_params(
                    "INSERT INTO seq_items (id, body, qty) VALUES (?, ?, ?);",
                    &[Value::Int(i), Value::Text(body), Value::Int(i * 2)],
                )
                .unwrap();
        }
        session.flush().unwrap();
    }

    // Reopen from disk and measure true on-disk fill factor and SAF!
    let mut session = Session::open(dir.path()).unwrap();
    let store_stats = session
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
    let bstats = store_stats.tables["seq_items"];
    assert_eq!(bstats.entry_count, count as u64);
    assert!(bstats.height >= 1, "expected multi-level tree");
    assert!(
        bstats.leaf_pages >= 20,
        "expected >= 20 leaf pages, got {}",
        bstats.leaf_pages
    );

    let fill = bstats.leaf_fill_factor();
    let saf = bstats.space_amplification();
    println!(
        "sequential_append(2000 rows): height={}, leaf_pages={}, internal_pages={}, fill_factor={:.2}%, SAF={:.3}x",
        bstats.height,
        bstats.leaf_pages,
        bstats.internal_pages,
        fill * 100.0,
        saf
    );
    assert!(
        fill >= 0.75,
        "sequential append leaf fill factor must be >= 75% (got {:.2}%)",
        fill * 100.0
    );
    assert!(
        saf <= 1.35,
        "sequential append SAF must be <= 1.35x (got {:.3}x)",
        saf
    );

    // Verify full ordered scan and spot checks match 100%.
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT id, qty FROM seq_items;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), count as usize);
    for (idx, row) in rows.iter().enumerate() {
        let expected_id = (idx + 1) as i32;
        assert_eq!(row[0], Value::Int(expected_id));
        assert_eq!(row[1], Value::Int(expected_id * 2));
    }
}

#[test]
fn overflow_values_persist_update_delete_and_reclaim() {
    let dir = TempDir::new("overflow_reclaim");

    let make_doc = |id: i32, chars: usize, tag: &str| -> String {
        let mut s = format!("DOC-{id:02}-{tag}-");
        // Mix ASCII and multi-byte UTF-8 (`茶` = 3 bytes) to stress byte vs char lengths.
        while s.chars().count() < chars {
            if s.chars().count().is_multiple_of(20) {
                s.push('茶');
            } else {
                s.push((b'a' + ((id as u8).wrapping_add(s.len() as u8) % 26)) as char);
            }
        }
        s
    };

    let mut expected: BTreeMap<i32, String> = BTreeMap::new();

    // 1. Insert 10 multi-KiB VARCHAR(16384) rows spanning multiple overflow pages each.
    {
        let mut session = Session::open(dir.path()).unwrap();
        session
            .execute_one(
                "CREATE TABLE docs (id INT PRIMARY KEY, body VARCHAR(16384) NOT NULL, note VARCHAR(64));",
            )
            .unwrap();

        for id in 1..=10i32 {
            let body = make_doc(id, 10_000 + (id as usize) * 500, "v1");
            assert!(body.len() > 11_000, "expected multi-page overflow payload");
            session
                .execute_with_params(
                    "INSERT INTO docs (id, body, note) VALUES (?, ?, ?);",
                    &[
                        Value::Int(id),
                        Value::Text(body.clone()),
                        Value::Text(format!("note-{id}")),
                    ],
                )
                .unwrap();
            expected.insert(id, body);
        }

        let stats = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert!(
            stats.tables["docs"].overflow_pages >= 20,
            "expected >= 20 overflow pages, got {}",
            stats.tables["docs"].overflow_pages
        );
        session.flush().unwrap();
    }

    // 2. Reopen, verify byte-exact contents, then update (grow, shrink to inline, regrow).
    {
        let mut session = Session::open(dir.path()).unwrap();
        for (&id, exp_body) in &expected {
            let QueryOutput::Rows { rows, .. } = session
                .execute_with_params("SELECT body FROM docs WHERE id = ?;", &[Value::Int(id)])
                .unwrap()
            else {
                panic!("expected doc row");
            };
            assert_eq!(rows, vec![vec![Value::Text(exp_body.clone())]]);
        }

        // Update id=1: overflow -> bigger overflow (old overflow pages reclaimed).
        let bigger = make_doc(1, 16_000, "v2-big");
        session
            .execute_with_params(
                "UPDATE docs SET body = ? WHERE id = 1;",
                &[Value::Text(bigger.clone())],
            )
            .unwrap();
        expected.insert(1, bigger);

        // Update id=2: overflow -> short inline string (all overflow pages freed!).
        let short = "short-inline-value".to_owned();
        session
            .execute_with_params(
                "UPDATE docs SET body = ? WHERE id = 2;",
                &[Value::Text(short.clone())],
            )
            .unwrap();
        expected.insert(2, short);

        let stats_after_shrink = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert!(
            stats_after_shrink.free_pages >= 2,
            "expected overflow pages returned to free-list after shrinking row 2"
        );

        // Update id=2: inline -> overflow again!
        let regrown = make_doc(2, 12_500, "v3-regrown");
        session
            .execute_with_params(
                "UPDATE docs SET body = ? WHERE id = 2;",
                &[Value::Text(regrown.clone())],
            )
            .unwrap();
        expected.insert(2, regrown);

        // Delete rows 3..=10 and verify massive overflow page reclamation.
        for id in 3..=10i32 {
            session
                .execute_with_params("DELETE FROM docs WHERE id = ?;", &[Value::Int(id)])
                .unwrap();
            expected.remove(&id);
        }
        let stats_after_delete = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        let total_pages_before_reinsert = stats_after_delete.total_pages;
        assert!(
            stats_after_delete.free_pages >= 16,
            "expected >= 16 reclaimed overflow pages on free-list, got {}",
            stats_after_delete.free_pages
        );

        // Reinsert 6 new large overflow rows -> must reuse free-list pages without growing file!
        for id in 101..=106i32 {
            let body = make_doc(id, 11_000, "reused");
            session
                .execute_with_params(
                    "INSERT INTO docs (id, body, note) VALUES (?, ?, ?);",
                    &[Value::Int(id), Value::Text(body.clone()), Value::Null],
                )
                .unwrap();
            expected.insert(id, body);
        }
        let stats_after_reinsert = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert_eq!(
            stats_after_reinsert.total_pages, total_pages_before_reinsert,
            "re-inserted overflow values should reuse reclaimed free-list pages without extending file"
        );
        session.flush().unwrap();
    }

    // 3. Final reopen: verify byte-exact full scan and complete page accounting.
    {
        let mut session = Session::open(dir.path()).unwrap();
        let QueryOutput::Rows { rows, .. } = session
            .execute_one("SELECT id, body FROM docs ORDER BY id;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        let exp_rows: Vec<Vec<Value>> = expected
            .iter()
            .map(|(&id, body)| vec![Value::Int(id), Value::Text(body.clone())])
            .collect();
        assert_eq!(rows, exp_rows);
        session.with_catalog_mut(|c| c.verify_integrity().unwrap());
    }
}

#[test]
fn corrupt_pages_and_unknown_versions_fail_closed() {
    // Build a clean baseline database containing a B+ tree leaf AND an overflow page.
    let base_dir = TempDir::new("corrupt_base");
    let overflow_payload = "O".repeat(12_000);
    let leaf_page_id: u32;
    let overflow_page_id: u32;
    let catalog_page_id: u32;

    {
        let mut session = Session::open(base_dir.path()).unwrap();
        session
            .execute_one("CREATE TABLE docs (id INT PRIMARY KEY, body VARCHAR(16384) NOT NULL);")
            .unwrap();
        session
            .execute_with_params(
                "INSERT INTO docs (id, body) VALUES (?, ?);",
                &[Value::Int(1), Value::Text("inline-row".to_owned())],
            )
            .unwrap();
        session
            .execute_with_params(
                "INSERT INTO docs (id, body) VALUES (?, ?);",
                &[Value::Int(2), Value::Text(overflow_payload)],
            )
            .unwrap();
        session.flush().unwrap();

        // Inspect page types in the clean file to locate exact leaf, overflow, and catalog pages.
        let (lpid, opid, cpid) = session.with_catalog_mut(|c| {
            let store = c.persistent_store_mut().unwrap();
            let total = store.pager().superblock().total_pages;
            let mut found_leaf = 0;
            let mut found_ov = 0;
            let mut found_cat = 0;
            for pid in 1..total {
                let page = store.pager_mut().read_page(pid).unwrap();
                let hdr = PageHeader::decode(page, pid).unwrap();
                match hdr.page_type {
                    PageType::BTreeLeaf if found_leaf == 0 => found_leaf = pid,
                    PageType::Overflow if found_ov == 0 => found_ov = pid,
                    PageType::CatalogPage if found_cat == 0 => found_cat = pid,
                    _ => {}
                }
            }
            (found_leaf, found_ov, found_cat)
        });
        leaf_page_id = lpid;
        overflow_page_id = opid;
        catalog_page_id = cpid;
        assert!(leaf_page_id > 0 && overflow_page_id > 0 && catalog_page_id > 0);
    }

    let baseline_bytes = fs::read(base_dir.db_path()).unwrap();
    let clone_db = |label: &str, bytes: &[u8]| -> TempDir {
        let d = TempDir::new(label);
        fs::write(d.db_path(), bytes).unwrap();
        // A database without its log is refused before its pages are looked at.
        fs::copy(
            base_dir.path().join("rustsql.wal"),
            d.path().join("rustsql.wal"),
        )
        .unwrap();
        d
    };

    // Case 1: Bad magic -> InvalidMagic
    {
        let mut bytes = baseline_bytes.clone();
        bytes[SUPERBLOCK_MAGIC_OFFSET..SUPERBLOCK_MAGIC_OFFSET + 8].copy_from_slice(b"BADMAGIC");
        let d = clone_db("bad_magic", &bytes);
        assert!(matches!(
            PersistentStore::open(d.path()),
            Err(StorageError::InvalidMagic(_))
        ));
        assert_eq!(
            Catalog::open(d.path()).unwrap_err().category,
            ErrorCategory::Storage
        );
    }

    // Case 2: Unsupported format version 99 (with valid recomputed CRC32!) -> UnsupportedVersion(99)
    {
        let mut bytes = baseline_bytes.clone();
        let mut page0 = [0u8; PAGE_SIZE];
        page0.copy_from_slice(&bytes[..PAGE_SIZE]);
        page0[SUPERBLOCK_VERSION_OFFSET..SUPERBLOCK_VERSION_OFFSET + 4]
            .copy_from_slice(&99u32.to_le_bytes());
        stamp_page_checksum(&mut page0);
        bytes[..PAGE_SIZE].copy_from_slice(&page0);
        let d = clone_db("bad_version", &bytes);
        assert!(matches!(
            PersistentStore::open(d.path()),
            Err(StorageError::UnsupportedVersion(99))
        ));
    }

    // Case 3: Unsupported page size 4096 (with valid recomputed CRC32!) -> UnsupportedPageSize(4096)
    {
        let mut bytes = baseline_bytes.clone();
        let mut page0 = [0u8; PAGE_SIZE];
        page0.copy_from_slice(&bytes[..PAGE_SIZE]);
        page0[SUPERBLOCK_PAGE_SIZE_OFFSET..SUPERBLOCK_PAGE_SIZE_OFFSET + 4]
            .copy_from_slice(&4096u32.to_le_bytes());
        stamp_page_checksum(&mut page0);
        bytes[..PAGE_SIZE].copy_from_slice(&page0);
        let d = clone_db("bad_pagesize", &bytes);
        assert!(matches!(
            PersistentStore::open(d.path()),
            Err(StorageError::UnsupportedPageSize(4096))
        ));
    }

    // Case 4: Truncated files (partial page 0 AND dropped final page) -> TruncatedFile
    {
        let d_partial = clone_db("trunc_partial", &baseline_bytes[..4096]);
        assert!(matches!(
            PersistentStore::open(d_partial.path()),
            Err(StorageError::TruncatedFile { .. })
        ));

        let d_missing_tail = clone_db(
            "trunc_tail",
            &baseline_bytes[..baseline_bytes.len() - PAGE_SIZE],
        );
        assert!(matches!(
            PersistentStore::open(d_missing_tail.path()),
            Err(StorageError::TruncatedFile { .. })
        ));
    }

    // Case 5: 1-bit flip in superblock -> CorruptChecksum on page 0
    {
        let mut bytes = baseline_bytes.clone();
        bytes[100] ^= 0x01;
        let d = clone_db("flip_superblock", &bytes);
        assert!(matches!(
            PersistentStore::open(d.path()),
            Err(StorageError::CorruptChecksum { page_id: 0, .. })
        ));
    }

    // Case 6: 1-bit flip in B+ tree leaf page -> CorruptChecksum on read (zero panics!)
    {
        let mut bytes = baseline_bytes.clone();
        let off = (leaf_page_id as usize) * PAGE_SIZE + 64;
        bytes[off] ^= 0x04;
        let d = clone_db("flip_leaf", &bytes);
        let mut store = PersistentStore::open(d.path()).expect("open succeeds before reading leaf");
        let err = store.scan_rows("docs").unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id, .. } if page_id == leaf_page_id),
            "expected CorruptChecksum on leaf page {leaf_page_id}, got {err:?}"
        );
        drop(store);

        // Also verify SQL Session surfaces ErrorCategory::Storage cleanly without panicking.
        let mut session = Session::open(d.path()).unwrap();
        let sql_err = session
            .execute_one("SELECT id, body FROM docs WHERE id = 1;")
            .unwrap_err();
        assert_eq!(sql_err.category, ErrorCategory::Storage);
    }

    // Case 7: 1-bit flip in overflow page -> inline row 1 still reads, overflow row 2 fails closed!
    {
        let mut bytes = baseline_bytes.clone();
        let off = (overflow_page_id as usize) * PAGE_SIZE + 500;
        bytes[off] ^= 0x80;
        let d = clone_db("flip_overflow", &bytes);
        let mut store = PersistentStore::open(d.path()).unwrap();
        let err = store.verify_integrity().unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id, .. } if page_id == overflow_page_id),
            "expected CorruptChecksum on overflow page {overflow_page_id}, got {err:?}"
        );
        drop(store);

        let mut session = Session::open(d.path()).unwrap();
        // Row 1 is inline and unaffected; row 2 touches the flipped overflow page and fails closed.
        assert!(
            session
                .execute_one("SELECT body FROM docs WHERE id = 1;")
                .is_ok()
        );
        let sql_err = session
            .execute_one("SELECT body FROM docs WHERE id = 2;")
            .unwrap_err();
        assert_eq!(sql_err.category, ErrorCategory::Storage);
    }

    // Bonus Case 8: 1-bit flip in CatalogPage -> CorruptChecksum immediately on open!
    {
        let mut bytes = baseline_bytes;
        let off = (catalog_page_id as usize) * PAGE_SIZE + 48;
        bytes[off] ^= 0x02;
        let d = clone_db("flip_catalog", &bytes);
        assert!(matches!(
            PersistentStore::open(d.path()),
            Err(StorageError::CorruptChecksum { page_id, .. }) if page_id == catalog_page_id
        ));
    }
}

#[test]
fn directory_lock_prevents_concurrent_open() {
    let dir = TempDir::new("dir_lock");
    let first = Catalog::open_storage(dir.path()).expect("first open acquires exclusive lock");

    // Second open on the exact same directory MUST fail immediately with DirectoryLocked!
    let second_err = Catalog::open_storage(dir.path()).unwrap_err();
    assert!(
        matches!(second_err, StorageError::DirectoryLocked(_)),
        "expected StorageError::DirectoryLocked, got {second_err:?}"
    );

    // High-level Catalog::open maps it cleanly to SqlError(ErrorCategory::Storage).
    let sql_err = Catalog::open(dir.path()).unwrap_err();
    assert_eq!(sql_err.category, ErrorCategory::Storage);
    assert!(sql_err.message.contains("locked"));

    // Once the first handle drops, reopening succeeds cleanly.
    drop(first);
    let reopened = Catalog::open_storage(dir.path()).expect("reopen succeeds after unlock");
    assert_eq!(reopened.table_count(), 0);
}

// --- Minimal wire client helper for testing LoopbackServer and `rustsql serve` restart persistence ---

fn wire_connect(port: u16, user: &str, password: &str, database: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let (seq, greeting) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(seq, 0);
    let mut pos = 1;
    let nul = greeting[pos..].iter().position(|&b| b == 0).unwrap();
    pos += nul + 1 + 4;
    let mut nonce = [0u8; 20];
    nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    nonce[8..20].copy_from_slice(&greeting[pos..pos + 12]);

    let caps = CLIENT_LONG_PASSWORD
        | CLIENT_FOUND_ROWS
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT_DEPRECATE_EOF;

    let token = compute_caching_sha2_scramble(password, &nonce);
    let mut resp = Vec::new();
    resp.extend_from_slice(&caps.to_le_bytes());
    resp.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
    resp.push(46);
    resp.extend_from_slice(&[0u8; 23]);
    resp.extend_from_slice(user.as_bytes());
    resp.push(0);
    write_lenenc_int(&mut resp, token.len() as u64);
    resp.extend_from_slice(&token);
    resp.extend_from_slice(database.as_bytes());
    resp.push(0);
    resp.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    resp.push(0);

    write_packet(&mut stream, 1, &resp).unwrap();
    stream.flush().unwrap();

    let (_, more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(more, vec![0x01, 0x03]);
    let (_, ok) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(ok[0], 0x00);
    stream
}

fn wire_query_rows(stream: &mut TcpStream, sql: &str) -> Vec<Vec<Option<String>>> {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(COM_QUERY);
    payload.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &payload).unwrap();
    stream.flush().unwrap();

    let (_, first) = read_packet(stream, 1024 * 1024).unwrap().unwrap();
    if first[0] == 0x00 {
        return Vec::new();
    }
    assert_ne!(
        first[0],
        0xFF,
        "unexpected ERR packet: {}",
        String::from_utf8_lossy(&first[9..])
    );

    let mut pos = 0;
    let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
    for _ in 0..col_count {
        let _ = read_packet(stream, 1024 * 1024).unwrap().unwrap();
    }
    let mut rows = Vec::new();
    loop {
        let (_, pkt) = read_packet(stream, 1024 * 1024).unwrap().unwrap();
        if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
            break;
        }
        let mut rpos = 0;
        let mut row = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            if pkt[rpos] == 0xFB {
                rpos += 1;
                row.push(None);
            } else {
                let len = read_lenenc_int(&pkt, &mut rpos).unwrap() as usize;
                let s = std::str::from_utf8(&pkt[rpos..rpos + len])
                    .unwrap()
                    .to_owned();
                rpos += len;
                row.push(Some(s));
            }
        }
        rows.push(row);
    }
    rows
}

fn wire_quit(mut stream: TcpStream) {
    let _ = write_packet(&mut stream, 0, &[COM_QUIT]);
    let _ = stream.flush();
}

fn run_cli_with_dir(data_dir: &Path, stdin_sql: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustsql cli");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_sql.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_and_wire_server_survive_restart() {
    // Part A: CLI `--data-dir` across two independent OS processes.
    {
        let cli_dir = TempDir::new("cli_persist");
        let setup_sql = "\
            CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);\n\
            INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10), (2, 'Tea', 5);\n\
            UPDATE stock SET qty = qty - 3 WHERE id = 1;\n\
            DELETE FROM stock WHERE id = 2;\n\
            CREATE TABLE audit (tag VARCHAR(32) NOT NULL, note VARCHAR(64));\n\
            INSERT INTO audit (tag, note) VALUES ('init', 'saved');\n";
        let out1 = run_cli_with_dir(cli_dir.path(), setup_sql);
        assert!(
            out1.status.success(),
            "cli run 1 failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );

        let out2 = run_cli_with_dir(
            cli_dir.path(),
            "SELECT item, qty FROM stock WHERE id = 1;\nSELECT tag, note FROM audit;\n",
        );
        assert!(
            out2.status.success(),
            "cli run 2 failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        let stdout2 = String::from_utf8(out2.stdout).unwrap();
        assert!(
            stdout2.contains("Coffee\t7\n1 row(s) in set\n"),
            "{stdout2}"
        );
        assert!(
            stdout2.contains("init\tsaved\n1 row(s) in set\n"),
            "{stdout2}"
        );
    }

    // Part B: In-process `LoopbackServer` shutdown + restart on the same `data_dir`.
    {
        let srv_dir = TempDir::new("server_restart");
        {
            let cfg =
                ServerConfig::new(0, "lab", "stage3-pw", "lab_db").with_data_dir(srv_dir.path());
            let mut srv = LoopbackServer::bind(cfg).unwrap();
            let mut conn = wire_connect(srv.port(), "lab", "stage3-pw", "lab_db");
            wire_query_rows(
                &mut conn,
                "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL)",
            );
            wire_query_rows(
                &mut conn,
                "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10), (2, 'Tea', 5)",
            );
            wire_query_rows(&mut conn, "UPDATE stock SET qty = qty - 3 WHERE id = 1");
            wire_query_rows(&mut conn, "DELETE FROM stock WHERE id = 2");
            wire_quit(conn);
            srv.shutdown();
        }

        {
            let cfg =
                ServerConfig::new(0, "lab", "stage3-pw", "lab_db").with_data_dir(srv_dir.path());
            let mut srv = LoopbackServer::bind(cfg).unwrap();
            let mut conn = wire_connect(srv.port(), "lab", "stage3-pw", "lab_db");
            let rows = wire_query_rows(&mut conn, "SELECT id, item, qty FROM stock ORDER BY id");
            assert_eq!(
                rows,
                vec![vec![
                    Some("1".to_owned()),
                    Some("Coffee".to_owned()),
                    Some("7".to_owned()),
                ]]
            );
            let ddl_rows = wire_query_rows(&mut conn, "SHOW CREATE TABLE stock");
            assert_eq!(ddl_rows[0][0].as_deref(), Some("stock"));
            assert!(
                ddl_rows[0][1]
                    .as_deref()
                    .unwrap()
                    .contains("PRIMARY KEY (`id`)")
            );
            wire_quit(conn);
            srv.shutdown();
        }
    }

    // Part C: Subprocess `rustsql serve --data-dir` restart!
    {
        let sub_dir = TempDir::new("serve_subproc_restart");
        let bin = env!("CARGO_BIN_EXE_rustsql");

        let spawn_serve = || {
            let mut child = Command::new(bin)
                .arg("serve")
                .args(["--port", "0", "--user", "lab", "--database", "persistdb"])
                .arg("--data-dir")
                .arg(sub_dir.path())
                .env("RUSTSQL_PASSWORD", "serve-restart-pw")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();

            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut ready = String::new();
            reader.read_line(&mut ready).unwrap();
            let marker = "\"port\":";
            let start = ready.find(marker).expect(&ready) + marker.len();
            let end = ready[start..].find(',').unwrap() + start;
            let port: u16 = ready[start..end].parse().unwrap();
            (child, port)
        };

        let (mut child1, port1) = spawn_serve();
        let mut c1 = wire_connect(port1, "lab", "serve-restart-pw", "persistdb");
        wire_query_rows(
            &mut c1,
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL)",
        );
        wire_query_rows(
            &mut c1,
            "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10)",
        );
        wire_query_rows(&mut c1, "UPDATE stock SET qty = qty - 3 WHERE id = 1");
        wire_quit(c1);
        let _ = child1.kill();
        let _ = child1.wait();

        let (mut child2, port2) = spawn_serve();
        let mut c2 = wire_connect(port2, "lab", "serve-restart-pw", "persistdb");
        let rows = wire_query_rows(&mut c2, "SELECT item, qty FROM stock WHERE id = 1");
        assert_eq!(
            rows,
            vec![vec![Some("Coffee".to_owned()), Some("7".to_owned())]]
        );
        wire_quit(c2);
        let _ = child2.kill();
        let _ = child2.wait();
    }
}

#[test]
fn persistent_pk_update_collision_and_key_too_large_fail_atomically() {
    let dir = TempDir::new("pk_update_and_key_limit");

    {
        let mut session = Session::open(dir.path()).unwrap();
        session
            .execute_one("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);")
            .unwrap();
        session
            .execute_one("INSERT INTO items (id, name) VALUES (1, 'One'), (2, 'Two');")
            .unwrap();

        // PK update collision rolls back atomically.
        let err = session
            .execute_one("UPDATE items SET id = 2 WHERE id = 1;")
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::Constraint);
        assert_eq!(err.errno, 1062);

        // Non-colliding PK swap across both rows succeeds atomically (`id = id + 10`)!
        assert_eq!(
            session
                .execute_one("UPDATE items SET id = id + 10;")
                .unwrap(),
            QueryOutput::Exec {
                matched_rows: 2,
                changed_rows: 2,
                affected_rows: 2,
            }
        );

        // VARCHAR primary key > MAX_KEY_BYTES (1536) fails closed with ErrorCategory::Storage
        // BEFORE mutating earlier rows in a multi-row INSERT!
        session
            .execute_one("CREATE TABLE wide_pk (k VARCHAR(2048) PRIMARY KEY, v INT NOT NULL);")
            .unwrap();
        let ok_key = "valid-key".to_owned();
        let huge_key = "K".repeat(1600);
        let err = session
            .execute_with_params(
                "INSERT INTO wide_pk (k, v) VALUES (?, 1), (?, 2);",
                &[Value::Text(ok_key), Value::Text(huge_key)],
            )
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::Storage);
        assert!(err.message.contains("exceeds maximum"));

        session.with_catalog_mut(|c| c.verify_integrity().unwrap());
        session.flush().unwrap();
    }

    // Reopen and verify exact persisted state.
    let mut session = Session::open(dir.path()).unwrap();
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT id, name FROM items ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(11), Value::Text("One".into())],
            vec![Value::Int(12), Value::Text("Two".into())],
        ]
    );
    let QueryOutput::Rows { rows, .. } = session.execute_one("SELECT k, v FROM wide_pk;").unwrap()
    else {
        panic!("expected wide_pk rows");
    };
    assert!(
        rows.is_empty(),
        "failed multi-row insert must not persist row 1"
    );
    session.with_catalog_mut(|c| c.verify_integrity().unwrap());
}
