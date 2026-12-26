use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    SERVER_STATUS_IN_TRANS, compute_caching_sha2_scramble, read_lenenc_int, read_packet,
    write_lenenc_int, write_packet,
};
use rustsql::storage::format::StorageError;
use rustsql::storage::pager::FilePageStore;
use rustsql::storage::wal::{FileWalStore, WAL_HEADER_SIZE, WalStore};
use rustsql::{
    Catalog, ErrorCategory, FaultDiskBackend, LoopbackServer, PersistentStore,
    PersistentStoreConfig, QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, Value,
};

#[path = "support/waits.rs"]
mod waits;
use waits::{HANG, wait_until};

// ============================================================================
// Shared Stage 6 Test Helpers
// ============================================================================

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rustsql_s6_{label}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
#[allow(dead_code)]
enum WireResponse {
    Ok {
        affected_rows: u64,
        status_flags: u16,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    ResultSet {
        rows: Vec<Vec<Option<String>>>,
        status_flags: u16,
    },
}

struct WireClient {
    stream: TcpStream,
}

impl WireClient {
    fn connect(port: u16, user: &str, password: &str, db: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        let (_, greeting) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        let mut pos = 1usize;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1;
        pos += 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        let caps: u32 = CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_FOUND_ROWS
            | CLIENT_TRANSACTIONS
            | CLIENT_DEPRECATE_EOF;
        let scramble = compute_caching_sha2_scramble(password, &nonce);

        let mut payload = Vec::new();
        payload.extend_from_slice(&caps.to_le_bytes());
        payload.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        payload.push(255);
        payload.extend_from_slice(&[0u8; 23]);
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        write_lenenc_int(&mut payload, scramble.len() as u64);
        payload.extend_from_slice(&scramble);
        payload.extend_from_slice(db.as_bytes());
        payload.push(0);
        payload.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        payload.push(0);

        write_packet(&mut stream, 1, &payload).unwrap();
        stream.flush().unwrap();

        let (_, more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(more, vec![0x01, 0x03]);
        let (_, ok) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(ok[0], 0x00, "expected handshake OK, got {ok:?}");

        Self { stream }
    }

    fn query(&mut self, sql: &str) -> WireResponse {
        let mut req = Vec::with_capacity(1 + sql.len());
        req.push(COM_QUERY);
        req.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &req).unwrap();
        self.stream.flush().unwrap();

        let (_, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        match first[0] {
            0x00 => {
                let mut pos = 1usize;
                let affected_rows = read_lenenc_int(&first, &mut pos).unwrap();
                let _last_insert_id = read_lenenc_int(&first, &mut pos).unwrap();
                let status_flags = u16::from_le_bytes([first[pos], first[pos + 1]]);
                WireResponse::Ok {
                    affected_rows,
                    status_flags,
                }
            }
            0xFF => {
                let errno = u16::from_le_bytes([first[1], first[2]]);
                let sqlstate = String::from_utf8_lossy(&first[4..9]).into_owned();
                let message = String::from_utf8_lossy(&first[9..]).into_owned();
                WireResponse::Err {
                    errno,
                    sqlstate,
                    message,
                }
            }
            _ => {
                let mut pos = 0usize;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                for _ in 0..col_count {
                    let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        let status_flags = u16::from_le_bytes([pkt[3], pkt[4]]);
                        return WireResponse::ResultSet { rows, status_flags };
                    }
                    let mut rpos = 0usize;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if pkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&pkt, &mut rpos).unwrap() as usize;
                            let s = String::from_utf8_lossy(&pkt[rpos..rpos + len]).into_owned();
                            rpos += len;
                            row.push(Some(s));
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }

    fn drop_abruptly(self) {
        drop(self.stream);
    }
}

fn query_single_i32(sess: &mut Session, sql: &str) -> i32 {
    let QueryOutput::Rows { rows, .. } = sess.execute_one(sql).unwrap() else {
        panic!("expected rows for {sql}");
    };
    assert_eq!(rows.len(), 1, "expected 1 row for {sql}, got {rows:?}");
    match rows[0][0] {
        Value::Int(v) => v,
        Value::BigInt(v) => v as i32,
        // `SUM` of integers is `DECIMAL`.
        Value::Decimal(d) if d.scale() == 0 => d.to_i128_exact().unwrap() as i32,
        ref other => panic!("expected int value for {sql}, got {other:?}"),
    }
}

fn read_stock_map(sess: &mut Session) -> BTreeMap<i32, i32> {
    let QueryOutput::Rows { rows, .. } = sess
        .execute_one("SELECT id, qty FROM stock ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    let mut map = BTreeMap::new();
    for row in rows {
        let (Value::Int(id), Value::Int(qty)) = (&row[0], &row[1]) else {
            panic!("unexpected row: {row:?}");
        };
        map.insert(*id, *qty);
    }
    map
}

/// The log file on a disk whose syncs take a while. Commits can only share a sync if one lasts
/// long enough for others to arrive, which on a fast disk or a busy machine it may not.
struct SlowSyncWal(FileWalStore);

impl SlowSyncWal {
    fn wait() {
        thread::sleep(Duration::from_millis(20));
    }
}

impl WalStore for SlowSyncWal {
    fn len(&self) -> Result<u64, StorageError> {
        self.0.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0.read_at(offset, buf)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        self.0.append(bytes)
    }
    fn sync_data(&mut self) -> Result<(), StorageError> {
        Self::wait();
        self.0.sync_data()
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        Self::wait();
        self.0.sync_all()
    }
    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.0.truncate(new_len)
    }
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.0.reset(header)
    }
}

// ============================================================================
// 1. Disjoint Concurrent Explicit Transactions Overlap Across Client RTT
// ============================================================================

#[test]
fn concurrent_disjoint_explicit_txs_run_in_parallel_without_blocking_across_rtt() {
    let dir = TempDir::new("disjoint_parallel");
    let workers = 16usize;
    let initial_qty = 100i32;

    let metrics = {
        let pages = FilePageStore::open(dir.path()).unwrap();
        let log = SlowSyncWal(FileWalStore::open(dir.path()).unwrap());
        let config = PersistentStoreConfig::default();
        let (store, _) =
            PersistentStore::open_with_stores(Box::new(pages), Box::new(log), config).unwrap();
        let shared = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        {
            let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            setup
                .execute_one(
                    "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL, qty INT NOT NULL);",
                )
                .unwrap();
            setup.execute_one("BEGIN;").unwrap();
            for id in 1..=(workers as i32) {
                setup
                    .execute_with_params(
                        "INSERT INTO stock (id, item, qty) VALUES (?, ?, ?);",
                        &[
                            Value::Int(id),
                            Value::Text(format!("sku-{id:02}")),
                            Value::Int(initial_qty),
                        ],
                    )
                    .unwrap();
            }
            setup.execute_one("COMMIT;").unwrap();
        }

        // In both rounds, ALL 16 transactions hold an uncommitted `UPDATE` at the same time before
        // any of them commits (impossible if any global write lock were held across RTT!). One
        // that had to wait for another would never arrive.
        let start_bar = Arc::new(Barrier::new(workers));
        let updated = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let mut handles = Vec::with_capacity(workers);

        for w in 0..workers {
            let sc = shared.clone();
            let sb = Arc::clone(&start_bar);
            let updated = Arc::clone(&updated);
            let row_id = (w as i32) + 1;
            handles.push(thread::spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                sb.wait();

                for round in updated.iter() {
                    s.execute_one("BEGIN;").unwrap();
                    s.execute_with_params(
                        "UPDATE stock SET qty = qty - 1 WHERE id = ?;",
                        &[Value::Int(row_id)],
                    )
                    .unwrap();
                    round.fetch_add(1, Ordering::SeqCst);
                    wait_until("all transactions hold their update", || {
                        round.load(Ordering::SeqCst) == workers
                    });
                    s.execute_one("COMMIT;").unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let cm = shared.mvcc_metrics();
        assert_eq!(cm.active_locks, 0);
        assert_eq!(cm.active_snapshots, 0);
        assert_eq!(cm.retained_undo_entries, 0);
        assert_eq!(cm.retained_undo_bytes, 0);
        shared.wal_metrics().unwrap()
        // Drop without flush() -> tests pure WAL durability on reopen!
    };

    assert!(
        metrics.syncs_per_commit() < 0.5,
        "expected WAL group commit coalescing (syncs/commit < 0.5), got {:.3} ({}/{})",
        metrics.syncs_per_commit(),
        metrics.sync_calls,
        metrics.commits
    );

    // Reopen from disk via pure WAL replay and verify exact conservation & storage integrity!
    let mut reopened = Session::open(dir.path()).unwrap();
    let map = read_stock_map(&mut reopened);
    assert_eq!(map.len(), workers);
    for id in 1..=(workers as i32) {
        assert_eq!(map[&id], initial_qty - 2);
    }
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 2. Concurrent Hot-Row Updates: Zero Lost Updates + WAL Durability
// ============================================================================

#[test]
fn concurrent_hot_row_updates_have_zero_lost_updates() {
    let dir = TempDir::new("hot_row_400");
    let workers = 8usize;
    let iters = 50usize;
    let total_updates = (workers * iters) as i32;
    let initial_qty = 1_000i32;

    {
        let shared = SharedCatalog::open(dir.path()).unwrap();
        {
            let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            setup
                .execute_one("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL);")
                .unwrap();
            setup
                .execute_with_params(
                    "INSERT INTO stock (id, qty) VALUES (1, ?);",
                    &[Value::Int(initial_qty)],
                )
                .unwrap();
        }

        let bar = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let sc = shared.clone();
            let b = Arc::clone(&bar);
            handles.push(thread::spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                b.wait();
                for _ in 0..iters {
                    s.execute_one("BEGIN;").unwrap();
                    s.execute_one("UPDATE stock SET qty = qty - 1 WHERE id = 1;")
                        .unwrap();
                    s.execute_one("COMMIT;").unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let mut verify = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        assert_eq!(
            query_single_i32(&mut verify, "SELECT qty FROM stock WHERE id = 1;"),
            initial_qty - total_updates
        );

        let cm = shared.mvcc_metrics();
        assert_eq!(cm.active_locks, 0);
        assert_eq!(cm.active_waiters, 0);
        assert_eq!(cm.active_snapshots, 0);
        assert_eq!(cm.retained_undo_entries, 0);
        assert_eq!(cm.retained_undo_bytes, 0);
    }

    // Reopen without flush() -> pure WAL recovery must match exact conserved total!
    let mut reopened = Session::open(dir.path()).unwrap();
    assert_eq!(
        query_single_i32(&mut reopened, "SELECT qty FROM stock WHERE id = 1;"),
        initial_qty - total_updates
    );
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 3. REPEATABLE READ Snapshot Isolation, Secondary Indexes, READ COMMITTED & 0 Dirty Reads
// ============================================================================

#[test]
fn repeatable_read_snapshot_isolation_and_zero_dirty_reads() {
    let dir = TempDir::new("rr_mvcc");
    let shared = SharedCatalog::open(dir.path()).unwrap();

    {
        let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        setup
            .execute_one(
                "CREATE TABLE stock (id INT PRIMARY KEY, cat VARCHAR(16) NOT NULL, qty INT NOT NULL, KEY idx_cat (cat));",
            )
            .unwrap();
        setup
            .execute_one(
                "INSERT INTO stock (id, cat, qty) VALUES (1, 'hot', 100), (2, 'warm', 200);",
            )
            .unwrap();
    }

    let mut tx1 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut tx2 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut tx3 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());

    // Tx1 starts REPEATABLE READ snapshot and reads row 1 (qty = 100) via PK & secondary index.
    tx1.execute_one("BEGIN;").unwrap();
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        100
    );
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE cat = 'hot';"),
        100
    );
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT COUNT(*) FROM stock WHERE cat = 'hot';"),
        1
    );

    // Tx2 updates row 1 (qty -> 50, cat -> 'cold') and inserts row 3 (cat = 'hot', qty = 999) UNCOMMITTED!
    tx2.execute_one("BEGIN;").unwrap();
    tx2.execute_one("UPDATE stock SET qty = 50, cat = 'cold' WHERE id = 1;")
        .unwrap();
    tx2.execute_one("INSERT INTO stock (id, cat, qty) VALUES (3, 'hot', 999);")
        .unwrap();

    // Tx2 sees its own uncommitted writes!
    assert_eq!(
        query_single_i32(&mut tx2, "SELECT qty FROM stock WHERE id = 1;"),
        50
    );
    assert_eq!(
        query_single_i32(&mut tx2, "SELECT COUNT(*) FROM stock WHERE cat = 'hot';"),
        1
    );

    // Tx1 MUST see ZERO dirty reads (still 100 on PK lookup, still row 1 on secondary index)!
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        100
    );
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE cat = 'hot';"),
        100
    );

    // Fresh Tx3 (before Tx2 commits) MUST ALSO see ZERO dirty reads!
    assert_eq!(
        query_single_i32(&mut tx3, "SELECT qty FROM stock WHERE id = 1;"),
        100
    );

    // Tx2 COMMITs!
    tx2.execute_one("COMMIT;").unwrap();

    // Tx1 STILL sees exact REPEATABLE READ snapshot on:
    //   (a) point PK lookup
    //   (b) secondary index lookup (even though row 1 moved from 'hot' -> 'cold' AND row 3 was inserted in 'hot'!)
    //   (c) covering secondary index COUNT(*)
    //   (d) full scan (zero range phantoms!)
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        100
    );
    let QueryOutput::Rows { rows: sec_rows, .. } = tx1
        .execute_one("SELECT id, qty FROM stock WHERE cat = 'hot' ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(sec_rows, vec![vec![Value::Int(1), Value::Int(100)]]);
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT COUNT(*) FROM stock WHERE cat = 'hot';"),
        1
    );
    assert_eq!(
        query_single_i32(
            &mut tx1,
            "SELECT COUNT(*) FROM stock WHERE id BETWEEN 1 AND 10;"
        ),
        2
    );

    // Fresh Tx3 starts BEGIN AFTER Tx2 committed -> sees committed 50 and row 3!
    tx3.execute_one("BEGIN;").unwrap();
    assert_eq!(
        query_single_i32(&mut tx3, "SELECT qty FROM stock WHERE id = 1;"),
        50
    );
    let QueryOutput::Rows { rows: tx3_hot, .. } = tx3
        .execute_one("SELECT id, qty FROM stock WHERE cat = 'hot' ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(tx3_hot, vec![vec![Value::Int(3), Value::Int(999)]]);
    tx3.execute_one("COMMIT;").unwrap();

    // Tx1 COMMITs -> subsequent read sees 50!
    tx1.execute_one("COMMIT;").unwrap();
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        50
    );

    // Verify READ COMMITTED sees newly committed writes on subsequent reads within the same tx!
    tx1.execute_one("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;")
        .unwrap();
    let QueryOutput::Rows { rows: iso_rows, .. } =
        tx1.execute_one("SELECT @@transaction_isolation;").unwrap()
    else {
        panic!("expected sysvar");
    };
    assert_eq!(iso_rows, vec![vec![Value::Text("READ-COMMITTED".into())]]);

    tx1.execute_one("BEGIN;").unwrap();
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        50
    );
    tx2.execute_one("BEGIN;").unwrap();
    tx2.execute_one("UPDATE stock SET qty = 77 WHERE id = 1;")
        .unwrap();
    // Still uncommitted -> READ COMMITTED must NOT see dirty read 77!
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        50
    );
    tx2.execute_one("COMMIT;").unwrap();
    // Now committed -> READ COMMITTED sees 77 immediately within same tx!
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        77
    );
    tx1.execute_one("COMMIT;").unwrap();

    let cm = shared.mvcc_metrics();
    assert_eq!(cm.active_snapshots, 0);
    assert_eq!(cm.retained_undo_entries, 0);
    assert_eq!(cm.retained_undo_bytes, 0);
}

// ============================================================================
// 4. Immediate WFG Deadlock Detection: 2-Tx (Both Orders) & 3-Tx Cycles (1213 / 40001)
// ============================================================================

#[test]
fn deadlock_detection_2tx_and_3tx_cycles_returns_1213_40001() {
    let dir = TempDir::new("deadlocks");
    let shared = SharedCatalog::open(dir.path()).unwrap();

    {
        let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        setup
            .execute_one("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL);")
            .unwrap();
        setup
            .execute_one("INSERT INTO stock (id, qty) VALUES (1, 100), (2, 100), (3, 100);")
            .unwrap();
    }

    // --- Part A: 2-Tx Cycle (self-victim AND remote-victim orders) ---
    for older_requests_second in [false, true] {
        let sc1 = shared.clone();
        let sc2 = shared.clone();

        // Start Tx1 BEFORE Tx2 so Tx1 is strictly older (smaller tx_id) than Tx2: the age must not
        // decide. Both weigh the same, so the one that closes the circle is the victim, as in MySQL.
        let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc1);
        let mut s2 = Session::with_shared_catalog(SessionConfig::default(), sc2);
        for s in [&mut s1, &mut s2] {
            s.execute_one("SET SESSION innodb_lock_wait_timeout = 600;")
                .unwrap();
        }
        s1.execute_one("BEGIN;").unwrap();
        s2.execute_one("BEGIN;").unwrap();

        // Both lock their first disjoint row cleanly.
        s1.execute_one("UPDATE stock SET qty = qty - 10 WHERE id = 1;")
            .unwrap();
        s2.execute_one("UPDATE stock SET qty = qty - 20 WHERE id = 2;")
            .unwrap();

        let t0 = Instant::now();
        let sc_for_wait = shared.clone();
        let (r1, r2) = if !older_requests_second {
            // Tx1 waits on row 2 first; Tx2 requests row 1 -> Tx2 is self-victim!
            let h1 = thread::spawn(move || {
                let res = s1.execute_one("UPDATE stock SET qty = qty + 10 WHERE id = 2;");
                if res.is_ok() {
                    s1.execute_one("COMMIT;").unwrap();
                }
                (res, s1.in_transaction())
            });
            wait_until("the first request waits", || {
                sc_for_wait.mvcc_metrics().active_waiters == 1
            });
            let res2 = s2.execute_one("UPDATE stock SET qty = qty + 20 WHERE id = 1;");
            let in_tx2 = s2.in_transaction();
            (h1.join().unwrap(), (res2, in_tx2))
        } else {
            // Tx2 waits on row 1 first; Tx1 requests row 2 -> Tx1 is self-victim!
            let h2 = thread::spawn(move || {
                let res = s2.execute_one("UPDATE stock SET qty = qty + 20 WHERE id = 1;");
                if res.is_ok() {
                    s2.execute_one("COMMIT;").unwrap();
                }
                (res, s2.in_transaction())
            });
            wait_until("the first request waits", || {
                sc_for_wait.mvcc_metrics().active_waiters == 1
            });
            let res1 = s1.execute_one("UPDATE stock SET qty = qty + 10 WHERE id = 2;");
            let in_tx1 = s1.in_transaction();
            (h2.join().unwrap(), (res1, in_tx1))
        };

        assert!(
            t0.elapsed() < HANG,
            "a deadlock is found, not left to the lock wait timeout"
        );
        // Survivor = the one that waited first; Victim = the one that closed the circle!
        assert!(
            r1.0.is_ok(),
            "the first waiter should survive, got {:?}",
            r1.0
        );
        assert!(!r1.1, "it committed cleanly");
        let err = r2.0.unwrap_err();
        assert_eq!(err.category, ErrorCategory::Deadlock);
        assert_eq!(err.errno, 1213);
        assert_eq!(err.sqlstate, "40001");
        assert!(
            !r2.1,
            "MySQL parity: the victim must be wholly rolled back (in_transaction == false)"
        );
    }

    // Tx1 moved 10 from id=1 to id=2, then Tx2 moved 20 back; both victims were rolled back!
    let mut check = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    assert_eq!(
        query_single_i32(&mut check, "SELECT qty FROM stock WHERE id = 1;"),
        110
    );
    assert_eq!(
        query_single_i32(&mut check, "SELECT qty FROM stock WHERE id = 2;"),
        90
    );

    // --- Part B: 3-Tx Cycle (A -> B -> C -> A) ---
    let mut s1 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut s2 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut s3 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    for s in [&mut s1, &mut s2, &mut s3] {
        s.execute_one("SET SESSION innodb_lock_wait_timeout = 600;")
            .unwrap();
        s.execute_one("BEGIN;").unwrap();
    }

    s1.execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 1;")
        .unwrap();
    s2.execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 2;")
        .unwrap();
    s3.execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 3;")
        .unwrap();

    let t0 = Instant::now();
    let h1 = thread::spawn(move || {
        s1.execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 2;")
            .unwrap();
        s1.execute_one("COMMIT;").unwrap();
    });
    let h2 = thread::spawn(move || {
        s2.execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 3;")
            .unwrap();
        s2.execute_one("COMMIT;").unwrap();
    });

    wait_until("two requests wait", || {
        shared.mvcc_metrics().active_waiters == 2
    });

    // All weigh the same: completing A->B->C->A aborts s3 immediately with 1213/40001!
    let err3 = s3
        .execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 1;")
        .unwrap_err();
    assert!(t0.elapsed() < HANG);
    assert_eq!(err3.category, ErrorCategory::Deadlock);
    assert_eq!(err3.errno, 1213);
    assert_eq!(err3.sqlstate, "40001");
    assert!(!s3.in_transaction());

    h1.join().unwrap();
    h2.join().unwrap();

    // s1 added +1 to id=1, +1 to id=2; s2 added +1 to id=2, +1 to id=3; s3 rolled back!
    assert_eq!(
        query_single_i32(&mut check, "SELECT qty FROM stock WHERE id = 1;"),
        111
    );
    assert_eq!(
        query_single_i32(&mut check, "SELECT qty FROM stock WHERE id = 2;"),
        92
    );
    assert_eq!(
        query_single_i32(&mut check, "SELECT qty FROM stock WHERE id = 3;"),
        101
    );

    let cm = shared.mvcc_metrics();
    assert_eq!(cm.active_locks, 0);
    assert_eq!(cm.active_waiters, 0);
    assert!(cm.deadlocks_detected >= 3);
}

// ============================================================================
// 5. Lock Wait Timeout Returns 1205 / HY000 & Statement-Only Rollback
// ============================================================================

#[test]
fn lock_wait_timeout_returns_1205_hy000() {
    let dir = TempDir::new("lock_timeout");
    let shared = SharedCatalog::open(dir.path()).unwrap();

    {
        let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        setup
            .execute_one("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL);")
            .unwrap();
        setup
            .execute_one("INSERT INTO stock (id, qty) VALUES (1, 100), (2, 200);")
            .unwrap();
    }

    let mut tx1 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut tx2 = Session::with_shared_catalog(
        SessionConfig {
            lock_wait_timeout_ms: 80,
            ..SessionConfig::default()
        },
        shared.clone(),
    );

    // Verify SET SESSION innodb_lock_wait_timeout & @@innodb_lock_wait_timeout SQL surface.
    tx1.execute_one("SET SESSION innodb_lock_wait_timeout = 12;")
        .unwrap();
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT @@innodb_lock_wait_timeout;"),
        12
    );
    assert_eq!(
        tx1.execute_one("SET SESSION innodb_lock_wait_timeout = 0;")
            .unwrap_err()
            .errno,
        1231
    );

    // Tx1 locks row 1.
    tx1.execute_one("BEGIN;").unwrap();
    tx1.execute_one("UPDATE stock SET qty = qty - 10 WHERE id = 1;")
        .unwrap();

    // Tx2 updates row 2 (succeeds!), then tries to update row 1 -> hits 80ms timeout!
    tx2.execute_one("BEGIN;").unwrap();
    tx2.execute_one("UPDATE stock SET qty = qty - 5 WHERE id = 2;")
        .unwrap();

    let t0 = Instant::now();
    let err = tx2
        .execute_one("UPDATE stock SET qty = qty - 5 WHERE id = 1;")
        .unwrap_err();
    let elapsed = t0.elapsed();
    assert_eq!(err.category, ErrorCategory::LockTimeout);
    assert_eq!(err.errno, 1205);
    assert_eq!(err.sqlstate, "HY000");
    // Less than the default of 5 s: the timeout of the session counts.
    assert!(
        elapsed >= Duration::from_millis(60) && elapsed < Duration::from_millis(4500),
        "expected ~80ms timeout, took {elapsed:?}"
    );

    // Statement-only rollback: Tx2 stays in transaction with row 2 intact, and BOTH commit cleanly!
    assert!(tx2.in_transaction());
    tx1.execute_one("COMMIT;").unwrap();
    tx2.execute_one("COMMIT;").unwrap();

    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        90
    );
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 2;"),
        195
    );
    let cm = shared.mvcc_metrics();
    assert_eq!(cm.active_locks, 0);
    assert_eq!(cm.active_waiters, 0);
    assert_eq!(cm.lock_timeouts, 1);
}

// ============================================================================
// 6. Abrupt TCP Disconnect Releases Row Locks & Unblocks Waiter Immediately
// ============================================================================

#[test]
fn disconnect_releases_row_locks_and_unblocks_waiter_over_tcp() {
    let dir = TempDir::new("tcp_disconnect_unlock");
    {
        let mut server = LoopbackServer::bind(
            ServerConfig::new(0, "lab", "pw_stage6", "shop").with_data_dir(dir.path()),
        )
        .unwrap();
        let port = server.port();
        let catalog = server.catalog().clone();

        let mut c1 = WireClient::connect(port, "lab", "pw_stage6", "shop");
        assert!(matches!(
            c1.query("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL)"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(
            c1.query("INSERT INTO stock (id, qty) VALUES (1, 100)"),
            WireResponse::Ok { .. }
        ));

        // Conn 1 acquires row 1 lock and mutates to 999 without committing.
        assert!(matches!(
            c1.query("BEGIN"),
            WireResponse::Ok { status_flags, .. } if (status_flags & SERVER_STATUS_IN_TRANS) != 0
        ));
        assert!(matches!(
            c1.query("UPDATE stock SET qty = 999 WHERE id = 1"),
            WireResponse::Ok { .. }
        ));

        // Conn 2 connects and blocks waiting on row 1's lock!
        let h2 = thread::spawn(move || {
            let mut c2 = WireClient::connect(port, "lab", "pw_stage6", "shop");
            // Only the end of Conn 1 can let the update go on.
            assert!(matches!(
                c2.query("SET SESSION innodb_lock_wait_timeout = 60"),
                WireResponse::Ok { .. }
            ));
            assert!(matches!(c2.query("BEGIN"), WireResponse::Ok { .. }));
            assert!(matches!(
                c2.query("UPDATE stock SET qty = qty + 15 WHERE id = 1"),
                WireResponse::Ok { .. }
            ));
            assert!(matches!(c2.query("COMMIT"), WireResponse::Ok { .. }));
            let WireResponse::ResultSet { rows, .. } =
                c2.query("SELECT qty FROM stock WHERE id = 1")
            else {
                panic!("expected rows on c2");
            };
            c2.quit();
            rows
        });

        // Wait deterministically until Conn 2 is blocked on row 1 in RowLockManager!
        wait_until("Conn 2 blocks on row 1", || {
            catalog.mvcc_metrics().active_waiters == 1
        });

        // Abruptly close Conn 1's TCP socket without COMMIT, ROLLBACK, or COM_QUIT!
        c1.drop_abruptly();

        let rows = h2.join().unwrap();
        // Conn 2 MUST see committed 100 + 15 = 115 (NEVER uncommitted 999)!
        assert_eq!(rows, vec![vec![Some("115".to_owned())]]);

        let cm = catalog.mvcc_metrics();
        assert_eq!(cm.active_locks, 0);
        assert_eq!(cm.active_waiters, 0);
        assert_eq!(cm.active_snapshots, 0);
        assert_eq!(cm.retained_undo_entries, 0);
        assert_eq!(cm.retained_undo_bytes, 0);

        server.shutdown();
    }

    // Reopen from disk and confirm durability + integrity!
    let mut reopened = Session::open(dir.path()).unwrap();
    assert_eq!(
        query_single_i32(&mut reopened, "SELECT qty FROM stock WHERE id = 1;"),
        115
    );
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 7. Long-Snapshot Churn Reclamation Returns Strictly to 0 Entries & 0 Bytes
// ============================================================================

#[test]
fn long_snapshot_churn_reclamation_returns_to_zero_undo_bytes() {
    let dir = TempDir::new("reclamation_2000");
    let shared = SharedCatalog::open(dir.path()).unwrap();
    let num_rows = 20i32;
    let total_updates = 2_000usize;

    {
        let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        setup
            .execute_one(
                "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
            )
            .unwrap();
        setup.execute_one("BEGIN;").unwrap();
        for id in 1..=num_rows {
            setup
                .execute_with_params(
                    "INSERT INTO stock (id, item, qty) VALUES (?, ?, ?);",
                    &[
                        Value::Int(id),
                        Value::Text(format!("item-{id:02}-payload-xxxxxxxxxxxxxxxx")),
                        Value::Int(10_000),
                    ],
                )
                .unwrap();
        }
        setup.execute_one("COMMIT;").unwrap();
    }

    // Open long-lived REPEATABLE READ snapshot S_old and record its exact initial map.
    let mut s_old = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    s_old.execute_one("BEGIN;").unwrap();
    let initial_snapshot = read_stock_map(&mut s_old);
    assert_eq!(initial_snapshot.len(), num_rows as usize);
    assert_eq!(shared.mvcc_metrics().active_snapshots, 1);

    // Run 2,000 committed updates across the 20 rows (100 versions per row!).
    let mut writer = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    for i in 0..total_updates {
        let target_id = ((i as i32) % num_rows) + 1;
        writer
            .execute_with_params(
                "UPDATE stock SET qty = qty - 1 WHERE id = ?;",
                &[Value::Int(target_id)],
            )
            .unwrap();
    }

    // While S_old is pinned:
    //  - Undo chains MUST retain all 2,000 historical versions (> 0 bytes)!
    //  - S_old MUST still read the exact initial 20-row snapshot!
    //  - Fresh reader MUST see the latest updated rows (9,900 each)!
    let m_pinned = shared.mvcc_metrics();
    assert_eq!(m_pinned.active_snapshots, 1);
    assert_eq!(m_pinned.retained_undo_entries, total_updates);
    assert!(m_pinned.retained_undo_bytes > 0);
    assert_eq!(read_stock_map(&mut s_old), initial_snapshot);

    let fresh_map = read_stock_map(&mut writer);
    for id in 1..=num_rows {
        assert_eq!(fresh_map[&id], 10_000 - (total_updates as i32 / num_rows));
    }

    // Close S_old -> MUST reclaim 100% of undo chains back to 0 entries and 0 bytes!
    s_old.execute_one("COMMIT;").unwrap();
    let m_after = shared.mvcc_metrics();
    assert_eq!(m_after.active_snapshots, 0);
    assert_eq!(m_after.retained_chains, 0);
    assert_eq!(m_after.retained_undo_entries, 0);
    assert_eq!(m_after.retained_undo_bytes, 0);
}

// ============================================================================
// 8. DDL Serializes Cleanly With Active DML Transactions via SchemaLock::write
// ============================================================================

#[test]
fn ddl_serializes_cleanly_with_active_dml_transactions() {
    let dir = TempDir::new("ddl_serialize");
    let shared = SharedCatalog::open(dir.path()).unwrap();

    {
        let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        setup
            .execute_one("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL);")
            .unwrap();
        setup
            .execute_one("INSERT INTO stock (id, qty) VALUES (1, 100), (2, 200);")
            .unwrap();
    }

    // Tx1 starts DML + ReadView (acquires SchemaLock::read).
    let mut tx1 = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    tx1.execute_one("BEGIN;").unwrap();
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        100
    );
    tx1.execute_one("UPDATE stock SET qty = 555 WHERE id = 1;")
        .unwrap();

    // Thread 2 launches CREATE INDEX -> must block on SchemaLock::write until Tx1 finishes!
    let ddl_finished = Arc::new(AtomicBool::new(false));
    let ddl_finished_bg = Arc::clone(&ddl_finished);
    let sc_ddl = shared.clone();
    let h_ddl = thread::spawn(move || {
        let mut ddl_sess = Session::with_shared_catalog(SessionConfig::default(), sc_ddl);
        ddl_sess
            .execute_one("CREATE INDEX idx_qty ON stock (qty);")
            .unwrap();
        ddl_sess
            .execute_one("CREATE TABLE audit_ddl (id INT PRIMARY KEY, tag VARCHAR(16) NOT NULL);")
            .unwrap();
        ddl_finished_bg.store(true, Ordering::Release);
    });

    // The DDL thread MUST stay blocked while Tx1 is open!
    wait_until("the DDL statement waits for Tx1", || {
        shared.metadata_locks().waiting_ddl() > 0 || h_ddl.is_finished()
    });
    assert!(
        !ddl_finished.load(Ordering::Acquire),
        "DDL must wait for active DML transaction to finish!"
    );

    // Tx1 still reads its own write cleanly, then commits!
    assert_eq!(
        query_single_i32(&mut tx1, "SELECT qty FROM stock WHERE id = 1;"),
        555
    );
    tx1.execute_one("COMMIT;").unwrap();

    // DDL now finishes cleanly and backfills `idx_qty` with Tx1's committed `qty = 555`!
    h_ddl.join().unwrap();
    assert!(ddl_finished.load(Ordering::Acquire));

    assert_eq!(
        query_single_i32(&mut tx1, "SELECT id FROM stock WHERE qty = 555;"),
        1
    );
    tx1.execute_one("INSERT INTO audit_ddl (id, tag) VALUES (1, 'ok');")
        .unwrap();

    shared.flush().unwrap();
    shared.lock().verify_integrity().unwrap();
}

// ============================================================================
// 9. Concurrent Unique-Key Inserts & ELR ENOSPC Unwind Safety
// ============================================================================

#[test]
fn concurrent_unique_key_inserts_and_elr_enospc_clean_abort() {
    // Part A: 8 threads race to insert the same UNIQUE email -> exactly 1 wins, 7 get 1062!
    {
        let dir = TempDir::new("unique_race");
        let shared = SharedCatalog::open(dir.path()).unwrap();
        {
            let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            setup
                .execute_one(
                    "CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(64) NOT NULL UNIQUE);",
                )
                .unwrap();
        }

        let workers = 8usize;
        let bar = Arc::new(Barrier::new(workers));
        let ok_count = Arc::new(AtomicUsize::new(0));
        let dup_count = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let sc = shared.clone();
            let b = Arc::clone(&bar);
            let okc = Arc::clone(&ok_count);
            let dupc = Arc::clone(&dup_count);
            handles.push(thread::spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                b.wait();
                match s.execute_with_params(
                    "INSERT INTO users (id, email) VALUES (?, 'alice@example.com');",
                    &[Value::Int((w as i32) + 1)],
                ) {
                    Ok(_) => {
                        okc.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        assert_eq!(err.errno, 1062, "unexpected error: {err:?}");
                        dupc.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(ok_count.load(Ordering::Relaxed), 1);
        assert_eq!(dup_count.load(Ordering::Relaxed), workers - 1);
        shared.flush().unwrap();
        shared.lock().verify_integrity().unwrap();
    }

    // Part B: FaultDiskBackend ENOSPC under SharedCatalog + Stage 6 ELR unwinds MVCC staged undo cleanly!
    {
        let disk = FaultDiskBackend::new();
        let (ps, ws) = disk.new_handles();
        let (store, _) = PersistentStore::open_with_stores(
            Box::new(ps),
            Box::new(ws),
            PersistentStoreConfig::default(),
        )
        .unwrap();
        let shared = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));

        let mut s = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
        s.execute_one("CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL);")
            .unwrap();
        s.execute_one("INSERT INTO stock (id, qty) VALUES (1, 100);")
            .unwrap();

        // Arm ENOSPC on WAL append!
        disk.arm_fail_wal_append(0, io::ErrorKind::StorageFull);
        let err = s
            .execute_one("UPDATE stock SET qty = 999 WHERE id = 1;")
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::Storage);

        // Store stays healthy, committed value is still 100, and staged MVCC undo was unwound!
        assert_eq!(
            query_single_i32(&mut s, "SELECT qty FROM stock WHERE id = 1;"),
            100
        );
        let cm = shared.mvcc_metrics();
        assert_eq!(cm.active_locks, 0);
        assert_eq!(cm.staged_commits, 0);
        assert_eq!(cm.retained_undo_entries, 0);
        assert_eq!(cm.retained_undo_bytes, 0);

        // Next commit succeeds cleanly once space is available!
        s.execute_one("UPDATE stock SET qty = 150 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            query_single_i32(&mut s, "SELECT qty FROM stock WHERE id = 1;"),
            150
        );
        shared.flush().unwrap();
        shared.lock().verify_integrity().unwrap();
    }
}

// ============================================================================
// 10. Mixed Hot-Row Transfer Stress (Deadlock Retry + Consistent SUM Snapshots + Wide-PK/Heap)
// ============================================================================

#[test]
fn concurrent_transfers_with_deadlock_retries_and_consistent_sum_snapshots() {
    let dir = TempDir::new("mixed_stress");
    let num_rows = 10i32;
    let init_qty = 1_000i32;
    let conserved_total = i64::from(num_rows) * i64::from(init_qty);

    {
        let shared = SharedCatalog::open(dir.path()).unwrap();
        {
            let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            setup
                .execute_one(
                    "CREATE TABLE stock (id INT PRIMARY KEY, qty INT NOT NULL, KEY idx_qty (qty));",
                )
                .unwrap();
            setup.execute_one("BEGIN;").unwrap();
            for id in 1..=num_rows {
                setup
                    .execute_with_params(
                        "INSERT INTO stock (id, qty) VALUES (?, ?);",
                        &[Value::Int(id), Value::Int(init_qty)],
                    )
                    .unwrap();
            }
            setup.execute_one("COMMIT;").unwrap();

            // Also test RowId wide-PK and heap tables under MVCC snapshots!
            setup
                .execute_one(
                    "CREATE TABLE uuids (id VARCHAR(36) PRIMARY KEY, val INT NOT NULL, KEY idx_val (val));",
                )
                .unwrap();
            setup
                .execute_one(
                    "INSERT INTO uuids (id, val) VALUES ('11111111-1111-1111-1111-111111111111', 10);",
                )
                .unwrap();
            setup
                .execute_one("CREATE TABLE events (tag VARCHAR(16) NOT NULL, seq INT NOT NULL);")
                .unwrap();
            setup
                .execute_one("INSERT INTO events (tag, seq) VALUES ('init', 1);")
                .unwrap();
        }

        // Verify wide-PK and heap MVCC snapshot stability
        {
            let mut r = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            let mut w = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            r.execute_one("BEGIN;").unwrap();
            assert_eq!(
                query_single_i32(
                    &mut r,
                    "SELECT val FROM uuids WHERE id = '11111111-1111-1111-1111-111111111111';"
                ),
                10
            );
            assert_eq!(
                query_single_i32(&mut r, "SELECT seq FROM events WHERE tag = 'init';"),
                1
            );

            w.execute_one(
                "UPDATE uuids SET val = 99 WHERE id = '11111111-1111-1111-1111-111111111111';",
            )
            .unwrap();
            w.execute_one("UPDATE events SET seq = 42 WHERE tag = 'init';")
                .unwrap();
            w.execute_one("INSERT INTO events (tag, seq) VALUES ('later', 2);")
                .unwrap();

            // Old snapshot still sees 10 for wide-PK and 1 row (seq=1) for heap!
            assert_eq!(
                query_single_i32(&mut r, "SELECT val FROM uuids WHERE val = 10;"),
                10
            );
            assert_eq!(query_single_i32(&mut r, "SELECT COUNT(*) FROM events;"), 1);
            assert_eq!(
                query_single_i32(&mut r, "SELECT seq FROM events WHERE tag = 'init';"),
                1
            );
            r.execute_one("COMMIT;").unwrap();
            assert_eq!(shared.mvcc_metrics().retained_undo_bytes, 0);
        }

        // 8 concurrent writers doing unordered hot-row transfers (intentionally triggering real
        // deadlocks and retrying on 1213/40001) + 2 concurrent snapshot readers asserting exact
        // SUM(qty) == conserved_total on EVERY single read!
        let writers = 8usize;
        let txs_per_writer = 25usize;
        let done_writers = Arc::new(AtomicUsize::new(0));
        let bar = Arc::new(Barrier::new(writers + 2));
        let mut handles = Vec::new();

        for w in 0..writers {
            let sc = shared.clone();
            let b = Arc::clone(&bar);
            let done = Arc::clone(&done_writers);
            handles.push(thread::spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                b.wait();
                let mut rng =
                    0x9E37_79B9_7F4A_7C15u64 ^ (w as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                for _ in 0..txs_per_writer {
                    rng = rng
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let a = ((rng >> 32) as i32).rem_euclid(num_rows) + 1;
                    rng = rng
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let mut b_id = ((rng >> 32) as i32).rem_euclid(num_rows) + 1;
                    if b_id == a {
                        b_id = (a % num_rows) + 1;
                    }
                    // Retry loop on MySQL 1213 deadlock!
                    loop {
                        s.execute_one("BEGIN;").unwrap();
                        match s.execute_with_params(
                            "UPDATE stock SET qty = qty - 1 WHERE id = ?;",
                            &[Value::Int(a)],
                        ) {
                            Ok(_) => {}
                            Err(e) if e.errno == 1213 => {
                                assert_eq!(e.sqlstate, "40001");
                                assert!(!s.in_transaction());
                                continue;
                            }
                            Err(e) => panic!("unexpected err on 1st update: {e:?}"),
                        }
                        match s.execute_with_params(
                            "UPDATE stock SET qty = qty + 1 WHERE id = ?;",
                            &[Value::Int(b_id)],
                        ) {
                            Ok(_) => {}
                            Err(e) if e.errno == 1213 => {
                                assert_eq!(e.sqlstate, "40001");
                                assert!(!s.in_transaction());
                                continue;
                            }
                            Err(e) => panic!("unexpected err on 2nd update: {e:?}"),
                        }
                        s.execute_one("COMMIT;").unwrap();
                        break;
                    }
                }
                done.fetch_add(1, Ordering::Release);
            }));
        }

        for _ in 0..2 {
            let sc = shared.clone();
            let b = Arc::clone(&bar);
            let done = Arc::clone(&done_writers);
            handles.push(thread::spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                b.wait();
                while done.load(Ordering::Acquire) < writers {
                    s.execute_one("BEGIN;").unwrap();
                    let sum1 = query_single_i32(&mut s, "SELECT SUM(qty) FROM stock;");
                    let sum2 = query_single_i32(&mut s, "SELECT SUM(qty) FROM stock;");
                    assert_eq!(i64::from(sum1), conserved_total, "torn transfer observed!");
                    assert_eq!(sum1, sum2, "REPEATABLE READ drift observed!");
                    s.execute_one("COMMIT;").unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let cm = shared.mvcc_metrics();
        assert_eq!(cm.active_locks, 0);
        assert_eq!(cm.active_waiters, 0);
        assert_eq!(cm.active_snapshots, 0);
        assert_eq!(cm.retained_undo_entries, 0);
        assert_eq!(cm.retained_undo_bytes, 0);
    }

    // Reopen from disk via pure WAL replay and verify exact conservation & B+ tree + index integrity!
    let mut reopened = Session::open(dir.path()).unwrap();
    let final_sum = query_single_i32(&mut reopened, "SELECT SUM(qty) FROM stock;");
    assert_eq!(i64::from(final_sum), conserved_total);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}
