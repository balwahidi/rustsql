use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::format::{
    PAGE_SIZE, PageHeader, PageType, StorageError, stamp_page_lsn_and_checksum, verify_page,
};
use rustsql::storage::pager::FilePageStore;
use rustsql::storage::wal::{
    FileWalStore, WAL_FRAME_HEADER_SIZE, WAL_FRAME_OVERHEAD, WAL_HEADER_SIZE, WalFrameKind,
    WalHeader, WalStore, encode_commit_frame, encode_fpi_frame,
};
use rustsql::{
    Catalog, ErrorCategory, FaultDiskBackend, LoopbackServer, PersistentStore,
    PersistentStoreConfig, QueryOutput, RecoveryReport, ServerConfig, Session, SessionConfig,
    SharedCatalog, Value,
};

// ============================================================================
// Shared Test Helpers (TempDir, Pure-Rust WireClient, Stock Workload + Ledger)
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
        let path = std::env::temp_dir().join(format!("rustsql_s4_{label}_{pid}_{nanos}_{seq}"));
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

        // 1. Read HandshakeV10
        let (_, greeting) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        let mut pos = 1usize;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1; // NUL after version
        pos += 4; // conn_id
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        // 2. Send HandshakeResponse41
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

        // 3. Read AuthMoreData [0x01, 0x03] + OK
        let (_, more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(more, vec![0x01, 0x03], "expected caching_sha2 fast-auth");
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
                        // DEPRECATE_EOF OK terminator: [0xFE, 0x00, 0x00, status_lo, status_hi, ...]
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

const STOCK_ITEMS: i32 = 100;
const INITIAL_QTY: i32 = 200;
const CONSERVED_TOTAL: i64 = (STOCK_ITEMS as i64) * (INITIAL_QTY as i64);

fn open_fault_session(
    disk: &FaultDiskBackend,
    config: PersistentStoreConfig,
) -> Result<(Session, RecoveryReport), StorageError> {
    let (ps, ws) = disk.new_handles();
    let (store, report) = PersistentStore::open_with_stores(Box::new(ps), Box::new(ws), config)?;
    let cat = Catalog::from_persistent_store(store);
    let session = Session::with_owned_catalog(SessionConfig::default(), cat);
    Ok((session, report))
}

fn seed_stock_table(session: &mut Session) -> BTreeMap<i32, i32> {
    session
        .execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();
    let mut ledger = BTreeMap::new();
    session.execute_one("BEGIN;").unwrap();
    for id in 1..=STOCK_ITEMS {
        let item = format!("sku-{id:04}-payload-{}", "x".repeat(32));
        session
            .execute_with_params(
                "INSERT INTO stock (id, item, qty) VALUES (?, ?, ?);",
                &[Value::Int(id), Value::Text(item), Value::Int(INITIAL_QTY)],
            )
            .unwrap();
        ledger.insert(id, INITIAL_QTY);
    }
    session.execute_one("COMMIT;").unwrap();
    ledger
}

fn run_transfer(
    session: &mut Session,
    from: i32,
    to: i32,
    delta: i32,
) -> Result<(), rustsql::SqlError> {
    session.execute_one("BEGIN;")?;
    session.execute_with_params(
        "UPDATE stock SET qty = qty - ? WHERE id = ?;",
        &[Value::Int(delta), Value::Int(from)],
    )?;
    session.execute_with_params(
        "UPDATE stock SET qty = qty + ? WHERE id = ?;",
        &[Value::Int(delta), Value::Int(to)],
    )?;
    session.execute_one("COMMIT;")?;
    Ok(())
}

fn read_stock_map(session: &mut Session) -> BTreeMap<i32, i32> {
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT id, qty FROM stock ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    let mut map = BTreeMap::new();
    for row in rows {
        let (Value::Int(id), Value::Int(qty)) = (&row[0], &row[1]) else {
            panic!("unexpected row types: {row:?}");
        };
        map.insert(*id, *qty);
    }
    map
}

fn stock_sum(map: &BTreeMap<i32, i32>) -> i64 {
    map.values().map(|&q| i64::from(q)).sum()
}

/// Inspects WAL bytes from offset 32 and returns `(offset, kind, lsn, tx_id, page_id, total_len)`
/// for every valid frame.
fn scan_wal_frames(wal: &[u8]) -> Vec<(usize, WalFrameKind, u64, u64, u32, usize)> {
    let mut out = Vec::new();
    let mut pos = WAL_HEADER_SIZE;
    while pos + WAL_FRAME_OVERHEAD <= wal.len() {
        let lsn = u64::from_le_bytes(wal[pos + 4..pos + 12].try_into().unwrap());
        let tx_id = u64::from_le_bytes(wal[pos + 12..pos + 20].try_into().unwrap());
        let kind = WalFrameKind::from_u8(wal[pos + 20]).expect("valid kind");
        let page_id = u32::from_le_bytes(wal[pos + 24..pos + 28].try_into().unwrap());
        let payload_len = u32::from_le_bytes(wal[pos + 28..pos + 32].try_into().unwrap()) as usize;
        let total_len = WAL_FRAME_OVERHEAD + payload_len;
        out.push((pos, kind, lsn, tx_id, page_id, total_len));
        pos += total_len;
    }
    out
}

// ============================================================================
// 1. SQL Transaction Semantics (In-Memory + Persistent + Savepoints + Wire Flags)
// ============================================================================

#[test]
fn begin_commit_rollback_and_autocommit_semantics() {
    let run_tx_suite = |mut s: Session| {
        s.execute_one(
            "CREATE TABLE acct (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL, bal INT NOT NULL);",
        )
        .unwrap();
        s.execute_one("INSERT INTO acct (id, name, bal) VALUES (1, 'Alice', 100), (2, 'Bob', 50);")
            .unwrap();

        // 1. Explicit BEGIN ... COMMIT
        assert!(!s.in_transaction());
        assert!(s.autocommit());
        s.execute_one("BEGIN;").unwrap();
        assert!(s.in_transaction());
        s.execute_one("UPDATE acct SET bal = bal - 20 WHERE id = 1;")
            .unwrap();
        s.execute_one("UPDATE acct SET bal = bal + 20 WHERE id = 2;")
            .unwrap();
        s.execute_one("COMMIT WORK;").unwrap();
        assert!(!s.in_transaction());

        // 2. Explicit START TRANSACTION ... ROLLBACK (with read-your-own-writes before rollback)
        s.execute_one("START TRANSACTION;").unwrap();
        assert!(s.in_transaction());
        s.execute_one("UPDATE acct SET bal = 0 WHERE id = 1;")
            .unwrap();
        let QueryOutput::Rows { rows, .. } =
            s.execute_one("SELECT bal FROM acct WHERE id = 1;").unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Value::Int(0)]]);
        s.execute_one("ROLLBACK WORK;").unwrap();
        assert!(!s.in_transaction());
        let QueryOutput::Rows { rows, .. } =
            s.execute_one("SELECT bal FROM acct WHERE id = 1;").unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Value::Int(80)]]);

        // 3. Statement failure inside BEGIN preserves earlier statements in the same tx!
        s.execute_one("BEGIN WORK;").unwrap();
        s.execute_one("UPDATE acct SET bal = bal + 10 WHERE id = 1;")
            .unwrap(); // 80 -> 90
        // Duplicate PK (1062)
        assert_eq!(
            s.execute_one(
                "INSERT INTO acct (id, name, bal) VALUES (3, 'Cara', 10), (1, 'Dup', 0);"
            )
            .unwrap_err()
            .errno,
            1062
        );
        // Overflow (1264)
        assert_eq!(
            s.execute_one("UPDATE acct SET bal = 999999999999 WHERE id = 2;")
                .unwrap_err()
                .errno,
            1264
        );
        // Syntax error (1064)
        assert_eq!(
            s.execute_one("UPDAT acct SET bal = 0;").unwrap_err().errno,
            1064
        );
        // Unknown column (1054)
        assert_eq!(
            s.execute_one("UPDATE acct SET nope = 1 WHERE id = 1;")
                .unwrap_err()
                .errno,
            1054
        );
        // Earlier UPDATE (80 -> 90) stayed intact and id=3 from failed multi-row INSERT is absent!
        s.execute_one("COMMIT;").unwrap();
        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT id, bal FROM acct ORDER BY id;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::Int(90)],
                vec![Value::Int(2), Value::Int(70)],
            ]
        );

        // 4. SET autocommit = 0 / OFF / 1 / ON & implicit commit on SET autocommit = 1
        s.execute_one("SET SESSION autocommit = 0;").unwrap();
        assert!(!s.autocommit());
        assert!(!s.in_transaction());
        let QueryOutput::Rows { rows, .. } = s.execute_one("SELECT @@autocommit;").unwrap() else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Value::BigInt(0)]]);

        // First DML opens implicit transaction
        s.execute_one("UPDATE acct SET bal = bal + 5 WHERE id = 2;")
            .unwrap();
        assert!(s.in_transaction());
        s.execute_one("ROLLBACK;").unwrap();
        assert!(!s.in_transaction());

        // Another DML under autocommit=0, then SET autocommit = 1 implicitly commits!
        s.execute_one("UPDATE acct SET bal = bal + 5 WHERE id = 2;")
            .unwrap(); // 70 -> 75
        assert!(s.in_transaction());
        s.execute_one("SET autocommit = 1;").unwrap();
        assert!(s.autocommit());
        assert!(!s.in_transaction());
        s.execute_one("ROLLBACK;").unwrap(); // no-op because already committed!

        // 5. CREATE TABLE inside active tx implicitly commits active tx first!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("INSERT INTO acct (id, name, bal) VALUES (3, 'Cara', 30);")
            .unwrap();
        // Invalid DDL (duplicate column) fails WITHOUT implicitly committing active tx!
        assert_eq!(
            s.execute_one("CREATE TABLE bad (x INT, x INT);")
                .unwrap_err()
                .errno,
            1060
        );
        assert!(s.in_transaction());
        // Valid CREATE TABLE implicitly commits id=3 first, then commits audit_log!
        s.execute_one("CREATE TABLE audit_log (id INT PRIMARY KEY, note VARCHAR(32) NOT NULL);")
            .unwrap();
        assert!(!s.in_transaction());
        s.execute_one("ROLLBACK;").unwrap(); // no-op

        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT id, bal FROM acct ORDER BY id;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::Int(90)],
                vec![Value::Int(2), Value::Int(75)],
                vec![Value::Int(3), Value::Int(30)],
            ]
        );
        s
    };

    // Run identical suite in in-memory mode
    let _ = run_tx_suite(Session::new());

    // Run identical suite in persistent mode and reopen WITHOUT calling flush() (pure WAL replay!)
    let dir = TempDir::new("tx_semantics");
    {
        let s = Session::open(dir.path()).unwrap();
        let mut s = run_tx_suite(s);
        // Also test TransactionTooLarge (errno 1197) statement rollback inside BEGIN!
        s.execute_one("CREATE TABLE blobs (id INT PRIMARY KEY, data VARCHAR(30000) NOT NULL);")
            .unwrap();
        s.with_catalog_mut(|c| c.persistent_store_mut().unwrap().set_max_tx_dirty_pages(2));
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("UPDATE acct SET bal = bal + 2 WHERE id = 1;")
            .unwrap(); // 90 -> 92 (1 dirty page)
        let big_err = s
            .execute_with_params(
                "INSERT INTO blobs (id, data) VALUES (?, ?);",
                &[Value::Int(1), Value::Text("B".repeat(25_000))],
            )
            .unwrap_err();
        assert_eq!(big_err.errno, 1197);
        assert_eq!(big_err.sqlstate, "HY000");
        // Earlier statement in same tx survived!
        s.execute_one("COMMIT;").unwrap();
        // Drop without flush() to prove pure WAL replay recovers everything!
    }

    let mut reopened = Session::open(dir.path()).unwrap();
    let QueryOutput::Rows { rows, .. } = reopened
        .execute_one("SELECT id, bal FROM acct ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Int(92)],
            vec![Value::Int(2), Value::Int(75)],
            vec![Value::Int(3), Value::Int(30)],
        ]
    );
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();

    // Verify wire status flags (`SERVER_STATUS_IN_TRANS` + `SERVER_STATUS_AUTOCOMMIT`)
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "pw123", "lab_db")).unwrap();
    let mut c = WireClient::connect(server.port(), "lab", "pw123", "lab_db");
    assert!(matches!(
        c.query("BEGIN"),
        WireResponse::Ok { status_flags, .. }
            if status_flags == (SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_IN_TRANS)
    ));
    assert!(matches!(
        c.query("SELECT 1"),
        WireResponse::ResultSet { status_flags, .. }
            if status_flags == (SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_IN_TRANS)
    ));
    assert!(matches!(
        c.query("COMMIT"),
        WireResponse::Ok { status_flags, .. } if status_flags == SERVER_STATUS_AUTOCOMMIT
    ));
    assert!(matches!(
        c.query("SET SESSION autocommit = 0"),
        WireResponse::Ok { status_flags, .. } if status_flags == 0
    ));
    c.query("CREATE TABLE t (id INT PRIMARY KEY, v INT NOT NULL)");
    assert!(matches!(
        c.query("INSERT INTO t (id, v) VALUES (1, 10)"),
        WireResponse::Ok { status_flags, .. } if status_flags == SERVER_STATUS_IN_TRANS
    ));
    assert!(matches!(
        c.query("ROLLBACK"),
        WireResponse::Ok { status_flags, .. } if status_flags == 0
    ));
    c.quit();
}

// ============================================================================
// 2. Disconnect Auto-Rollback Over Real Loopback TCP
// ============================================================================

#[test]
fn disconnect_auto_rollback_over_loopback_tcp() {
    let dir = TempDir::new("disconnect_rb");
    {
        let mut server = LoopbackServer::bind(
            ServerConfig::new(0, "lab", "secret", "shop").with_data_dir(dir.path()),
        )
        .unwrap();
        let port = server.port();

        let mut c1 = WireClient::connect(port, "lab", "secret", "shop");
        let mut c2 = WireClient::connect(port, "lab", "secret", "shop");

        assert!(matches!(
            c1.query("CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL, qty INT NOT NULL)"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(
            c1.query("INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10), (2, 'Tea', 20)"),
            WireResponse::Ok { .. }
        ));

        // C1 starts explicit transaction and mutates rows WITHOUT committing.
        assert!(matches!(
            c1.query("BEGIN"),
            WireResponse::Ok { status_flags, .. }
                if (status_flags & SERVER_STATUS_IN_TRANS) != 0
        ));
        assert!(matches!(
            c1.query("UPDATE stock SET qty = 999 WHERE id = 1"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(
            c1.query("INSERT INTO stock (id, item, qty) VALUES (3, 'Ghost', 50)"),
            WireResponse::Ok { .. }
        ));

        // C1 sees its own uncommitted changes.
        let WireResponse::ResultSet { rows, .. } =
            c1.query("SELECT id, qty FROM stock ORDER BY id")
        else {
            panic!("expected rows on c1");
        };
        assert_eq!(
            rows,
            vec![
                vec![Some("1".into()), Some("999".into())],
                vec![Some("2".into()), Some("20".into())],
                vec![Some("3".into()), Some("50".into())],
            ]
        );

        // C2 MUST NOT block and MUST see only committed state!
        let WireResponse::ResultSet { rows, .. } =
            c2.query("SELECT id, qty FROM stock ORDER BY id")
        else {
            panic!("expected rows on c2");
        };
        assert_eq!(
            rows,
            vec![
                vec![Some("1".into()), Some("10".into())],
                vec![Some("2".into()), Some("20".into())],
            ]
        );

        // C1 drops TCP socket abruptly without COMMIT or COM_QUIT!
        c1.drop_abruptly();

        // C2 immediately executes a write (proves WriteGate was released on disconnect!)
        // and verifies uncommitted changes are 100% absent.
        assert!(matches!(
            c2.query("UPDATE stock SET qty = qty + 5 WHERE id = 2"),
            WireResponse::Ok { .. }
        ));
        let WireResponse::ResultSet { rows, .. } =
            c2.query("SELECT id, qty FROM stock ORDER BY id")
        else {
            panic!("expected rows on c2");
        };
        assert_eq!(
            rows,
            vec![
                vec![Some("1".into()), Some("10".into())],
                vec![Some("2".into()), Some("25".into())],
            ]
        );
        c2.quit();
        server.shutdown();
    }

    // Reopen from disk and verify exact state + integrity!
    let mut reopened = Session::open(dir.path()).unwrap();
    let QueryOutput::Rows { rows, .. } = reopened
        .execute_one("SELECT id, qty FROM stock ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(2), Value::Int(25)],
        ]
    );
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 3. Multi-Writer Group Commit Durability & Batching Proof (`syncs_per_commit < 0.5`)
// ============================================================================

/// The log file on a disk whose syncs take at least 2 ms. Commits can only share a sync if one
/// lasts long enough for others to arrive, which on a fast disk it does not.
struct SlowSyncWal(FileWalStore);

impl SlowSyncWal {
    fn wait() {
        thread::sleep(Duration::from_millis(2));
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

#[test]
fn group_commit_multi_writer_durability_and_batching() {
    let dir = TempDir::new("group_commit_8t");
    let workers = 8usize;
    let tx_per_worker = 40usize;
    let hot_inc_per_worker = 15usize;

    let metrics = {
        let pages = FilePageStore::open(dir.path()).unwrap();
        let log = SlowSyncWal(FileWalStore::open(dir.path()).unwrap());
        let config = PersistentStoreConfig::default();
        let (store, _) =
            PersistentStore::open_with_stores(Box::new(pages), Box::new(log), config).unwrap();
        let shared = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        {
            let mut setup = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
            seed_stock_table(&mut setup);
            setup
                .execute_one("CREATE TABLE hot_counter (id INT PRIMARY KEY, cnt INT NOT NULL);")
                .unwrap();
            setup
                .execute_one("INSERT INTO hot_counter (id, cnt) VALUES (1, 0);")
                .unwrap();
        }

        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for w in 0..workers {
            let sc = shared.clone();
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut sess = Session::with_shared_catalog(SessionConfig::default(), sc);
                bar.wait();

                // Lane A: Disjoint transfer pairs (conserving SUM(qty) == 20,000)
                let base_a = (w as i32) * 10 + 1;
                let base_b = (w as i32) * 10 + 2;
                for i in 0..tx_per_worker {
                    let (from, to) = if i % 2 == 0 {
                        (base_a + (i as i32 % 5), base_b + (i as i32 % 5))
                    } else {
                        (base_b + (i as i32 % 5), base_a + (i as i32 % 5))
                    };
                    run_transfer(&mut sess, from, to, 1).unwrap();
                }

                // Lane B: Contended hot row (must have ZERO lost updates!)
                for _ in 0..hot_inc_per_worker {
                    sess.execute_one("UPDATE hot_counter SET cnt = cnt + 1 WHERE id = 1;")
                        .unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        shared.wal_metrics().unwrap()
        // Drop SharedCatalog WITHOUT calling flush() -> tests pure WAL durability on reopen!
    };

    let expected_min_commits = (workers * (tx_per_worker + hot_inc_per_worker)) as u64;
    eprintln!(
        "[group_commit_8t] commits={}, sync_calls={}, group_batches={}, syncs_per_commit={:.4}",
        metrics.commits,
        metrics.sync_calls,
        metrics.group_batches,
        metrics.syncs_per_commit()
    );
    assert!(
        metrics.commits >= expected_min_commits,
        "expected >= {expected_min_commits} commits, got {}",
        metrics.commits
    );
    assert!(
        metrics.syncs_per_commit() < 0.5,
        "expected group commit batching syncs_per_commit < 0.5, got {:.3} ({} syncs / {} commits)",
        metrics.syncs_per_commit(),
        metrics.sync_calls,
        metrics.commits
    );

    // Reopen cleanly from disk via WAL replay and verify 100% durability & zero lost updates!
    let mut reopened = Session::open(dir.path()).unwrap();
    let stock = read_stock_map(&mut reopened);
    assert_eq!(stock.len(), STOCK_ITEMS as usize);
    assert_eq!(stock_sum(&stock), CONSERVED_TOTAL);

    let QueryOutput::Rows { rows, .. } = reopened
        .execute_one("SELECT cnt FROM hot_counter WHERE id = 1;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![vec![Value::Int((workers * hot_inc_per_worker) as i32)]]
    );
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 4. Auto-Checkpoint & WAL Generation Recycling Under Load
// ============================================================================

#[test]
fn auto_checkpoint_and_wal_recycle_preserves_durability() {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig {
        max_cached_pages: 64,
        max_tx_dirty_pages: 1024,
        checkpoint_wal_bytes: 48 * 1024, // 48 KiB threshold -> triggers multiple checkpoints!
        wal_archive_dir: None,
        ..PersistentStoreConfig::default()
    };

    let mut ledger;
    {
        let (mut session, _) = open_fault_session(&disk, cfg.clone()).unwrap();
        ledger = seed_stock_table(&mut session);

        for i in 0..35i32 {
            let from = (i % STOCK_ITEMS) + 1;
            let to = ((i + 17) % STOCK_ITEMS) + 1;
            let delta = (i % 7) + 1;
            run_transfer(&mut session, from, to, delta).unwrap();
            *ledger.get_mut(&from).unwrap() -= delta;
            *ledger.get_mut(&to).unwrap() += delta;
        }

        let m = session.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());
        assert!(
            m.checkpoints >= 2,
            "expected >= 2 automatic checkpoints, got {}",
            m.checkpoints
        );
        assert!(
            m.wal_generation >= 3,
            "expected WAL recycled to generation >= 3, got {}",
            m.wal_generation
        );
    }

    // Simulate power loss after auto-checkpoints + trailing uncheckpointed commits.
    disk.simulate_power_loss();
    let (mut reopened, _) = open_fault_session(&disk, cfg).unwrap();
    let recovered = read_stock_map(&mut reopened);
    assert_eq!(recovered, ledger);
    assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

// ============================================================================
// 5. Full 10-Point Deterministic Crash Matrix (`FaultPageStore` + `FaultWalStore` + OS Kill)
// ============================================================================

/// Builds a rich multi-leaf stock database with 25 committed transfers + DDL in WAL (uncheckpointed).
fn build_crash_baseline() -> (FaultDiskBackend, BTreeMap<i32, i32>) {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig {
        checkpoint_wal_bytes: 16 * 1024 * 1024, // Keep commits in WAL until explicit checkpoint
        ..PersistentStoreConfig::default()
    };
    let (mut session, _) = open_fault_session(&disk, cfg).unwrap();
    let mut ledger = seed_stock_table(&mut session);
    // Checkpoint seed so rustsql.db has a valid baseline + multi-leaf B+ tree.
    session.flush().unwrap();

    for i in 0..25i32 {
        let from = (i * 3 % STOCK_ITEMS) + 1;
        let to = ((i * 7 + 11) % STOCK_ITEMS) + 1;
        if from == to {
            continue;
        }
        let delta = (i % 5) + 1;
        run_transfer(&mut session, from, to, delta).unwrap();
        *ledger.get_mut(&from).unwrap() -= delta;
        *ledger.get_mut(&to).unwrap() += delta;
    }
    session
        .execute_one("CREATE TABLE audit_log (id INT PRIMARY KEY, tag VARCHAR(32) NOT NULL);")
        .unwrap();
    session
        .execute_one("INSERT INTO audit_log (id, tag) VALUES (1, 'checkpoint-test');")
        .unwrap();

    // Drop without flush() so the 25 transfers + audit_log exist ONLY in durable WAL!
    drop(session);
    disk.simulate_power_loss();
    (disk, ledger)
}

#[test]
fn crash_matrix_01_pre_commit_fpi_without_commit_marker() {
    let (disk, ledger) = build_crash_baseline();

    // Craft a valid FpiPage frame with the next monotonic LSN and NO Commit frame!
    let wal_bytes = disk.durable_wal_bytes();
    let hdr = WalHeader::decode_and_verify(&wal_bytes).unwrap();
    let frames = scan_wal_frames(&wal_bytes);
    let (_, _, last_lsn, last_tx_id, _, _) = *frames.last().unwrap();
    let last_fpi = frames
        .iter()
        .rev()
        .find(|f| f.1 == WalFrameKind::FpiPage && f.4 > 0)
        .unwrap();
    let mut fake_page = [0u8; PAGE_SIZE];
    fake_page.copy_from_slice(
        &wal_bytes
            [last_fpi.0 + WAL_FRAME_HEADER_SIZE..last_fpi.0 + WAL_FRAME_HEADER_SIZE + PAGE_SIZE],
    );
    // Mutate valid empty leaf page with next LSN so outer & inner CRCs are 100% valid!
    let mut new_leaf = [0u8; PAGE_SIZE];
    PageHeader::new(PageType::BTreeLeaf, last_fpi.4).encode(&mut new_leaf);
    stamp_page_lsn_and_checksum(&mut new_leaf, last_lsn + 1);
    let mut extra = Vec::new();
    encode_fpi_frame(
        &mut extra,
        hdr.wal_generation,
        last_lsn + 1,
        last_tx_id + 1,
        last_fpi.4,
        &new_leaf,
    );
    disk.append_durable_wal(&extra);

    let (mut reopened, report) =
        open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
    assert_eq!(report.discarded_uncommitted_txs, 1);
    assert_eq!(report.truncated_tail_bytes, extra.len() as u64);
    let recovered = read_stock_map(&mut reopened);
    assert_eq!(recovered, ledger);
    assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();

    // Verify new commits after recovery continue cleanly with monotonic LSN!
    run_transfer(&mut reopened, 1, 2, 3).unwrap();
    drop(reopened);
    disk.simulate_power_loss();
    let (mut reopened2, _) = open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
    let map2 = read_stock_map(&mut reopened2);
    assert_eq!(map2[&1], ledger[&1] - 3);
    assert_eq!(map2[&2], ledger[&2] + 3);
    assert_eq!(stock_sum(&map2), CONSERVED_TOTAL);
}

#[test]
fn crash_matrix_02_unsynced_commit_and_halted_store_until_recovery() {
    let (disk, ledger) = build_crash_baseline();

    // Subcase 2a: wal.sync_data() fails BEFORE reaching durable media (tx wholly absent)
    {
        let d = disk.clone_snapshot();
        let (mut session, _) = open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        d.arm_fail_wal_sync(0, io::ErrorKind::Other, false);

        let err = run_transfer(&mut session, 1, 2, 10).unwrap_err();
        assert_eq!(err.category, ErrorCategory::Storage);

        // Store MUST halt further writes until restart + recovery!
        assert!(session.with_catalog(|c| c.persistent_store().unwrap().is_halted()));
        let halted_err = run_transfer(&mut session, 3, 4, 1).unwrap_err();
        assert_eq!(halted_err.category, ErrorCategory::Storage);
        assert!(halted_err.message.contains("halted"));
        drop(session);

        d.simulate_power_loss();
        let (mut reopened, _) = open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        let recovered = read_stock_map(&mut reopened);
        assert_eq!(recovered, ledger); // Unsynced tx wholly absent!
        assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
        reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        // Writes work normally again after recovery!
        run_transfer(&mut reopened, 1, 2, 1).unwrap();
    }

    // Subcase 2b: uncertain sync where media DID persist despite error -> reconciled wholly present!
    {
        let d = disk.clone_snapshot();
        let (mut session, _) = open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        d.arm_fail_wal_sync(0, io::ErrorKind::Other, true);

        let err = run_transfer(&mut session, 5, 6, 7).unwrap_err();
        assert_eq!(err.category, ErrorCategory::Storage);
        assert!(session.with_catalog(|c| c.persistent_store().unwrap().is_halted()));
        drop(session);

        d.simulate_power_loss();
        let (mut reopened, _) = open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        let recovered = read_stock_map(&mut reopened);
        // Wholly present (never partial!): item 5 -= 7 AND item 6 += 7!
        assert_eq!(recovered[&5], ledger[&5] - 7);
        assert_eq!(recovered[&6], ledger[&6] + 7);
        assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
        reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
    }
}

#[test]
fn crash_matrix_03_post_sync_pre_reply_reconciled_present() {
    let (disk, mut ledger) = build_crash_baseline();
    {
        let (mut session, _) = open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
        // Commit succeeds durably in WAL; simulate crash before client gets reply / before checkpoint.
        run_transfer(&mut session, 10, 20, 15).unwrap();
        *ledger.get_mut(&10).unwrap() -= 15;
        *ledger.get_mut(&20).unwrap() += 15;
        // Drop immediately without flush()!
    }
    disk.simulate_power_loss();

    let (mut reopened, report) =
        open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
    assert!(report.replayed_txs >= 1);
    let recovered = read_stock_map(&mut reopened);
    assert_eq!(recovered, ledger);
    assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

#[test]
fn crash_matrix_04_truncated_wal_tail_17b_4096b_mid_commit() {
    let (disk, ledger) = build_crash_baseline();
    let wal_bytes = disk.durable_wal_bytes();
    let hdr = WalHeader::decode_and_verify(&wal_bytes).unwrap();
    let frames = scan_wal_frames(&wal_bytes);
    let (_, _, last_lsn, last_tx_id, _, _) = *frames.last().unwrap();

    // Build a real serialized tx (FPI + Commit) to slice into torn tail prefixes!
    let mut full_tx = Vec::new();
    let mut leaf = [0u8; PAGE_SIZE];
    PageHeader::new(PageType::BTreeLeaf, 1).encode(&mut leaf);
    stamp_page_lsn_and_checksum(&mut leaf, last_lsn + 2);
    encode_fpi_frame(
        &mut full_tx,
        hdr.wal_generation,
        last_lsn + 1,
        last_tx_id + 1,
        1,
        &leaf,
    );
    let fpi_len = full_tx.len();
    encode_commit_frame(
        &mut full_tx,
        hdr.wal_generation,
        last_lsn + 2,
        last_tx_id + 1,
    );

    // Variant A: 17 torn bytes
    // Variant B: 4,096 torn bytes (mid-FPI)
    // Variant C: full FPI + 20 bytes (mid-Commit)
    // Variant D: full FPI + corrupt trailing Commit CRC (torn final commit record)
    let mut torn_commit = full_tx.clone();
    let last_idx = torn_commit.len() - 1;
    torn_commit[last_idx] ^= 0xFF;

    let tails: [(&str, Vec<u8>); 4] = [
        ("17B", full_tx[..17].to_vec()),
        ("4096B_mid_fpi", full_tx[..4096].to_vec()),
        ("mid_commit_20B", full_tx[..fpi_len + 20].to_vec()),
        ("corrupt_tail_commit", torn_commit),
    ];

    for (label, tail) in tails {
        let d = disk.clone_snapshot();
        d.append_durable_wal(&tail);
        let (mut reopened, report) =
            open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        assert_eq!(
            report.truncated_tail_bytes,
            tail.len() as u64,
            "variant {label} should truncate exact torn tail"
        );
        let recovered = read_stock_map(&mut reopened);
        assert_eq!(recovered, ledger, "variant {label} row mismatch");
        assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
        reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
    }
}

#[test]
fn crash_matrix_05_torn_checkpoint_page_healed_from_wal() {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig {
        checkpoint_wal_bytes: 16 * 1024 * 1024,
        ..PersistentStoreConfig::default()
    };

    let mut ledger;
    let target_pid: u32;
    {
        let (mut session, _) = open_fault_session(&disk, cfg.clone()).unwrap();
        ledger = seed_stock_table(&mut session);
        // Checkpoint 1 so all leaves exist in durable rustsql.db.
        session.flush().unwrap();

        // Perform uncheckpointed transfers so WAL holds full 8 KiB FPIs for modified leaves.
        for i in 0..15i32 {
            let from = (i % STOCK_ITEMS) + 1;
            let to = ((i + 5) % STOCK_ITEMS) + 1;
            run_transfer(&mut session, from, to, 4).unwrap();
            *ledger.get_mut(&from).unwrap() -= 4;
            *ledger.get_mut(&to).unwrap() += 4;
        }

        // Pick a dirty data page that will be written during Checkpoint 2.
        target_pid = session.with_catalog(|c| {
            let dirty = c.persistent_store().unwrap().pager().dirty_pages();
            dirty
                .iter()
                .find(|(pid, _)| *pid > 0)
                .map(|(pid, _)| *pid)
                .expect("at least one dirty data page")
        });

        // Arm a 4 KiB torn write on `target_pid` during Checkpoint 2 BEFORE Sync #1!
        disk.arm_torn_db_write(target_pid, 4096);
        let cp_err = session.flush().unwrap_err();
        assert_eq!(cp_err.category, ErrorCategory::Storage);
    }

    disk.simulate_power_loss();

    // Prove raw durable rustsql.db actually contains a torn (corrupt CRC32) `target_pid`!
    {
        let raw_db = disk.durable_db_bytes();
        let start = (target_pid as usize) * PAGE_SIZE;
        let mut torn_img = [0u8; PAGE_SIZE];
        torn_img.copy_from_slice(&raw_db[start..start + PAGE_SIZE]);
        assert!(
            matches!(
                verify_page(&torn_img, target_pid),
                Err(StorageError::CorruptChecksum { .. })
            ),
            "expected durable page {target_pid} to be torn before recovery"
        );
    }

    // Reopen: Redo WAL FPI replay MUST heal the torn page byte-exact!
    let (mut reopened, report) = open_fault_session(&disk, cfg).unwrap();
    assert!(report.replayed_pages >= 1);
    let recovered = read_stock_map(&mut reopened);
    assert_eq!(recovered, ledger);
    assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

#[test]
fn crash_matrix_06_interior_wal_bitflip_fails_closed() {
    let (disk, _) = build_crash_baseline();
    let wal_bytes = disk.durable_wal_bytes();
    let frames = scan_wal_frames(&wal_bytes);
    assert!(frames.len() >= 10, "expected multiple committed WAL frames");

    // 6a: 1-bit flip inside an interior committed FpiPage frame
    {
        let d = disk.clone_snapshot();
        let fpi = frames
            .iter()
            .find(|f| f.1 == WalFrameKind::FpiPage && f.4 > 0)
            .unwrap();
        d.flip_durable_wal_bit(fpi.0 + WAL_FRAME_HEADER_SIZE + 123, 0x04);
        let err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { .. }),
            "expected CorruptChecksum on interior WAL FPI flip, got {err:?}"
        );
    }

    // 6b: 1-bit flip inside an interior committed Commit frame (followed by later committed txs!)
    {
        let d = disk.clone_snapshot();
        let commit = frames
            .iter()
            .find(|f| matches!(f.1, WalFrameKind::Commit | WalFrameKind::CommitTimed))
            .unwrap();
        d.flip_durable_wal_bit(commit.0 + 16, 0x08);
        let err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { .. }),
            "expected CorruptChecksum on interior WAL Commit flip, got {err:?}"
        );
    }

    // 6c: 1-bit flip inside WAL file header -> CorruptChecksum
    {
        let d = disk.clone_snapshot();
        d.flip_durable_wal_bit(20, 0x01);
        let err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id: 0, .. }),
            "expected CorruptChecksum on WAL header flip, got {err:?}"
        );
    }
}

#[test]
fn crash_matrix_07_interior_data_page_bitflip_fails_closed() {
    let disk = FaultDiskBackend::new();
    let (leaf_pid, catalog_pid);
    {
        let (mut session, _) = open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
        seed_stock_table(&mut session);
        // Checkpoint and recycle WAL so data lives strictly in rustsql.db.
        session.flush().unwrap();

        let (lp, cp) = session.with_catalog_mut(|c| {
            let store = c.persistent_store_mut().unwrap();
            let total = store.pager().superblock().total_pages;
            let mut lp = 0;
            let mut cp = 0;
            for pid in 1..total {
                let page = store.pager_mut().read_page(pid).unwrap();
                let hdr = PageHeader::decode(page, pid).unwrap();
                match hdr.page_type {
                    PageType::BTreeLeaf if lp == 0 => lp = pid,
                    PageType::CatalogPage if cp == 0 => cp = pid,
                    _ => {}
                }
            }
            (lp, cp)
        });
        leaf_pid = lp;
        catalog_pid = cp;
        assert!(leaf_pid > 0 && catalog_pid > 0);
    }

    // 7a: Flip 1 bit in committed B+ tree leaf page -> CorruptChecksum on read/verify (0 panics!)
    {
        let d = disk.clone_snapshot();
        d.flip_durable_db_bit((leaf_pid as usize) * PAGE_SIZE + 96, 0x10);
        let (mut reopened, _) = open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        let err = reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id, .. } if page_id == leaf_pid),
            "expected CorruptChecksum on leaf {leaf_pid}, got {err:?}"
        );
    }

    // 7b: Flip 1 bit in committed CatalogPage -> CorruptChecksum immediately on open!
    {
        let d = disk.clone_snapshot();
        d.flip_durable_db_bit((catalog_pid as usize) * PAGE_SIZE + 40, 0x02);
        let err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id, .. } if page_id == catalog_pid),
            "expected CorruptChecksum on catalog page {catalog_pid}, got {err:?}"
        );
    }

    // 7c: Flip 1 bit in Superblock Page 0 -> CorruptChecksum immediately on open!
    {
        let d = disk.clone_snapshot();
        d.flip_durable_db_bit(100, 0x01);
        let err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptChecksum { page_id: 0, .. }),
            "expected CorruptChecksum on page 0, got {err:?}"
        );
    }
}

#[test]
fn crash_matrix_08_disk_full_enospc_clean_abort_and_health_preserved() {
    let (disk, mut ledger) = build_crash_baseline();
    let (mut session, _) = open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();

    // 8a: Full ENOSPC rejection on wal.append()
    disk.arm_fail_wal_append(0, io::ErrorKind::StorageFull);
    let err = run_transfer(&mut session, 1, 2, 12).unwrap_err();
    assert_eq!(err.category, ErrorCategory::Storage);
    assert!(!session.with_catalog(|c| c.persistent_store().unwrap().is_halted()));

    // Prior committed state completely intact and readable!
    assert_eq!(read_stock_map(&mut session), ledger);

    // 8b: Partial short-write ENOSPC (writes 4096 bytes before failing -> rolled back via truncate!)
    disk.arm_short_wal_append(0, 4096, io::ErrorKind::StorageFull);
    let err2 = run_transfer(&mut session, 3, 4, 9).unwrap_err();
    assert_eq!(err2.category, ErrorCategory::Storage);
    assert!(!session.with_catalog(|c| c.persistent_store().unwrap().is_halted()));
    assert_eq!(read_stock_map(&mut session), ledger);

    // Once space is available, new commits succeed cleanly!
    run_transfer(&mut session, 1, 2, 5).unwrap();
    *ledger.get_mut(&1).unwrap() -= 5;
    *ledger.get_mut(&2).unwrap() += 5;
    drop(session);

    disk.simulate_power_loss();
    let (mut reopened, _) = open_fault_session(&disk, PersistentStoreConfig::default()).unwrap();
    let recovered = read_stock_map(&mut reopened);
    assert_eq!(recovered, ledger);
    assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);
    reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
}

#[test]
fn crash_matrix_09_double_crash_during_recovery_replay_1_3_10_writes() {
    let (disk, ledger) = build_crash_baseline();

    for crash_after_writes in [1usize, 3, 10] {
        let d = disk.clone_snapshot();

        // 1st recovery crashes mid-replay BEFORE PageStore::sync_all()!
        d.arm_fail_db_write_after(crash_after_writes);
        let first_err = open_fault_session(&d, PersistentStoreConfig::default()).unwrap_err();
        assert!(
            matches!(first_err, StorageError::Io(_)),
            "expected injected I/O crash during 1st recovery after {crash_after_writes} writes, got {first_err:?}"
        );

        // Simulate 2nd power loss mid-recovery!
        d.simulate_power_loss();

        // 2nd recovery MUST idempotently succeed with 0 lost acks and exact totals!
        let (mut reopened, report) =
            open_fault_session(&d, PersistentStoreConfig::default()).unwrap();
        assert!(
            report.replayed_txs >= 20,
            "expected WAL preserved across mid-recovery crash (crash_after={crash_after_writes})"
        );
        let recovered = read_stock_map(&mut reopened);
        assert_eq!(recovered, ledger);
        assert_eq!(stock_sum(&recovered), CONSERVED_TOTAL);

        // DDL audit_log table + row committed in WAL also survived!
        let QueryOutput::Rows { rows, .. } = reopened
            .execute_one("SELECT tag FROM audit_log WHERE id = 1;")
            .unwrap()
        else {
            panic!("expected audit_log row");
        };
        assert_eq!(rows, vec![vec![Value::Text("checkpoint-test".to_owned())]]);
        reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
    }
}

#[test]
fn crash_matrix_10_real_os_process_kill_and_restart_recovery() {
    let dir = TempDir::new("os_kill_drill");
    let bin = env!("CARGO_BIN_EXE_rustsql");

    let spawn_server = |data_dir: &Path| -> (std::process::Child, u16) {
        let mut child = Command::new(bin)
            .args([
                "serve",
                "--port",
                "0",
                "--user",
                "lab",
                "--database",
                "kill_db",
                "--data-dir",
                data_dir.to_str().unwrap(),
            ])
            .env("RUSTSQL_PASSWORD", "kill_pw_42")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rustsql serve");

        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read ready JSON");
        assert!(
            line.contains("\"ready\":true"),
            "unexpected ready line: {line}"
        );
        let port_marker = "\"port\":";
        let start = line.find(port_marker).unwrap() + port_marker.len();
        let end = line[start..]
            .find(|c: char| !c.is_ascii_digit())
            .map_or(line.len(), |off| start + off);
        let port: u16 = line[start..end].parse().unwrap();
        (child, port)
    };

    let mut ledger = BTreeMap::new();

    // Phase 1: Start real server, execute committed + rolled-back + uncommitted txs, then KILL!
    let (mut child1, port1) = spawn_server(dir.path());
    {
        let mut c = WireClient::connect(port1, "lab", "kill_pw_42", "kill_db");
        assert!(matches!(
            c.query("CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL)"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(c.query("BEGIN"), WireResponse::Ok { .. }));
        for id in 1..=50i32 {
            assert!(matches!(
                c.query(&format!(
                    "INSERT INTO stock (id, item, qty) VALUES ({id}, 'item-{id:03}', 200)"
                )),
                WireResponse::Ok { .. }
            ));
            ledger.insert(id, 200);
        }
        assert!(matches!(c.query("COMMIT"), WireResponse::Ok { .. }));

        // Execute 15 confirmed committed transfers recorded in external ledger.
        for i in 0..15i32 {
            let from = (i % 50) + 1;
            let to = ((i + 13) % 50) + 1;
            let delta = (i % 5) + 1;
            assert!(matches!(c.query("BEGIN"), WireResponse::Ok { .. }));
            assert!(matches!(
                c.query(&format!(
                    "UPDATE stock SET qty = qty - {delta} WHERE id = {from}"
                )),
                WireResponse::Ok { .. }
            ));
            assert!(matches!(
                c.query(&format!(
                    "UPDATE stock SET qty = qty + {delta} WHERE id = {to}"
                )),
                WireResponse::Ok { .. }
            ));
            assert!(matches!(c.query("COMMIT"), WireResponse::Ok { .. }));
            *ledger.get_mut(&from).unwrap() -= delta;
            *ledger.get_mut(&to).unwrap() += delta;
        }

        // Execute an explicitly rolled-back transaction (must be absent!).
        assert!(matches!(c.query("BEGIN"), WireResponse::Ok { .. }));
        assert!(matches!(
            c.query("UPDATE stock SET qty = 0 WHERE id = 1"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(c.query("ROLLBACK"), WireResponse::Ok { .. }));

        // Start an UNCOMMITTED transaction right before abrupt OS process kill!
        assert!(matches!(c.query("BEGIN"), WireResponse::Ok { .. }));
        assert!(matches!(
            c.query("UPDATE stock SET qty = 99999 WHERE id = 2"),
            WireResponse::Ok { .. }
        ));
        assert!(matches!(
            c.query("INSERT INTO stock (id, item, qty) VALUES (999, 'UNCOMMITTED', 12345)"),
            WireResponse::Ok { .. }
        ));

        // ABRUPT OS KILL (TerminateProcess on Windows / SIGKILL on Unix)!
        child1.kill().expect("kill server process");
        let _ = child1.wait();
        drop(c);
    }

    // Phase 2: Restart real server on the EXACT same --data-dir and verify recovery!
    let (mut child2, port2) = spawn_server(dir.path());
    {
        let mut c = WireClient::connect(port2, "lab", "kill_pw_42", "kill_db");
        let WireResponse::ResultSet { rows, .. } = c.query("SELECT id, qty FROM stock ORDER BY id")
        else {
            panic!("expected rows after restart");
        };
        assert_eq!(rows.len(), 50, "uncommitted row 999 must not exist");

        let mut observed = BTreeMap::new();
        for row in rows {
            let id: i32 = row[0].as_deref().unwrap().parse().unwrap();
            let qty: i32 = row[1].as_deref().unwrap().parse().unwrap();
            observed.insert(id, qty);
        }
        assert_eq!(observed, ledger);
        assert_eq!(stock_sum(&observed), 50 * 200);
        c.quit();
    }
    child2.kill().expect("stop restarted server");
    let _ = child2.wait();

    // Phase 3: Direct storage integrity check on recovered directory!
    let mut store = PersistentStore::open(dir.path()).unwrap();
    let stats = store.verify_integrity().unwrap();
    assert_eq!(stats.tables["stock"].entry_count, 50);
}

#[test]
fn lost_database_file_is_refused_and_leaves_the_wal_untouched() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("rustsql_lost_db_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let db = dir.join("rustsql.db");
    let wal = dir.join("rustsql.wal");

    // 1. Before the first checkpoint the WAL holds everything, so the database is rebuilt.
    {
        let mut s = rustsql::Session::open(&dir).unwrap();
        s.execute_one("CREATE TABLE t (a INT PRIMARY KEY)").unwrap();
        s.execute_one("INSERT INTO t VALUES (1)").unwrap();
        fs::copy(&wal, dir.join("wal.copy")).unwrap();
        fs::copy(&db, dir.join("db.copy")).unwrap();
    }
    fs::rename(dir.join("wal.copy"), &wal).unwrap();
    fs::remove_file(&db).unwrap();
    {
        let mut s = rustsql::Session::open(&dir).expect("complete WAL rebuilds the database");
        s.execute_one("INSERT INTO t VALUES (2)").unwrap();
        s.flush().unwrap();
    }

    // 2. After a checkpoint a missing or empty file is a loss: refuse, repeatably, and change
    //    neither file.
    let saved = fs::read(&db).unwrap();
    let wal_before = fs::read(&wal).unwrap();
    for empty in [false, true, true] {
        if empty {
            fs::write(&db, b"").unwrap();
        } else {
            fs::remove_file(&db).unwrap();
        }
        let err = rustsql::Session::open(&dir).expect_err("must refuse");
        assert!(err.message.contains("missing or empty"), "{err}");
        assert_eq!(fs::read(&wal).unwrap(), wal_before);
        assert_eq!(db.exists(), empty);
    }

    // 3. Accounts without any database file are the same loss.
    fs::rename(&wal, dir.join("wal.saved")).unwrap();
    fs::write(dir.join("rustsql.auth"), b"x").unwrap();
    assert!(rustsql::Session::open(&dir).is_err());
    fs::remove_file(dir.join("rustsql.auth")).unwrap();
    fs::rename(dir.join("wal.saved"), &wal).unwrap();

    // 4. Putting the file back restores service.
    fs::write(&db, saved).unwrap();
    let mut s = rustsql::Session::open(&dir).unwrap();
    s.execute_one("INSERT INTO t VALUES (3)").unwrap();
    drop(s);
    let _ = fs::remove_dir_all(&dir);
}
