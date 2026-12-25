//! Audit regressions for how commits and the server end: a panic while the log is written, and the
//! signals that stop a server.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use rustsql::catalog::SharedCatalog;
use rustsql::storage::format::StorageError;
use rustsql::storage::wal::{FaultDiskBackend, WAL_HEADER_SIZE, WalStore};
use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{Catalog, QueryOutput, Session, SessionConfig};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_dml_commit_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        panic!("{sql}\n  -> {err}");
    }
}

fn ids(session: &mut Session) -> Vec<String> {
    match session.execute_one("SELECT id FROM t ORDER BY id") {
        Ok(QueryOutput::Rows { rows, .. }) => rows.iter().map(|r| format!("{:?}", r[0])).collect(),
        other => panic!("{other:?}"),
    }
}

/// A log whose sync takes long enough for others to queue behind it, and panics when armed.
struct PanickyWal<W> {
    inner: W,
    armed: Arc<AtomicBool>,
}

impl<W: WalStore> WalStore for PanickyWal<W> {
    fn len(&self) -> Result<u64, StorageError> {
        self.inner.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read_at(offset, buf)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        self.inner.append(bytes)
    }
    fn sync_data(&mut self) -> Result<(), StorageError> {
        if self.armed.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
            panic!("injected panic in the log sync");
        }
        self.inner.sync_data()
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.inner.sync_all()
    }
    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.inner.truncate(new_len)
    }
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.inner.reset(header)
    }
}

/// Every session whose commit waits for the sync that panics gets an error instead of waiting for
/// ever, later writes are refused, reads go on, and a restart has what was acknowledged.
#[test]
fn a_panic_in_the_log_sync_fails_the_waiting_commits() {
    let disk = FaultDiskBackend::new();
    let armed = Arc::new(AtomicBool::new(false));
    let (pages, wal) = disk.new_handles();
    let wal = PanickyWal {
        inner: wal,
        armed: Arc::clone(&armed),
    };
    let config = PersistentStoreConfig::default();
    let (store, _) =
        PersistentStore::open_with_stores(Box::new(pages), Box::new(wal), config).unwrap();
    let catalog = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
    let open = || Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
    let mut first = open();
    run(&mut first, "CREATE TABLE t (id INT PRIMARY KEY)");
    run(&mut first, "INSERT INTO t VALUES (1)");
    armed.store(true, Ordering::SeqCst);

    let (report, reports) = mpsc::channel();
    for id in 10..18 {
        let mut session = open();
        let report = report.clone();
        std::thread::spawn(move || {
            let outcome = session.execute_one(&format!("INSERT INTO t VALUES ({id})"));
            report.send(outcome.map(|_| ())).unwrap();
        });
    }
    for _ in 10..18 {
        let outcome = reports
            .recv_timeout(Duration::from_secs(20))
            .expect("no commit waits for ever");
        outcome.expect_err("nothing was synced");
    }
    assert!(catalog.is_halted());
    armed.store(false, Ordering::SeqCst);
    first
        .execute_one("INSERT INTO t VALUES (2)")
        .expect_err("the log is in an unknown state");
    assert_eq!(ids(&mut first), ["Int(1)"]);
    drop(first);

    disk.simulate_power_loss();
    let catalog = open_disk(&disk, PersistentStoreConfig::default());
    let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog);
    assert_eq!(ids(&mut session), ["Int(1)"]);
    run(&mut session, "INSERT INTO t VALUES (2)");
}

fn open_disk(disk: &FaultDiskBackend, config: PersistentStoreConfig) -> SharedCatalog {
    let (pages, wal) = disk.new_handles();
    let (store, _) =
        PersistentStore::open_with_stores(Box::new(pages), Box::new(wal), config).unwrap();
    SharedCatalog::from_catalog(Catalog::from_persistent_store(store))
}

fn number(session: &mut Session, sql: &str) -> i64 {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => match rows[0][0] {
            rustsql::Value::Int(n) => n.into(),
            rustsql::Value::BigInt(n) => n,
            ref other => panic!("{sql}: {other:?}"),
        },
        other => panic!("{sql}: {other:?}"),
    }
}

/// Checkpoints write most pages while commits go on, and a small page cache evicts pages at the
/// same time. Whenever the power fails, the acknowledged transactions are there, whole.
#[test]
fn power_failures_during_checkpoints_under_load_lose_nothing() {
    for max_cached_pages in [400, 90] {
        fail_the_power_under_load(max_cached_pages);
    }
}

fn fail_the_power_under_load(max_cached_pages: usize) {
    const WRITERS: usize = 4;
    let config = || PersistentStoreConfig {
        max_cached_pages,
        checkpoint_wal_bytes: 4 * 1024 * 1024,
        ..PersistentStoreConfig::default()
    };
    let disk = FaultDiskBackend::new();
    let catalog = open_disk(&disk, config());
    let open = || Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
    let mut setup = open();
    run(&mut setup, "CREATE TABLE n (w INT PRIMARY KEY, n INT)");
    run(
        &mut setup,
        "CREATE TABLE t (w INT, k INT, pad VARCHAR(900), PRIMARY KEY (w, k), KEY (pad(768)))",
    );
    for w in 0..WRITERS {
        run(&mut setup, &format!("INSERT INTO n VALUES ({w}, 0)"));
    }
    drop(setup);

    let stop = AtomicBool::new(false);
    let acknowledged: [AtomicU64; WRITERS] = Default::default();
    std::thread::scope(|scope| {
        for (w, acknowledged) in acknowledged.iter().enumerate() {
            let (mut session, stop) = (open(), &stop);
            scope.spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::SeqCst) {
                    n += 1;
                    let pad = format!("{}-{w}-", n * 7919 % 1009).repeat(80);
                    let pad = &pad[..900.min(pad.len())];
                    run(&mut session, "BEGIN");
                    let sql = format!("INSERT INTO t VALUES ({w}, {n}, '{pad}')");
                    run(&mut session, &sql);
                    let sql = format!("UPDATE n SET n = {n} WHERE w = {w}");
                    run(&mut session, &sql);
                    run(&mut session, "COMMIT");
                    acknowledged.store(n, Ordering::SeqCst);
                }
            });
        }
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(60));
            let before: Vec<i64> = acknowledged
                .iter()
                .map(|n| n.load(Ordering::SeqCst) as i64)
                .collect();
            let failed = disk.clone_snapshot();
            failed.simulate_power_loss();
            let catalog = open_disk(&failed, config());
            let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog);
            for (w, before) in before.into_iter().enumerate() {
                let n = number(&mut session, &format!("SELECT n FROM n WHERE w = {w}"));
                assert!(n >= before, "writer {w}: {n} of {before}");
                let of = format!("FROM t WHERE w = {w}");
                let rows = number(&mut session, &format!("SELECT COUNT(*) {of}"));
                assert_eq!(rows, n, "writer {w}");
                let last = number(&mut session, &format!("SELECT COALESCE(MAX(k), 0) {of}"));
                assert_eq!(last, n, "writer {w}");
            }
            let entries = "SELECT COUNT(*) FROM t FORCE INDEX (pad) WHERE pad >= ''";
            let rows = "SELECT COUNT(*) FROM t IGNORE INDEX (pad)";
            assert_eq!(number(&mut session, entries), number(&mut session, rows));
        }
        stop.store(true, Ordering::SeqCst);
    });
    assert!(disk.stats().wal_resets > 3, "{:?}", disk.stats());
}

/// `SIGTERM` and Ctrl+C end a server as `SHUTDOWN` does: the log is empty afterwards.
#[cfg(unix)]
#[test]
fn signals_end_the_server_with_a_checkpoint() {
    fn stop_with(signal: &str, data: &Path) {
        let mut server = Command::new(env!("CARGO_BIN_EXE_rustsql"))
            .args(["serve", "--port", "0", "--user", "root", "--database", "d"])
            .arg("--data-dir")
            .arg(data)
            .env("RUSTSQL_PASSWORD", "pw")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(server.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert!(ready.contains("\"ready\":true"), "{ready}");
        let log = fs::metadata(data.join("rustsql.wal")).unwrap().len();
        assert!(log > 32, "the database was created in the log: {log}");
        let sent = Command::new("kill")
            .args(["-s", signal, &server.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let mut messages = String::new();
        let mut stderr = server.stderr.take().unwrap();
        stderr.read_to_string(&mut messages).unwrap();
        assert!(server.wait().unwrap().success(), "{messages}");
        let line = format!("shutting down: SIG{signal}");
        assert!(messages.contains(&line), "{messages}");
        assert!(messages.contains("shutdown complete"), "{messages}");
        let log = fs::metadata(data.join("rustsql.wal")).unwrap().len();
        assert_eq!(log, 32, "a checkpoint leaves only the header of the log");
    }
    let tmp = TempDir::new("signals");
    stop_with("TERM", &tmp.0.join("a"));
    stop_with("INT", &tmp.0.join("b"));
}
