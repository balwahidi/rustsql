//! Sessions must not stop each other without a real conflict: slow reads, idle transactions and
//! waiting DDL. Every scenario runs on a persistent and on an in-memory catalog unless noted.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, SqlError, Value};

#[path = "support/waits.rs"]
mod waits;
use waits::{HANG, wait_until};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_locks_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn exec(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

fn int(s: &mut Session, sql: &str) -> i64 {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    as_int(&rows[0][0])
}

fn as_int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => i64::from(*i),
        Value::BigInt(i) => *i,
        Value::Decimal(d) => d.to_string().parse().unwrap(),
        other => panic!("not a whole number: {other:?}"),
    }
}

/// Runs `scenario` on both kinds of catalog, with tables `t1` and `t2` of 200 rows each.
fn on_both_catalogs(scenario: impl Fn(&SharedCatalog)) {
    let dir = TempDir::new();
    for sc in [SharedCatalog::open(&dir.0).unwrap(), SharedCatalog::new()] {
        setup(&sc);
        scenario(&sc);
    }
}

fn setup(sc: &SharedCatalog) {
    let mut s = session(sc);
    for t in ["t1", "t2"] {
        exec(
            &mut s,
            &format!("CREATE TABLE {t} (id INT PRIMARY KEY, v INT NOT NULL, KEY (v))"),
        );
        let rows: Vec<String> = (0..200).map(|i| format!("({i},{})", i % 7)).collect();
        exec(
            &mut s,
            &format!("INSERT INTO {t} VALUES {}", rows.join(",")),
        );
    }
}

/// Runs `sql` on a new session in another thread.
fn spawn_sql(sc: &SharedCatalog, sql: &str) -> JoinHandle<Result<QueryOutput, SqlError>> {
    let (sc, sql) = (sc.clone(), sql.to_owned());
    thread::spawn(move || session(&sc).execute_one(&sql))
}

/// Runs `sql` in another thread and requires that it ends although what the caller holds stays
/// held.
fn promptly(sc: &SharedCatalog, sql: &str) -> QueryOutput {
    let (tx, rx) = mpsc::channel();
    let (sc, text) = (sc.clone(), sql.to_owned());
    thread::spawn(move || {
        let _ = tx.send(session(&sc).execute_one(&text));
    });
    rx.recv_timeout(HANG)
        .unwrap_or_else(|_| panic!("blocked: {sql}"))
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

/// Waits until the DDL statements of all `handles` wait for a transaction at the same time.
fn until_ddl_waits<T>(sc: &SharedCatalog, handles: &[&JoinHandle<T>]) {
    wait_until("DDL waits for the transaction", || {
        for handle in handles {
            assert!(!handle.is_finished(), "should wait for the transaction");
        }
        sc.metadata_locks().waiting_ddl() >= handles.len()
    });
}

/// In-memory catalogs keep their single lock during a read, so this holds for persistent ones.
#[test]
fn slow_select_does_not_block_other_sessions() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    setup(&sc);
    let mut s = session(&sc);
    exec(
        &mut s,
        "CREATE TABLE big (id INT PRIMARY KEY, v INT NOT NULL)",
    );
    for chunk in 0..8 {
        let rows: Vec<String> = (0..500)
            .map(|i| format!("({},{i})", chunk * 500 + i))
            .collect();
        exec(
            &mut s,
            &format!("INSERT INTO big VALUES {}", rows.join(",")),
        );
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let slow = {
        let (sc, cancel) = (sc.clone(), Arc::clone(&cancel));
        thread::spawn(move || {
            session(&sc).with_cancel_flag(cancel).execute_one(
                "SELECT COUNT(*) FROM big a WHERE \
                 (SELECT COUNT(*) FROM big b WHERE b.v + a.id <> 3) >= 0",
            )
        })
    };
    wait_until("the slow query has its table", || {
        sc.table_lock_mgr().tracked_table_count() > 0
    });
    promptly(&sc, "SELECT v FROM t1 WHERE id = 3");
    promptly(&sc, "SELECT COUNT(*) FROM big");
    promptly(&sc, "UPDATE t1 SET v = 100 WHERE id = 3");
    promptly(&sc, "INSERT INTO big VALUES (100000, 1)");
    promptly(&sc, "ALTER TABLE t2 ADD COLUMN extra INT");
    promptly(&sc, "DROP TABLE t2");
    assert!(!slow.is_finished(), "the slow query must outlast the test");
    cancel.store(true, Ordering::Relaxed);
    assert_eq!(slow.join().unwrap().unwrap_err().errno, 1317);
}

/// Money moves between rows while rows are added and removed (page splits, merges and reuse).
/// Every scan must see one moment in time.
#[test]
fn scans_see_one_moment_while_others_write() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    exec(
        &mut s,
        "CREATE TABLE acct (id INT PRIMARY KEY, bal INT NOT NULL, tag INT NOT NULL, \
         pad VARCHAR(400), KEY (tag))",
    );
    let pad = "x".repeat(300);
    let rows: Vec<String> = (0..600)
        .map(|i| format!("({i},100,{},'{pad}')", i % 10))
        .collect();
    exec(
        &mut s,
        &format!("INSERT INTO acct VALUES {}", rows.join(",")),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let commits = Arc::new(AtomicU64::new(0));
    let scans = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..3)
        .map(|w: i64| {
            let (sc, stop, commits, pad) = (sc.clone(), stop.clone(), commits.clone(), pad.clone());
            thread::spawn(move || {
                let mut s = session(&sc);
                let mut n = 0i64;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let (a, b) = ((n * 37 + w) % 600, (n * 91 + w * 5 + 1) % 600);
                    let extra = 10_000 + w * 100_000 + n % 200;
                    exec(&mut s, "BEGIN");
                    let mut ok = a != b;
                    for sql in [
                        format!("UPDATE acct SET bal = bal - 1, tag = tag + 1 WHERE id = {a}"),
                        format!("UPDATE acct SET bal = bal + 1 WHERE id = {b}"),
                        format!("DELETE FROM acct WHERE id = {extra}"),
                        format!("INSERT INTO acct VALUES ({extra}, 0, {}, '{pad}')", n % 10),
                    ] {
                        ok = ok && s.execute_one(&sql).is_ok();
                    }
                    if ok && s.execute_one("COMMIT").is_ok() {
                        commits.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let _ = s.execute_one("ROLLBACK");
                    }
                }
            })
        })
        .collect();
    let readers: Vec<_> = (0..3)
        .map(|r| {
            let (sc, stop, scans) = (sc.clone(), stop.clone(), scans.clone());
            thread::spawn(move || {
                let mut s = session(&sc);
                while !stop.load(Ordering::Relaxed) {
                    if r == 0 {
                        exec(&mut s, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
                    }
                    for sql in [
                        "SELECT SUM(bal) FROM acct",
                        "SELECT SUM(bal) FROM acct WHERE tag >= 0",
                        "SELECT SUM(q.bal) FROM (SELECT bal FROM acct ORDER BY tag, id) q",
                        "SELECT SUM(a.bal) FROM acct a JOIN acct b ON a.id = b.id",
                    ] {
                        assert_eq!(int(&mut s, sql), 60_000, "{sql}");
                    }
                    if r == 0 {
                        let count = int(&mut s, "SELECT COUNT(*) FROM acct");
                        thread::sleep(Duration::from_millis(5));
                        assert_eq!(int(&mut s, "SELECT COUNT(*) FROM acct"), count);
                        exec(&mut s, "COMMIT");
                    }
                    scans.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    thread::sleep(Duration::from_secs(3));
    // A busy machine needs longer for enough of both.
    wait_until("enough scans and commits", || {
        scans.load(Ordering::Relaxed) > 5 && commits.load(Ordering::Relaxed) > 20
    });
    stop.store(true, Ordering::Relaxed);
    for thread in writers.into_iter().chain(readers) {
        thread.join().unwrap();
    }
    let metrics = sc.mvcc_metrics();
    assert_eq!(
        (metrics.active_snapshots, metrics.retained_undo_bytes),
        (0, 0)
    );
}

#[test]
fn idle_transaction_does_not_block_unrelated_ddl() {
    on_both_catalogs(|sc| {
        let mut idle = session(sc);
        exec(&mut idle, "BEGIN");
        assert_eq!(int(&mut idle, "SELECT COUNT(*) FROM t1"), 200);
        exec(&mut idle, "UPDATE t1 SET v = 50 WHERE id = 1");
        for sql in [
            "CREATE DATABASE other",
            "ALTER DATABASE other COLLATE utf8mb4_bin",
            "DROP DATABASE other",
            "CREATE VIEW vw AS SELECT id FROM t1",
            "DROP VIEW vw",
            "ANALYZE TABLE t1",
            "CREATE TABLE t3 (id INT PRIMARY KEY)",
            "ALTER TABLE t2 ADD COLUMN extra INT",
            "CREATE INDEX extra_idx ON t2 (extra)",
            "DROP INDEX extra_idx ON t2",
            "RENAME TABLE t3 TO t4",
            "TRUNCATE TABLE t4",
            "DROP TABLE t4",
        ] {
            promptly(sc, sql);
        }
        exec(&mut idle, "UPDATE t1 SET v = 51 WHERE id = 2");
        exec(&mut idle, "COMMIT");
        let mut s = session(sc);
        assert_eq!(int(&mut s, "SELECT SUM(v) FROM t1 WHERE id IN (1, 2)"), 101);
    });
}

#[test]
fn ddl_waits_for_the_transaction_without_freezing_others() {
    on_both_catalogs(|sc| {
        let mut idle = session(sc);
        exec(&mut idle, "BEGIN");
        assert_eq!(int(&mut idle, "SELECT COUNT(*) FROM t1"), 200);
        let ddl = spawn_sql(sc, "ALTER TABLE t1 ADD COLUMN extra INT DEFAULT 9");
        until_ddl_waits(sc, &[&ddl]);
        // Unrelated tables, and the same table.
        promptly(sc, "SELECT COUNT(*) FROM t2");
        promptly(sc, "UPDATE t2 SET v = 1 WHERE id = 1");
        promptly(sc, "SELECT COUNT(*) FROM t1");
        promptly(sc, "INSERT INTO t1 VALUES (1000, 1)");
        // The open transaction itself goes on, including statements that need the catalog.
        exec(&mut idle, "DESCRIBE t1");
        exec(&mut idle, "SHOW TABLE STATUS");
        exec(&mut idle, "INSERT INTO t1 VALUES (1001, 1)");
        assert_eq!(int(&mut idle, "SELECT COUNT(*) FROM t2"), 200);
        assert!(!ddl.is_finished());
        exec(&mut idle, "COMMIT");
        ddl.join().unwrap().unwrap();
        let mut s = session(sc);
        assert_eq!(int(&mut s, "SELECT COUNT(*) FROM t1 WHERE extra = 9"), 202);
    });
}

#[test]
fn waiting_ddl_times_out_and_can_be_killed() {
    on_both_catalogs(|sc| {
        let mut idle = session(sc);
        exec(&mut idle, "BEGIN");
        exec(&mut idle, "UPDATE t1 SET v = 1 WHERE id = 1");
        let mut s = session(sc);
        exec(&mut s, "SET SESSION lock_wait_timeout = 1");
        exec(&mut s, "SET SESSION innodb_lock_wait_timeout = 600");
        assert_eq!(int(&mut s, "SELECT @@lock_wait_timeout"), 1);
        let started = Instant::now();
        let err = s.execute_one("DROP TABLE t1").unwrap_err();
        assert_eq!(err.errno, 1205);
        // The default is a year: the setting counts.
        assert!(started.elapsed() < HANG);

        let cancel = Arc::new(AtomicBool::new(false));
        let killed = {
            let (sc, cancel) = (sc.clone(), Arc::clone(&cancel));
            thread::spawn(move || {
                session(&sc)
                    .with_cancel_flag(cancel)
                    .execute_one("TRUNCATE TABLE t1")
            })
        };
        until_ddl_waits(sc, &[&killed]);
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(killed.join().unwrap().unwrap_err().errno, 1317);
        exec(&mut idle, "ROLLBACK");
        exec(&mut s, "DROP TABLE t1");
    });
}

#[test]
fn old_snapshot_does_not_read_a_table_changed_by_ddl() {
    on_both_catalogs(|sc| {
        let mut old = session(sc);
        exec(&mut old, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
        promptly(sc, "TRUNCATE TABLE t1");
        promptly(sc, "CREATE TABLE t3 (id INT PRIMARY KEY)");
        for sql in ["SELECT COUNT(*) FROM t1", "SELECT * FROM t3"] {
            assert_eq!(old.execute_one(sql).unwrap_err().errno, 1412, "{sql}");
        }
        assert_eq!(int(&mut old, "SELECT COUNT(*) FROM t2"), 200);
        exec(&mut old, "COMMIT");
        assert_eq!(int(&mut old, "SELECT COUNT(*) FROM t1"), 0);
    });
}

#[test]
fn views_and_foreign_keys_carry_the_metadata_lock() {
    on_both_catalogs(|sc| {
        let mut s = session(sc);
        exec(&mut s, "CREATE VIEW vw AS SELECT id FROM t1");
        exec(
            &mut s,
            "CREATE TABLE child (id INT PRIMARY KEY, pid INT, \
             FOREIGN KEY (pid) REFERENCES t2 (id) ON DELETE CASCADE)",
        );
        exec(&mut s, "INSERT INTO child VALUES (1, 5), (2, 6)");
        exec(&mut s, "CREATE TABLE loose (id INT PRIMARY KEY, pid INT)");
        exec(&mut s, "INSERT INTO loose VALUES (1, 7)");

        let mut open = session(sc);
        exec(&mut open, "BEGIN");
        exec(&mut open, "SELECT * FROM vw");
        exec(&mut open, "DELETE FROM t2 WHERE id = 5");
        exec(&mut open, "DELETE FROM t2 WHERE id = 7");
        let waiting = [
            spawn_sql(sc, "DROP VIEW vw"),
            spawn_sql(sc, "ALTER TABLE t1 ADD COLUMN extra INT"),
            spawn_sql(sc, "ALTER TABLE child ADD COLUMN extra INT"),
            spawn_sql(
                sc,
                "ALTER TABLE loose ADD FOREIGN KEY (pid) REFERENCES t2 (id)",
            ),
        ];
        until_ddl_waits(sc, &waiting.each_ref());
        exec(&mut open, "COMMIT");
        let errors: Vec<Option<u16>> = waiting
            .into_iter()
            .map(|ddl| ddl.join().unwrap().err().map(|e| e.errno))
            .collect();
        // Row 7 is gone now, so the last one finds an orphan.
        assert_eq!(errors, [None, None, None, Some(1452)]);
        assert_eq!(int(&mut s, "SELECT COUNT(*) FROM child"), 1);
    });
}

/// DDL must get its turn although short writes never stop.
#[test]
fn ddl_makes_progress_under_write_load() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    setup(&sc);
    let stop = Arc::new(AtomicBool::new(false));
    let so_far = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..8)
        .map(|w: i64| {
            let (sc, stop, so_far) = (sc.clone(), stop.clone(), so_far.clone());
            thread::spawn(move || {
                let mut s = session(&sc);
                let mut n = 0i64;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let id = 1000 + w * 1_000_000 + n;
                    exec(&mut s, &format!("INSERT INTO t1 VALUES ({id}, 1)"));
                    so_far.fetch_add(1, Ordering::Relaxed);
                }
                n
            })
        })
        .collect();
    let mut s = session(&sc);
    let started = Instant::now();
    let mut ddl = 0;
    // Each statement waits for the disk, so how many fit into a second depends on the machine.
    while started.elapsed() < Duration::from_secs(2)
        || ((ddl < 30 || so_far.load(Ordering::Relaxed) <= 100) && started.elapsed() < 2 * HANG)
    {
        exec(&mut s, "CREATE OR REPLACE VIEW vw AS SELECT v FROM t1");
        exec(&mut s, "CREATE TABLE x (id INT PRIMARY KEY)");
        exec(&mut s, "DROP TABLE x");
        ddl += 3;
    }
    stop.store(true, Ordering::Relaxed);
    let inserted: i64 = writers.into_iter().map(|w| w.join().unwrap()).sum();
    assert!(ddl >= 30, "only {ddl} DDL statements in {:?}", 2 * HANG);
    assert!(inserted > 100, "only {inserted} inserts");
    assert_eq!(int(&mut s, "SELECT COUNT(*) FROM t1"), 200 + inserted);
}

#[test]
fn pages_of_a_dropped_table_are_freed_after_the_last_reader() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    setup(&sc);
    let view = sc.open_read_view();
    promptly(&sc, "DROP TABLE t1");
    assert!(sc.has_pending_drops(), "a reader may still need the pages");
    drop(view);
    promptly(&sc, "DROP TABLE t2");
    wait_until("pages are freed", || !sc.has_pending_drops());
}

/// A table that takes `CHECK TABLE` far longer than the statements of the tests below.
fn setup_long_check(sc: &SharedCatalog) {
    let mut s = session(sc);
    exec(
        &mut s,
        "CREATE TABLE big (id INT PRIMARY KEY, v INT NOT NULL, s VARCHAR(80), KEY (v), KEY (s))",
    );
    for chunk in 0..12 {
        let rows: Vec<String> = (chunk * 5000..(chunk + 1) * 5000)
            .map(|i| format!("({i},{},'{i:064}')", i % 100))
            .collect();
        exec(
            &mut s,
            &format!("INSERT INTO big VALUES {}", rows.join(",")),
        );
    }
}

#[test]
fn check_table_does_not_block_other_sessions() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    setup(&sc);
    setup_long_check(&sc);
    for attempt in 1.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let check = {
            let (sc, cancel) = (sc.clone(), Arc::clone(&cancel));
            thread::spawn(move || {
                session(&sc)
                    .with_cancel_flag(cancel)
                    .execute_one("CHECK TABLE big")
            })
        };
        wait_until("CHECK TABLE has its lock", || {
            sc.metadata_locks().locked_tables() > 0 || check.is_finished()
        });
        let mut s = session(&sc);
        exec(&mut s, "SELECT v FROM big WHERE id = 3");
        exec(&mut s, "UPDATE big SET v = v + 1 WHERE id = 3");
        exec(&mut s, "BEGIN");
        exec(&mut s, "INSERT INTO big VALUES (-1, -1, 'new')");
        exec(&mut s, "DELETE FROM big WHERE id = -1");
        exec(&mut s, "COMMIT");
        exec(&mut s, "ALTER TABLE t2 ADD COLUMN extra INT");
        exec(&mut s, "ALTER TABLE t2 DROP COLUMN extra");
        // Its definition has to stay.
        let ddl = spawn_sql(&sc, "ALTER TABLE big COMMENT 'changed'");
        wait_until("DDL waits for CHECK TABLE", || {
            sc.metadata_locks().waiting_ddl() > 0 || ddl.is_finished()
        });
        let ddl_waited = !ddl.is_finished();
        // Only a statement that still runs can be killed: all of the above did not wait for it.
        cancel.store(true, Ordering::Relaxed);
        let checked = check.join().unwrap();
        ddl.join().unwrap().unwrap();
        match checked {
            Err(e) if e.errno == 1317 && ddl_waited => break,
            // A machine that is busy can be done with the check before the others.
            checked => assert!(attempt < 5, "blocked, or DDL did not wait: {checked:?}"),
        }
    }
    assert_eq!(sc.metadata_locks().locked_tables(), 0);
}

#[test]
fn check_table_finds_nothing_wrong_while_others_write() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    setup(&sc);
    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (0..3)
        .map(|w: i64| {
            let (sc, stop) = (sc.clone(), stop.clone());
            thread::spawn(move || {
                let mut s = session(&sc);
                let mut n = 0i64;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let id = 1000 + w * 1_000_000 + n;
                    exec(&mut s, &format!("INSERT INTO t1 VALUES ({id}, {n})"));
                    exec(
                        &mut s,
                        &format!("UPDATE t1 SET v = v + 1 WHERE id = {}", n % 200),
                    );
                    exec(&mut s, &format!("DELETE FROM t1 WHERE id = {}", id - 20));
                }
                n
            })
        })
        .collect();
    let mut s = session(&sc);
    let mut checks = 0;
    while checks < 30 {
        let QueryOutput::Rows { rows, .. } = exec(&mut s, "CHECK TABLE t1") else {
            panic!("no rows");
        };
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0][3], Value::Text("OK".to_owned()));
        checks += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let written: i64 = writers.into_iter().map(|w| w.join().unwrap()).sum();
    assert!(written > 0);
}
