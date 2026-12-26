//! What statements that change rows leave locked, as in InnoDB: see "Writes" in docs/LOCKING.md.
//! The expectations are what MySQL 8.4 does.
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustsql::{
    LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, SqlError,
};

#[path = "support/wire.rs"]
mod wire;
use wire::{Login, Reply};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_lock_writes_{tag}_{}_{seq}",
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

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, sc.clone());
    run(&mut session, "SET SESSION innodb_lock_wait_timeout = 60");
    session
}

fn run(session: &mut Session, sql: &str) -> QueryOutput {
    match session.execute_one(sql) {
        Ok(output) => output,
        Err(err) => panic!("{sql}\n  -> {err}"),
    }
}

fn fails(session: &mut Session, sql: &str, errno: u16) {
    match session.execute_one(sql) {
        Ok(output) => panic!("{sql}\n  -> {output:?}"),
        Err(err) => assert_eq!(err.errno, errno, "{sql}\n  -> {err}"),
    }
}

type Running = JoinHandle<Result<QueryOutput, SqlError>>;

fn wait_until_finished<T>(running: &JoinHandle<T>, sql: &str) {
    let begun = Instant::now();
    while !running.is_finished() {
        assert!(begun.elapsed() < Duration::from_secs(20), "{sql}\n  waits");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Returns once more than `before` requests wait for a lock.
fn wait_for_waiter(sc: &SharedCatalog, before: usize, is_done: impl Fn() -> bool, sql: &str) {
    let begun = Instant::now();
    while sc.lock_metrics().active_waiters <= before {
        assert!(!is_done(), "{sql}\n  does not wait");
        assert!(begun.elapsed() < Duration::from_secs(20), "{sql}\n  hangs");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Starts `sql` in a transaction of its own, which is rolled back when its session is dropped.
fn start(sc: &SharedCatalog, sql: &str) -> Running {
    let (mut session, sql) = (session(sc), sql.to_owned());
    run(&mut session, "BEGIN");
    std::thread::spawn(move || session.execute_one(&sql))
}

/// Runs `sql` in another transaction, which ends while this one is open.
fn ends(sc: &SharedCatalog, sql: &str) -> Result<QueryOutput, SqlError> {
    let running = start(sc, sql);
    wait_until_finished(&running, sql);
    running.join().unwrap()
}

/// Each statement succeeds while the holder's transaction is open.
fn all_pass(sc: &SharedCatalog, statements: &[&str]) {
    for sql in statements {
        if let Err(err) = ends(sc, sql) {
            panic!("{sql}\n  -> {err}");
        }
    }
}

/// Runs `sql` in another transaction and expects it to wait.
fn waits(sc: &SharedCatalog, sql: &str) -> Running {
    let before = sc.lock_metrics().active_waiters;
    let running = start(sc, sql);
    wait_for_waiter(sc, before, || running.is_finished(), sql);
    running
}

/// Each statement waits for the holder, and succeeds once it has rolled back.
fn all_wait(sc: &SharedCatalog, holder: &mut Session, statements: &[&str]) {
    let waiting: Vec<(Running, &str)> = statements
        .iter()
        .map(|sql| (waits(sc, sql), *sql))
        .collect();
    run(holder, "ROLLBACK");
    for (running, sql) in waiting {
        wait_until_finished(&running, sql);
        if let Err(err) = running.join().unwrap() {
            // The statements that waited can meet each other once they go on.
            assert!(err.errno == 1062 || err.errno == 1213, "{sql}\n  -> {err}");
        }
    }
}

const TABLE: &[&str] = &[
    "CREATE TABLE t (id INT PRIMARY KEY, v INT, u INT, KEY kv (v), UNIQUE KEY ku (u))",
    "INSERT INTO t VALUES (10,10,10),(30,30,30),(50,50,50)",
];

/// Runs `test` on a stored catalog and on one in memory, each with [`TABLE`] and a transaction of
/// the given isolation level that has begun.
fn scenario(tag: &str, isolation: &str, test: impl Fn(&SharedCatalog, &mut Session)) {
    let tmp = TempDir::new(tag);
    for sc in [SharedCatalog::open(&tmp.0).unwrap(), SharedCatalog::new()] {
        let mut holder = session(&sc);
        for sql in TABLE {
            run(&mut holder, sql);
        }
        run(
            &mut holder,
            &format!("SET SESSION TRANSACTION ISOLATION LEVEL {isolation}"),
        );
        run(&mut holder, "BEGIN");
        test(&sc, &mut holder);
    }
}

const RR: &str = "REPEATABLE READ";
const RC: &str = "READ COMMITTED";

#[test]
fn a_duplicate_primary_key_leaves_a_shared_row_lock() {
    for sql in [
        "INSERT INTO t VALUES (10,1,1)",
        "INSERT IGNORE INTO t VALUES (10,1,1)",
    ] {
        scenario("dup_pk", RR, |sc, a| {
            match a.execute_one(sql) {
                Ok(_) => assert!(sql.contains("IGNORE")),
                Err(err) => assert_eq!(err.errno, 1062),
            }
            all_pass(sc, &["SELECT * FROM t WHERE id = 10 FOR SHARE"]);
            all_wait(sc, a, &["UPDATE t SET v = 11 WHERE id = 10"]);
        });
    }
}

#[test]
fn a_duplicate_unique_key_leaves_a_shared_next_key_lock() {
    for (isolation, sql) in [
        (RR, "INSERT INTO t VALUES (60,60,30)"),
        (RC, "INSERT INTO t VALUES (60,60,30)"),
        (RR, "INSERT IGNORE INTO t VALUES (60,60,30)"),
        (RR, "UPDATE t SET u = 30 WHERE id = 50"),
        (RR, "UPDATE IGNORE t SET u = 30 WHERE id = 50"),
    ] {
        scenario("dup_unique", isolation, |sc, a| {
            match a.execute_one(sql) {
                Ok(_) => assert!(sql.contains("IGNORE")),
                Err(err) => assert_eq!(err.errno, 1062),
            }
            // The row itself is not locked, and nothing after the entry.
            all_pass(
                sc,
                &[
                    "UPDATE t SET v = 31 WHERE id = 30",
                    "INSERT INTO t VALUES (40,40,40)",
                    "INSERT INTO t VALUES (5,5,5)",
                ],
            );
            all_wait(
                sc,
                a,
                &[
                    "INSERT INTO t VALUES (20,20,20)",
                    "DELETE FROM t WHERE id = 30",
                    "UPDATE t SET u = 31 WHERE id = 30",
                ],
            );
        });
    }
}

#[test]
fn replace_and_upsert_lock_what_they_meet_exclusively() {
    for sql in [
        "INSERT INTO t VALUES (60,60,30) ON DUPLICATE KEY UPDATE v = v",
        "INSERT INTO t VALUES (30,30,31) ON DUPLICATE KEY UPDATE v = v",
    ] {
        scenario("upsert", RR, |sc, a| {
            run(a, sql);
            all_wait(sc, a, &["SELECT * FROM t WHERE id = 30 FOR SHARE"]);
        });
    }
    scenario("upsert_gap", RR, |sc, a| {
        run(
            a,
            "INSERT INTO t VALUES (60,60,30) ON DUPLICATE KEY UPDATE v = v",
        );
        all_wait(sc, a, &["INSERT INTO t VALUES (20,20,20)"]);
    });
}

#[test]
fn a_failed_statement_keeps_the_gaps_of_what_it_had_inserted() {
    let sql = "INSERT INTO t VALUES (20,20,20),(50,1,1),(40,40,40)";
    scenario("failed_rr", RR, |sc, a| {
        fails(a, sql, 1062);
        // The rows after the duplicate are not locked.
        all_pass(sc, &["INSERT INTO t VALUES (40,40,40)"]);
        all_wait(
            sc,
            a,
            &[
                "INSERT INTO t VALUES (15,1,1)",
                "INSERT INTO t VALUES (25,2,2)",
                // Into the gap of `kv`, without a new row.
                "UPDATE t SET v = 25 WHERE id = 50",
            ],
        );
    });
    scenario("failed_rc", RC, |sc, a| {
        fails(a, sql, 1062);
        all_pass(
            sc,
            &[
                "INSERT INTO t VALUES (20,20,20)",
                "INSERT INTO t VALUES (25,25,25)",
                "UPDATE t SET v = 25 WHERE id = 10",
            ],
        );
    });
    scenario("failed_autocommit", RR, |sc, a| {
        run(a, "ROLLBACK");
        fails(a, sql, 1062);
        all_pass(sc, &["INSERT INTO t VALUES (20,20,20),(25,25,25)"]);
    });
}

#[test]
fn a_failed_statement_keeps_its_row_locks() {
    for isolation in [RR, RC] {
        scenario("row_locks", isolation, |sc, a| {
            fails(a, "UPDATE t SET u = 30 WHERE id = 10", 1062);
            all_wait(sc, a, &["UPDATE t SET v = 11 WHERE id = 10"]);
        });
    }
}

#[test]
fn earlier_statements_keep_their_locks_when_a_later_one_fails() {
    scenario("statement_numbers", RR, |sc, a| {
        run(a, "INSERT INTO t VALUES (20,20,20)");
        fails(a, "INSERT INTO t VALUES (40,40,40),(10,1,1)", 1062);
        all_wait(sc, a, &["INSERT INTO t VALUES (20,1,1)"]);
    });
}

#[test]
fn rollback_to_a_savepoint_leaves_the_gaps() {
    for isolation in [RR, RC] {
        scenario("savepoint", isolation, |sc, a| {
            run(a, "INSERT INTO t VALUES (20,20,20)");
            run(a, "SAVEPOINT s");
            run(a, "INSERT INTO t VALUES (40,40,40)");
            run(a, "ROLLBACK TO SAVEPOINT s");
            if isolation == RC {
                all_pass(sc, &["INSERT INTO t VALUES (40,40,40),(45,45,45)"]);
                all_wait(sc, a, &["INSERT INTO t VALUES (20,1,1)"]);
            } else {
                all_wait(
                    sc,
                    a,
                    &[
                        "INSERT INTO t VALUES (45,45,45)",
                        "INSERT INTO t VALUES (20,1,1)",
                    ],
                );
            }
        });
    }
}

#[test]
fn back_to_a_savepoint_before_the_first_table_all_locks_go() {
    scenario("savepoint_first", RR, |sc, a| {
        run(a, "SAVEPOINT s");
        run(a, "INSERT INTO t VALUES (40,40,40)");
        run(a, "ROLLBACK TO SAVEPOINT s");
        all_pass(sc, &["INSERT INTO t VALUES (40,40,40),(45,45,45)"]);
    });
}

#[test]
fn a_statement_with_triggers_keeps_the_locks_of_earlier_ones() {
    scenario("triggers", RR, |sc, a| {
        run(a, "ROLLBACK");
        run(a, "CREATE TABLE log (id INT PRIMARY KEY)");
        run(
            a,
            "CREATE TRIGGER logs AFTER INSERT ON t FOR EACH ROW INSERT INTO log VALUES (NEW.id)",
        );
        run(a, "BEGIN");
        run(a, "INSERT INTO log VALUES (10),(50)");
        fails(a, "INSERT INTO t VALUES (20,20,20),(10,1,1)", 1062);
        all_wait(
            sc,
            a,
            &[
                "INSERT INTO log VALUES (10)",
                // The gap around the row that the trigger had written.
                "INSERT INTO log VALUES (25)",
            ],
        );
    });
}

#[test]
fn gaps_end_at_the_rows_of_the_transaction_itself() {
    scenario("own_rows", RR, |sc, a| {
        run(a, "INSERT INTO t VALUES (40,40,40)");
        fails(a, "INSERT INTO t VALUES (35,35,35),(10,1,1)", 1062);
        all_pass(sc, &["INSERT INTO t VALUES (45,45,45)"]);
        all_wait(sc, a, &["INSERT INTO t VALUES (33,33,33)"]);
    });
}

#[test]
fn a_row_that_waits_for_a_gap_holds_none_of_its_keys() {
    scenario("waits_without", RR, |sc, a| {
        fails(a, "INSERT INTO t VALUES (20,20,20),(10,1,1)", 1062);
        let waiting = waits(sc, "INSERT INTO t VALUES (25,25,25),(60,60,60)");
        // The row that waits and those after it are free for others meanwhile.
        all_pass(
            sc,
            &[
                "SELECT * FROM t WHERE id = 25 FOR UPDATE",
                "INSERT INTO t VALUES (60,61,61)",
            ],
        );
        run(a, "ROLLBACK");
        wait_until_finished(&waiting, "the waiting insert");
        waiting.join().unwrap().unwrap();
    });
}

#[test]
fn a_duplicate_is_found_before_a_gap_is_waited_for() {
    scenario("dup_first", RR, |sc, a| {
        fails(a, "INSERT INTO t VALUES (20,20,20),(10,1,1)", 1062);
        let found = ends(sc, "INSERT INTO t VALUES (25,25,50)");
        assert_eq!(found.err().map(|err| err.errno), Some(1062));
    });
}

#[test]
fn a_change_waits_for_a_locked_entry_of_the_row() {
    scenario("entries", RR, |sc, a| {
        fails(a, "INSERT INTO t VALUES (60,60,30)", 1062);
        all_wait(
            sc,
            a,
            &[
                "DELETE FROM t WHERE id = 30",
                "REPLACE INTO t VALUES (60,60,30)",
                "UPDATE t SET u = NULL WHERE id = 30",
            ],
        );
    });
}

#[test]
fn a_bulk_load_waits_for_the_gaps_of_others() {
    let (data, files) = (TempDir::new("bulk_data"), TempDir::new("bulk_files"));
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(data.0.join("db"))
        .with_secure_file_priv(&files.0);
    let server = LoopbackServer::bind(config).unwrap();
    let connect = || {
        Login::new("root", "root")
            .db("app")
            .connect(server.port())
            .unwrap()
    };
    connect().ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    let mut a = connect();
    a.ok(TABLE[0]);
    a.ok("BEGIN");
    // The table stays empty, and locked from end to end.
    let failed = a.query("INSERT INTO t VALUES (20,20,20),(20,1,1)");
    assert!(matches!(failed, Reply::Err(_)), "{failed:?}");
    let path = files.0.join("rows.txt");
    fs::write(&path, "60\t60\t60\n").unwrap();
    let load = format!("LOAD DATA INFILE '{}' INTO TABLE t", path.display());
    let mut b = connect();
    let before = server.catalog().lock_metrics().active_waiters;
    let running = std::thread::spawn(move || b.query(&load));
    let sql = "LOAD DATA";
    wait_for_waiter(server.catalog(), before, || running.is_finished(), sql);
    a.ok("ROLLBACK");
    wait_until_finished(&running, sql);
    let loaded = running.join().unwrap();
    assert!(matches!(loaded, Reply::Ok { .. }), "{loaded:?}");
}
