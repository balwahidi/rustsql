//! `LOCK TABLES` together with triggers, foreign keys, renames, savepoints and other sessions. The
//! expectations are what MySQL 8.4 does.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, SqlError, Value};

#[path = "support/waits.rs"]
mod support;
use support::wait_until;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_review_table_locks_{tag}_{}_{seq}",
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

/// Tests run on a stored catalog and on one in memory.
fn on_both_catalogs(tag: &str, scenario: impl Fn(&SharedCatalog)) {
    let tmp = TempDir::new(tag);
    scenario(&SharedCatalog::open(&tmp.0).unwrap());
    scenario(&SharedCatalog::new());
}

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, sc.clone());
    run(&mut session, "SET innodb_lock_wait_timeout = 60");
    session
}

fn run(session: &mut Session, sql: &str) -> QueryOutput {
    match session.execute_one(sql) {
        Ok(output) => output,
        Err(err) => panic!("{sql}\n  -> {err}"),
    }
}

fn run_all(session: &mut Session, statements: &[&str]) {
    for sql in statements {
        run(session, sql);
    }
}

fn errno(session: &mut Session, sql: &str) -> u16 {
    match session.execute_one(sql) {
        Ok(output) => panic!("{sql}\n  -> {output:?}"),
        Err(err) => err.errno,
    }
}

fn numbers(session: &mut Session, sql: &str) -> Vec<Vec<i64>> {
    let number = |value: &Value| match value {
        Value::Int(n) => i64::from(*n),
        Value::BigInt(n) => *n,
        other => panic!("{sql}\n  -> {other:?}"),
    };
    match run(session, sql) {
        QueryOutput::Rows { rows, .. } => (rows.iter())
            .map(|row| row.iter().map(number).collect())
            .collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

type Running = JoinHandle<Result<QueryOutput, SqlError>>;

/// Runs `sql` in another session and expects it to wait for a table.
fn waits(sc: &SharedCatalog, mut session: Session, sql: &str) -> (Running, String) {
    let waiters = sc.table_lock_mgr().active_waiters();
    let text = sql.to_owned();
    let running = std::thread::spawn(move || session.execute_one(&text));
    let begun = Instant::now();
    while sc.table_lock_mgr().active_waiters() <= waiters {
        assert!(!running.is_finished(), "{sql}\n  does not wait");
        assert!(begun.elapsed() < Duration::from_secs(20), "{sql}\n  hangs");
        std::thread::sleep(Duration::from_millis(2));
    }
    (running, sql.to_owned())
}

fn succeeds((running, sql): (Running, String)) {
    if let Err(err) = running.join().unwrap() {
        panic!("{sql}\n  -> {err}");
    }
}

#[test]
fn locks_the_tables_of_triggers() {
    on_both_catalogs("triggers", |sc| {
        let mut s = session(sc);
        run_all(
            &mut s,
            &[
                "CREATE TABLE a (id INT PRIMARY KEY, x INT)",
                "CREATE TABLE b (id INT PRIMARY KEY, y INT)",
                "CREATE TABLE d (id INT PRIMARY KEY)",
                "CREATE TABLE log (n BIGINT)",
                "CREATE TRIGGER tb AFTER INSERT ON b FOR EACH ROW \
                 INSERT INTO a VALUES (NEW.id, NEW.y)",
                "CREATE TRIGGER ta AFTER INSERT ON a FOR EACH ROW \
                 INSERT INTO log SELECT COUNT(*) FROM d AS dd",
                "LOCK TABLES b WRITE",
                "INSERT INTO b VALUES (1, 1)",
                "UPDATE a SET x = 5",
                "SELECT * FROM log",
                "SELECT * FROM d AS dd",
            ],
        );
        // Only the names that the triggers use.
        assert_eq!(errno(&mut s, "SELECT * FROM d"), 1100);
        assert_eq!(errno(&mut s, "SELECT * FROM a AS z"), 1100);
        // The lock of the trigger counts for more than the one that was asked for.
        run_all(
            &mut s,
            &[
                "LOCK TABLES b WRITE, a READ",
                "INSERT INTO b VALUES (2, 1)",
                "UPDATE a SET x = 6",
            ],
        );
        // Nothing of a table that is only read. What is not locked at all is reported first.
        run(&mut s, "LOCK TABLES b READ");
        assert_eq!(errno(&mut s, "SELECT * FROM a"), 1100);
        assert_eq!(errno(&mut s, "INSERT INTO b VALUES (3, 1)"), 1100);
        run(&mut s, "UNLOCK TABLES");
        assert_eq!(numbers(&mut s, "SELECT id, x FROM a"), [[1, 6], [2, 6]]);
        run(&mut s, "DROP TABLE a, b, d, log");
    });
}

#[test]
fn a_statement_waits_for_the_tables_of_its_triggers() {
    on_both_catalogs("waits", |sc| {
        let mut s = session(sc);
        run_all(
            &mut s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE log (id INT)",
                "CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW INSERT INTO log VALUES (NEW.id)",
                "LOCK TABLES log READ",
            ],
        );
        let insert = waits(sc, session(sc), "INSERT INTO t VALUES (1)");
        run(&mut s, "UNLOCK TABLES");
        succeeds(insert);
        assert_eq!(numbers(&mut s, "SELECT id FROM log"), [[1]]);
        // A statement that fires no such trigger does not wait.
        run(&mut s, "LOCK TABLES log WRITE");
        run(&mut session(sc), "DELETE FROM t");
        run(&mut s, "UNLOCK TABLES");
        run(&mut s, "DROP TABLE t, log");
    });
}

#[test]
fn looks_again_after_a_wait() {
    on_both_catalogs("again", |sc| {
        let mut s = session(sc);
        run_all(
            &mut s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE u (id INT PRIMARY KEY)",
                "CREATE VIEW v AS SELECT id FROM t",
                "LOCK TABLES t WRITE",
            ],
        );
        let (running, _) = waits(sc, session(sc), "LOCK TABLES t READ, u WRITE");
        run_all(&mut s, &["DROP TABLE t", "UNLOCK TABLES"]);
        assert_eq!(running.join().unwrap().unwrap_err().errno, 1146);
        // It has kept no lock.
        run_all(
            &mut s,
            &["INSERT INTO u VALUES (1)", "DROP VIEW v", "DROP TABLE u"],
        );
        assert_eq!(sc.table_lock_mgr().tracked_table_count(), 0);
    });
}

#[test]
fn a_deadlock_is_found_at_once() {
    on_both_catalogs("deadlock", |sc| {
        let (mut a, mut b) = (session(sc), session(sc));
        run_all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE u (id INT PRIMARY KEY)",
                "BEGIN",
                "INSERT INTO u VALUES (1)",
            ],
        );
        run(&mut b, "SET innodb_lock_wait_timeout = 60");
        let lock = waits(sc, b, "LOCK TABLES t WRITE, u WRITE");
        let begun = Instant::now();
        // One of the two gives way: here `LOCK TABLES`, which holds nothing it could not take again.
        match a.execute_one("INSERT INTO t VALUES (1)") {
            Ok(_) => {}
            Err(err) => assert_eq!(err.errno, 1213, "{err}"),
        }
        assert!(begun.elapsed() < Duration::from_secs(20));
        let _ = a.execute_one("COMMIT");
        succeeds(lock);
        run(&mut a, "DROP TABLE t, u");
    });
}

#[test]
fn a_rename_takes_the_lock_along() {
    on_both_catalogs("rename", |sc| {
        let (mut s, mut other) = (session(sc), session(sc));
        run_all(
            &mut s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE u (id INT PRIMARY KEY)",
                "LOCK TABLES t WRITE",
                "RENAME TABLE t TO t2",
                "INSERT INTO t2 VALUES (1)",
            ],
        );
        assert_eq!(errno(&mut s, "SELECT * FROM t"), 1100);
        run(&mut other, "SET lock_wait_timeout = 1");
        assert_eq!(errno(&mut other, "INSERT INTO t2 VALUES (2)"), 1205);
        // The old name is free again.
        run(&mut other, "CREATE TABLE t (id INT)");
        run(&mut other, "DROP TABLE t");
        run_all(
            &mut s,
            &[
                "ALTER TABLE t2 RENAME TO t3, ADD COLUMN x INT",
                "INSERT INTO t3 VALUES (2, 2)",
                "LOCK TABLES t3 WRITE, u WRITE",
                "RENAME TABLE t3 TO sx, u TO t3, sx TO u",
                "INSERT INTO t3 VALUES (7)",
            ],
        );
        assert_eq!(numbers(&mut s, "SELECT id FROM u"), [[1], [2]]);
        assert_eq!(errno(&mut s, "SELECT * FROM sx"), 1100);
        run(&mut s, "UNLOCK TABLES");
        // One that is only read cannot be renamed, and neither can one that is not locked.
        run(&mut s, "LOCK TABLES u READ");
        assert_eq!(errno(&mut s, "RENAME TABLE u TO u9"), 1099);
        assert_eq!(errno(&mut s, "RENAME TABLE t3 TO u9"), 1100);
        run(&mut s, "UNLOCK TABLES");
        run(&mut s, "DROP TABLE t3, u");
        assert_eq!(sc.table_lock_mgr().tracked_table_count(), 0);
    });
}

#[test]
fn a_table_needs_a_name_of_its_own() {
    on_both_catalogs("names", |sc| {
        let mut s = session(sc);
        run_all(
            &mut s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE u (id INT PRIMARY KEY)",
                "BEGIN",
                "INSERT INTO u VALUES (1)",
            ],
        );
        assert_eq!(errno(&mut s, "LOCK TABLES u READ, u READ"), 1066);
        assert_eq!(errno(&mut s, "LOCK TABLES u AS q READ, t AS q READ"), 1066);
        // Neither has committed.
        run(&mut s, "ROLLBACK");
        assert!(numbers(&mut s, "SELECT id FROM u").is_empty());
        run(&mut s, "LOCK TABLES t WRITE");
        assert_eq!(errno(&mut s, "SELECT * FROM t AS z"), 1100);
        assert_eq!(errno(&mut s, "EXPLAIN SELECT * FROM t AS z"), 1100);
        assert_eq!(
            errno(&mut s, "WITH z AS (SELECT id FROM t AS y) SELECT * FROM z"),
            1100
        );
        run(&mut s, "WITH z AS (SELECT id FROM t) SELECT * FROM z");
        run(&mut s, "UNLOCK TABLES");
        run(&mut s, "DROP TABLE t, u");
    });
}

#[test]
fn databases_cannot_be_changed_under_a_lock() {
    on_both_catalogs("databases", |sc| {
        let mut s = session(sc);
        run_all(&mut s, &["CREATE TABLE t (id INT)", "LOCK TABLES t READ"]);
        assert_eq!(errno(&mut s, "CREATE DATABASE other"), 1192);
        assert_eq!(errno(&mut s, "DROP DATABASE app"), 1192);
        run(&mut s, "UNLOCK TABLES");
        run(&mut s, "DROP TABLE t");
    });
}

#[test]
fn a_savepoint_gives_back_what_was_locked_since() {
    on_both_catalogs("savepoint", |sc| {
        let (mut a, mut b) = (session(sc), session(sc));
        run(&mut b, "SET lock_wait_timeout = 1");
        run_all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE u (id INT PRIMARY KEY)",
                "BEGIN",
                "SAVEPOINT s",
                "INSERT INTO t VALUES (5)",
                "ROLLBACK TO SAVEPOINT s",
            ],
        );
        run_all(
            &mut b,
            &[
                "LOCK TABLES t WRITE",
                "INSERT INTO t VALUES (5)",
                "UNLOCK TABLES",
            ],
        );
        // The savepoint still stands.
        run_all(
            &mut a,
            &[
                "INSERT INTO t VALUES (6)",
                "ROLLBACK TO SAVEPOINT s",
                "COMMIT",
            ],
        );
        assert_eq!(numbers(&mut a, "SELECT id FROM t"), [[5]]);
        // A transaction that had used a table before keeps its locks.
        for first in ["SELECT * FROM u", "INSERT INTO u VALUES (1)"] {
            run_all(
                &mut a,
                &[
                    "BEGIN",
                    first,
                    "SAVEPOINT s",
                    "INSERT INTO t VALUES (7)",
                    "ROLLBACK TO SAVEPOINT s",
                ],
            );
            assert_eq!(errno(&mut b, "LOCK TABLES t WRITE"), 1205, "{first}");
            run(&mut a, "ROLLBACK");
        }
        run(&mut a, "DROP TABLE t, u");
    });
}

#[test]
fn the_lock_of_the_table_behind_a_view_counts() {
    on_both_catalogs("views", |sc| {
        let mut a = session(sc);
        run_all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE VIEW v AS SELECT id FROM t",
                "LOCK TABLES v READ",
            ],
        );
        assert_eq!(errno(&mut a, "INSERT INTO v VALUES (1)"), 1099);
        run_all(&mut a, &["UNLOCK TABLES", "LOCK TABLES v READ, t WRITE"]);
        run(&mut a, "INSERT INTO v VALUES (1)");
        assert_eq!(numbers(&mut a, "SELECT id FROM v"), [[1]]);
        for change in [
            "CREATE VIEW w AS SELECT id FROM t",
            "CREATE OR REPLACE VIEW v AS SELECT id + 1 AS id FROM t",
            "DROP VIEW v",
            "DROP VIEW IF EXISTS missing",
        ] {
            assert_eq!(errno(&mut a, change), 1192, "{change}");
        }
        run_all(&mut a, &["UNLOCK TABLES", "DROP VIEW v"]);
    });
}

/// What a transaction used stays locked until it ends, also what it only read, through a view, a
/// trigger or a subquery: `LOCK TABLES ... WRITE` waits, `READ` does not. For what it changed, or
/// could have changed, `READ` waits too.
#[test]
fn lock_tables_waits_for_what_a_transaction_used() {
    const TABLES: &[&str] = &[
        "CREATE TABLE p (id INT PRIMARY KEY)",
        "CREATE TABLE t (id INT PRIMARY KEY, pid INT, \
         FOREIGN KEY (pid) REFERENCES p (id) ON DELETE CASCADE)",
        "INSERT INTO p VALUES (1), (2)",
        "INSERT INTO t VALUES (1, 1)",
        "CREATE VIEW v AS SELECT id FROM t",
        "CREATE TABLE reads (id INT PRIMARY KEY, n BIGINT)",
        "CREATE TRIGGER tr BEFORE INSERT ON reads FOR EACH ROW \
         SET NEW.n = (SELECT COUNT(*) FROM t)",
        "CREATE TABLE writes (id INT PRIMARY KEY)",
        "CREATE TRIGGER tw AFTER INSERT ON writes FOR EACH ROW \
         IF NEW.id > 100 THEN INSERT INTO t VALUES (NEW.id, NULL); END IF",
        "CREATE TABLE copy (id INT, pid INT)",
    ];
    // The statement, and whether `READ` waits for it.
    const USES: &[(&str, bool)] = &[
        ("SELECT * FROM t", false),
        ("SELECT * FROM v", false),
        ("INSERT INTO reads (id) VALUES (1)", false),
        ("INSERT INTO copy SELECT * FROM t", false),
        ("DO (SELECT COUNT(*) FROM t)", false),
        ("SELECT nothing FROM t", false),
        ("UPDATE v SET id = 3", true),
        ("INSERT INTO t VALUES (1, 1)", true),
        ("INSERT INTO writes VALUES (101)", true),
        // The branch that uses `t` is not taken.
        ("INSERT INTO writes VALUES (1)", true),
        ("DELETE FROM p WHERE id = 1", true),
        ("DELETE FROM p WHERE id = 2", true),
    ];
    on_both_catalogs("used", |sc| {
        run_all(&mut session(sc), TABLES);
        // The first round runs each statement as text, the second one a `SELECT` by the plan that
        // its session has cached.
        for (begin, round) in [("BEGIN", 1), ("SET autocommit = 0", 2)] {
            for &(statement, read_waits) in USES {
                let mut a = session(sc);
                let cached =
                    round == 2 && matches!(statement, "SELECT * FROM t" | "SELECT * FROM v");
                if cached {
                    run(&mut a, statement);
                }
                run(&mut a, begin);
                let failed = a.execute_one(statement).is_err();
                assert_eq!(
                    failed,
                    statement.contains("nothing") || statement == "INSERT INTO t VALUES (1, 1)",
                    "{statement}"
                );
                if cached {
                    assert!(cache_hits(&mut a) > 0, "{statement}");
                }
                let read = if read_waits {
                    Some(waits(sc, session(sc), "LOCK TABLES t READ"))
                } else {
                    // It completes while the transaction is open.
                    run(&mut session(sc), "LOCK TABLES t READ");
                    None
                };
                if let Some(read) = read {
                    run(&mut a, "ROLLBACK");
                    succeeds(read);
                    run(&mut a, begin);
                    let _ = a.execute_one(statement);
                }
                let write = waits(sc, session(sc), "LOCK TABLES t WRITE");
                assert!(!write.0.is_finished(), "{statement}, round {round}");
                run(&mut a, "ROLLBACK");
                succeeds(write);
            }
        }
    });
}

fn cache_hits(session: &mut Session) -> u64 {
    let status = run(session, "SHOW SESSION STATUS LIKE 'Plan_cache_hits'");
    let QueryOutput::Rows { rows, .. } = status else {
        panic!("{status:?}");
    };
    let Value::Text(hits) = &rows[0][1] else {
        panic!("{rows:?}");
    };
    hits.parse().unwrap()
}

/// Whether `LOCK TABLES` of another session waits for the transaction of `holder`, which then ends.
#[track_caller]
fn lock_waits(sc: &SharedCatalog, holder: &mut Session, lock: &str) -> bool {
    let waiters = sc.table_lock_mgr().active_waiters();
    let mut other = session(sc);
    let text = lock.to_owned();
    let running = std::thread::spawn(move || other.execute_one(&text));
    wait_until("the lock, or a wait for it", || {
        running.is_finished() || sc.table_lock_mgr().active_waiters() > waiters
    });
    let waited = !running.is_finished();
    run(holder, "ROLLBACK");
    succeeds((running, lock.to_owned()));
    waited
}

/// Which locks a transaction keeps after statements that fail, explain or go back to a savepoint.
#[test]
fn a_transaction_keeps_the_locks_that_mysql_keeps() {
    // The statements of a transaction, and whether `t READ`, `t WRITE` and `s WRITE` wait for it.
    type Case = (&'static [&'static str], [bool; 3]);
    const NONE: [bool; 3] = [false, false, false];
    const READ: [bool; 3] = [false, true, false];
    const WRITTEN: [bool; 3] = [true, true, false];
    const CASES: &[Case] = &[
        // What could not open its tables keeps nothing, also no stronger lock than before.
        (&["SELECT * FROM t JOIN bad"], NONE),
        (&["UPDATE t JOIN bad ON 1 SET t.v = 1"], NONE),
        (&["SELECT * FROM t, nope"], NONE),
        (&["SELECT * FROM t", "UPDATE t, nope SET t.v = 1"], READ),
        (&["SELECT * FROM t", "UPDATE t, bad SET t.v = 1"], READ),
        (&["UPDATE t SET v = v", "SELECT * FROM t, nope"], WRITTEN),
        (&["SELECT nothing FROM t"], READ),
        (&["UPDATE t SET v = (SELECT MAX(v) FROM t)"], WRITTEN),
        (&["DELETE FROM t WHERE id IN (SELECT id FROM t)"], WRITTEN),
        (&["EXPLAIN UPDATE t SET v = 1"], WRITTEN),
        (&["EXPLAIN DELETE FROM t"], WRITTEN),
        (&["EXPLAIN INSERT INTO t VALUES (9, 9)"], WRITTEN),
        (
            &["EXPLAIN INSERT INTO s SELECT id + 9, v FROM t"],
            [false, true, true],
        ),
        (&["CHECKSUM TABLE t"], READ),
        (
            &[
                "SELECT * FROM s",
                "SAVEPOINT p",
                "SELECT * FROM t",
                "ROLLBACK TO p",
            ],
            [false, false, true],
        ),
        // The row locks of a transaction keep it from giving anything back.
        (
            &[
                "SELECT * FROM t",
                "SAVEPOINT p",
                "UPDATE t SET v = v WHERE id = 99",
                "ROLLBACK TO p",
            ],
            WRITTEN,
        ),
        (
            &[
                "SELECT * FROM s",
                "SAVEPOINT p",
                "SELECT * FROM t WHERE id = 99 FOR UPDATE",
                "ROLLBACK TO p",
            ],
            [true, true, true],
        ),
        (
            &[
                "UPDATE s SET v = v + 1 WHERE id = 1",
                "SAVEPOINT p",
                "SELECT * FROM t",
                "ROLLBACK TO p",
            ],
            [false, true, true],
        ),
        (
            &[
                "SELECT * FROM s",
                "SAVEPOINT p",
                "SELECT * FROM t",
                "RELEASE SAVEPOINT p",
            ],
            [false, true, true],
        ),
    ];
    on_both_catalogs("kept", |sc| {
        run_all(
            &mut session(sc),
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, v INT)",
                "CREATE TABLE s (id INT PRIMARY KEY, v INT)",
                "INSERT INTO t VALUES (1, 1), (2, 2)",
                "INSERT INTO s VALUES (1, 1), (2, 2)",
                "CREATE TABLE gone (x INT)",
                "CREATE VIEW bad AS SELECT * FROM gone",
                "DROP TABLE gone",
            ],
        );
        for &(statements, expected) in CASES {
            let locks = ["t READ", "t WRITE", "s WRITE"];
            for (lock, expected) in locks.into_iter().zip(expected) {
                // Without autocommit, the first statement starts the transaction.
                for begin in ["BEGIN", "SET autocommit = 0"] {
                    let mut a = session(sc);
                    run(&mut a, begin);
                    for statement in statements {
                        let _ = a.execute_one(statement);
                    }
                    let waited = lock_waits(sc, &mut a, &format!("LOCK TABLES {lock}"));
                    assert_eq!(waited, expected, "{begin}, {statements:?}, {lock}");
                }
            }
        }
    });
}

/// DDL waits for what a transaction keeps, and for no more.
#[test]
fn ddl_waits_for_a_failed_statement_and_not_past_a_savepoint() {
    on_both_catalogs("ddl_kept", |sc| {
        let mut a = session(sc);
        let mut b = session(sc);
        run(&mut b, "SET lock_wait_timeout = 1");
        run(&mut a, "CREATE TABLE t (id INT PRIMARY KEY, v INT)");
        run(&mut a, "CREATE TABLE s (id INT PRIMARY KEY)");
        run_all(
            &mut a,
            &[
                "BEGIN",
                "SELECT * FROM s",
                "SAVEPOINT p",
                "SELECT * FROM t",
                "ROLLBACK TO p",
            ],
        );
        run(&mut b, "ALTER TABLE t ADD COLUMN w INT");
        assert_eq!(errno(&mut b, "ALTER TABLE s ADD COLUMN w INT"), 1205);
        run_all(&mut a, &["ROLLBACK", "BEGIN"]);
        let sql = "UPDATE t SET v = (SELECT MAX(v) FROM t)";
        assert_eq!(errno(&mut a, sql), 1093);
        assert_eq!(errno(&mut b, "ALTER TABLE t ADD COLUMN x INT"), 1205);
        run(&mut a, "ROLLBACK");
    });
}

#[test]
fn checksum_table_does_not_commit() {
    on_both_catalogs("checksum", |sc| {
        let mut a = session(sc);
        run(&mut a, "CREATE TABLE t (id INT PRIMARY KEY)");
        for begin in ["BEGIN", "SET autocommit = 0"] {
            run_all(
                &mut a,
                &[
                    begin,
                    "INSERT INTO t VALUES (1)",
                    "CHECKSUM TABLE t",
                    "ROLLBACK",
                ],
            );
            assert!(numbers(&mut a, "SELECT id FROM t").is_empty(), "{begin}");
        }
    });
}

/// A circle of waits over table locks and DDL is found, and the statement of the transaction is the
/// one that gives up, as in MySQL.
#[test]
fn a_deadlock_over_table_locks_and_ddl_is_found() {
    for (ddl, lock) in [
        ("ALTER TABLE t ADD COLUMN v INT", "LOCK TABLES t READ"),
        ("RENAME TABLE t TO t2", "LOCK TABLES t READ"),
        (
            "ALTER TABLE t ADD COLUMN v INT",
            "LOCK TABLES t READ, s WRITE",
        ),
    ] {
        on_both_catalogs("circle", |sc| {
            let mut a = session(sc);
            run_all(
                &mut a,
                &[
                    "CREATE TABLE t (id INT PRIMARY KEY)",
                    "CREATE TABLE s (id INT PRIMARY KEY)",
                    "CREATE TABLE u (id INT PRIMARY KEY)",
                    "SET lock_wait_timeout = 30",
                    "BEGIN",
                    "INSERT INTO u VALUES (1)",
                    "SELECT * FROM t",
                ],
            );
            // The DDL waits for the transaction, and `LOCK TABLES` for the DDL.
            let mut d = session(sc);
            let text = ddl.to_owned();
            let changing = std::thread::spawn(move || d.execute_one(&text));
            wait_until("the DDL", || sc.metadata_locks().waiting_ddl() > 0);
            let locking = waits(sc, session(sc), lock);
            // To write `t` now, the transaction would have to wait for `LOCK TABLES`.
            let err = errno(&mut a, "INSERT INTO t VALUES (1)");
            assert_eq!(err, 1213, "{ddl}, {lock}");
            // All of it is gone, and the others go on.
            succeeds((changing, ddl.to_owned()));
            match ddl.starts_with("RENAME") {
                // There is no table of that name any more.
                true => assert_eq!(locking.0.join().unwrap().unwrap_err().errno, 1146),
                false => succeeds(locking),
            }
            assert!(numbers(&mut a, "SELECT id FROM u").is_empty());
        });
    }
}

/// A circle that `LOCK TABLES` closes: the statement of the transaction gives up, not it.
#[test]
fn a_deadlock_with_lock_tables_ends_the_transaction() {
    on_both_catalogs("lock_circle", |sc| {
        let mut a = session(sc);
        run_all(
            &mut a,
            &[
                "CREATE TABLE s (id INT PRIMARY KEY)",
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "BEGIN",
                "SELECT * FROM t",
            ],
        );
        // It has `s`, and waits for `t`.
        let locking = waits(sc, session(sc), "LOCK TABLES s WRITE, t WRITE");
        assert_eq!(errno(&mut a, "SELECT * FROM s"), 1213);
        succeeds(locking);
    });
}

#[test]
fn a_table_that_was_only_read_can_be_read_again_while_a_lock_waits() {
    on_both_catalogs("upgrade", |sc| {
        let mut a = session(sc);
        run_all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "BEGIN",
                "SELECT * FROM t",
            ],
        );
        let lock = waits(sc, session(sc), "LOCK TABLES t WRITE");
        // The transaction has the table already, another session comes after the lock.
        run(&mut a, "SELECT * FROM t");
        let mut c = session(sc);
        run(&mut c, "SET lock_wait_timeout = 1");
        assert_eq!(errno(&mut c, "SELECT * FROM t"), 1205);
        // To write it now would wait for the lock, which waits for this transaction.
        assert_eq!(errno(&mut a, "INSERT INTO t VALUES (1)"), 1213);
        succeeds(lock);
    });
}
