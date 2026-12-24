//! Audit regressions for the locks of statements that write: on the rows they read from other
//! tables, and on unique values that an open transaction is taking away. The expectations are what
//! MySQL 8.4 does.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, SqlError, Value};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_dml_locks_{tag}_{}_{seq}",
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

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<Option<i64>>> {
    let number = |value: &Value| match value {
        Value::Null => None,
        Value::Int(n) => Some(i64::from(*n)),
        Value::BigInt(n) => Some(*n),
        other => panic!("{sql}\n  -> {other:?}"),
    };
    match run(session, sql) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| row.iter().map(number).collect())
            .collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

/// Tests run on a stored catalog and on one in memory.
fn on_both_catalogs(tag: &str, scenario: impl Fn(&SharedCatalog)) {
    let tmp = TempDir::new(tag);
    scenario(&SharedCatalog::open(&tmp.0).unwrap());
    scenario(&SharedCatalog::new());
}

type Running = JoinHandle<Result<QueryOutput, SqlError>>;

fn start(sc: &SharedCatalog, sql: &str) -> Running {
    let (mut session, sql) = (session(sc), sql.to_owned());
    std::thread::spawn(move || session.execute_one(&sql))
}

/// Runs `sql` in another session and expects it to end while this transaction is open.
fn passes(sc: &SharedCatalog, sql: &str) {
    let running = start(sc, sql);
    let begun = Instant::now();
    while !running.is_finished() {
        assert!(begun.elapsed() < Duration::from_secs(20), "{sql}\n  waits");
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Err(err) = running.join().unwrap() {
        panic!("{sql}\n  -> {err}");
    }
}

/// Runs `sql` in another session and expects it to wait for this transaction.
fn waits(sc: &SharedCatalog, sql: &str) -> Running {
    let waiters = sc.lock_metrics().active_waiters;
    let running = start(sc, sql);
    let begun = Instant::now();
    while sc.lock_metrics().active_waiters <= waiters {
        assert!(!running.is_finished(), "{sql}\n  does not wait");
        assert!(begun.elapsed() < Duration::from_secs(20), "{sql}\n  hangs");
        std::thread::sleep(Duration::from_millis(2));
    }
    running
}

/// Each statement, run in a transaction, holds up the second and not the third.
fn check_locks(sc: &SharedCatalog, isolation: &str, cases: &[(&str, &str, &str)]) {
    let mut a = session(sc);
    run(
        &mut a,
        &format!("SET SESSION TRANSACTION ISOLATION LEVEL {isolation}"),
    );
    for (statement, held_up, free) in cases {
        run(&mut a, "BEGIN");
        run(&mut a, statement);
        if !free.is_empty() {
            passes(sc, free);
        }
        let waiting = (!held_up.is_empty()).then(|| waits(sc, held_up));
        run(&mut a, "ROLLBACK");
        if let Some(waiting) = waiting {
            waiting.join().unwrap().unwrap();
        }
    }
}

const TABLES: &[&str] = &[
    "CREATE TABLE s (id INT PRIMARY KEY, x INT, y INT, KEY (x))",
    "INSERT INTO s VALUES (1,1,1),(2,2,2),(3,3,3),(4,4,4),(5,5,5)",
    "CREATE TABLE d (id INT PRIMARY KEY, x INT, y INT)",
    "INSERT INTO d VALUES (1,1,1),(2,2,2)",
    "CREATE TABLE h (a INT, b INT)",
    "INSERT INTO h VALUES (1,1),(2,2)",
    "CREATE TABLE w (k VARCHAR(20) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY, v INT)",
    "INSERT INTO w VALUES ('Anna', 1), ('Berta', 2), ('Carla', 3)",
];

#[test]
fn a_write_locks_the_rows_it_reads() {
    on_both_catalogs("reads", |sc| {
        let mut main = session(sc);
        for sql in TABLES {
            run(&mut main, sql);
        }
        let other = |id: i32| format!("UPDATE s SET y = y + 1 WHERE id = {id}");
        let row = [other(1), other(2), other(3), other(4), other(5)];
        let cases = [
            (
                "INSERT INTO d SELECT * FROM s WHERE id = 3",
                &*row[2],
                &*row[3],
            ),
            (
                "INSERT INTO d SELECT id + 10, x, y FROM s WHERE y = 1",
                &row[4],
                "",
            ),
            (
                "INSERT INTO d SELECT id + 10, x, y FROM s WHERE y = 1",
                "INSERT INTO s VALUES (20, 20, 20)",
                "SELECT * FROM s",
            ),
            (
                "INSERT INTO d SELECT id + 10, x, y FROM s WHERE x BETWEEN 2 AND 3",
                &row[1],
                &row[3],
            ),
            (
                "INSERT INTO d SELECT * FROM s WHERE id = 77",
                "INSERT INTO s VALUES (77, 1, 1)",
                &row[0],
            ),
            (
                "INSERT INTO d SELECT id + 10, x, y FROM s ORDER BY id LIMIT 2",
                &row[1],
                &row[2],
            ),
            (
                "INSERT INTO d SELECT s.id + 10, h.a, h.b FROM h JOIN s ON s.id = h.a",
                &row[0],
                &row[3],
            ),
            (
                "INSERT INTO d SELECT s.id + 10, h.a, h.b FROM h JOIN s ON s.id = h.a",
                "INSERT INTO h VALUES (9, 9)",
                "",
            ),
            (
                "INSERT INTO d SELECT 10 + COUNT(*), MAX(x), MIN(y) FROM s WHERE x = 3",
                &row[2],
                &row[3],
            ),
            (
                "INSERT INTO d SELECT MAX(id) + 1, 0, 0 FROM s",
                "UPDATE s SET y = 0 WHERE id = 77",
                &row[0],
            ),
            (
                "INSERT INTO d WITH c AS (SELECT id FROM s WHERE id = 4) SELECT id, 1, 1 FROM c",
                &row[3],
                &row[0],
            ),
            (
                "REPLACE INTO d SELECT * FROM s WHERE id = 2",
                &row[1],
                &row[0],
            ),
            (
                "INSERT IGNORE INTO d SELECT * FROM s WHERE id = 2",
                &row[1],
                &row[0],
            ),
            (
                "INSERT INTO d SELECT * FROM s WHERE id = 2 ON DUPLICATE KEY UPDATE y = s.y",
                &row[1],
                &row[0],
            ),
            (
                "INSERT INTO d VALUES (9, (SELECT x FROM s WHERE id = 2), 0)",
                &row[1],
                &row[0],
            ),
            (
                "UPDATE d SET y = (SELECT y FROM s WHERE id = 2) WHERE id = 1",
                &row[1],
                &row[0],
            ),
            (
                "UPDATE d SET y = 9 WHERE id IN (SELECT id FROM s WHERE y > 100)",
                &row[4],
                "",
            ),
            (
                "DELETE FROM d WHERE EXISTS (SELECT 1 FROM s WHERE s.id = d.id AND s.id = 2)",
                &row[1],
                &row[4],
            ),
            (
                "UPDATE d JOIN s ON d.id = s.id SET d.y = 9 WHERE d.id = 2",
                &row[1],
                &row[0],
            ),
            (
                "DELETE d FROM d JOIN s ON d.id = s.id WHERE d.id = 2",
                &row[1],
                &row[0],
            ),
            (
                "INSERT INTO d SELECT 10 + v, 1, 1 FROM w WHERE k = 'berta'",
                "UPDATE w SET v = v + 1 WHERE k = 'Berta'",
                "UPDATE w SET v = v + 1 WHERE k = 'Anna'",
            ),
        ];
        check_locks(sc, "REPEATABLE READ", &cases);
        check_locks(sc, "SERIALIZABLE", &cases[..2]);
    });
}

#[test]
fn read_committed_locks_nothing_that_is_only_read() {
    on_both_catalogs("committed", |sc| {
        let mut main = session(sc);
        for sql in TABLES {
            run(&mut main, sql);
        }
        let update = "UPDATE s SET y = y + 1";
        check_locks(
            sc,
            "READ COMMITTED",
            &[
                ("INSERT INTO d SELECT id + 10, x, y FROM s", "", update),
                (
                    "UPDATE d SET y = (SELECT y FROM s WHERE id = 2) WHERE id = 1",
                    "",
                    update,
                ),
                (
                    "UPDATE d SET y = 9 WHERE id IN (SELECT id FROM s)",
                    "",
                    update,
                ),
            ],
        );
    });
}

#[test]
fn a_trigger_locks_the_rows_it_reads() {
    on_both_catalogs("trigger", |sc| {
        let mut main = session(sc);
        for sql in TABLES {
            run(&mut main, sql);
        }
        for sql in [
            "CREATE TRIGGER bi BEFORE INSERT ON d FOR EACH ROW \
             SET NEW.x = (SELECT y FROM s WHERE id = 2)",
            "CREATE TRIGGER bu BEFORE UPDATE ON d FOR EACH ROW SET NEW.y = NEW.y + 1",
            "CREATE TRIGGER bd BEFORE DELETE ON d FOR EACH ROW \
             SET @z = (SELECT y FROM s WHERE id = 3)",
        ] {
            run(&mut main, sql);
        }
        let other = |id: i32| format!("UPDATE s SET y = y + 1 WHERE id = {id}");
        let row = [other(1), other(2), other(3), other(4)];
        check_locks(
            sc,
            "REPEATABLE READ",
            &[
                ("INSERT INTO d VALUES (9, 0, 0)", &row[1], &row[0]),
                (
                    "INSERT INTO d SELECT * FROM s WHERE id = 3",
                    &row[2],
                    &row[0],
                ),
                (
                    "UPDATE d SET x = 0 WHERE id IN (SELECT id FROM s WHERE id = 1)",
                    &row[0],
                    &row[1],
                ),
                (
                    "UPDATE d SET x = (SELECT x FROM s WHERE id = 4) WHERE id = 1",
                    &row[3],
                    &row[0],
                ),
                ("DELETE FROM d WHERE id = 1", &row[2], &row[0]),
            ],
        );
        run(
            &mut main,
            "UPDATE d SET x = (SELECT x FROM s WHERE id = 4) WHERE id = 1",
        );
        let found = rows(&mut main, "SELECT x, y FROM d WHERE id = 1");
        assert_eq!(found, [[Some(4), Some(2)]]);
    });
}

/// Rows that go to a temporary table are read from others all the same.
#[test]
fn filling_a_temporary_table_locks_its_source() {
    on_both_catalogs("temporary", |sc| {
        let mut a = session(sc);
        for sql in TABLES {
            run(&mut a, sql);
        }
        run(
            &mut a,
            "CREATE TEMPORARY TABLE d (id INT PRIMARY KEY, x INT)",
        );
        let other = |id: i32| format!("UPDATE s SET y = y + 1 WHERE id = {id}");
        for statement in [
            "INSERT INTO d SELECT id, x FROM s WHERE id = 2",
            "INSERT INTO d VALUES (6, (SELECT x FROM s WHERE id = 2))",
            "CREATE TEMPORARY TABLE e SELECT id, x FROM s WHERE id = 2",
        ] {
            run(&mut a, "BEGIN");
            run(&mut a, statement);
            passes(sc, &other(1));
            let waiting = waits(sc, &other(2));
            run(&mut a, "ROLLBACK");
            waiting.join().unwrap().unwrap();
        }
        // The temporary table hides one of the server, whose rows are not read.
        run(
            &mut a,
            "CREATE TEMPORARY TABLE s (id INT PRIMARY KEY, x INT)",
        );
        run(&mut a, "INSERT INTO s VALUES (2, 2)");
        run(&mut a, "BEGIN");
        run(&mut a, "INSERT INTO d SELECT * FROM s");
        passes(sc, &other(2));
        run(&mut a, "ROLLBACK");
    });
}

/// A write reads the rows as they are now, not as the snapshot of its transaction has them.
#[test]
fn a_write_waits_for_the_rows_it_reads() {
    on_both_catalogs("latest", |sc| {
        let mut a = session(sc);
        for sql in TABLES {
            run(&mut a, sql);
        }
        for (statement, check, expected) in [
            (
                "INSERT INTO d SELECT id + 10, x, y FROM s WHERE id = 1",
                "SELECT y FROM d WHERE id = 11",
                50,
            ),
            (
                "UPDATE d SET y = (SELECT y FROM s WHERE id = 1) WHERE id = 1",
                "SELECT y FROM d WHERE id = 1",
                51,
            ),
            (
                "INSERT INTO d VALUES (12, 0, (SELECT y FROM s WHERE id = 1))",
                "SELECT y FROM d WHERE id = 12",
                52,
            ),
            (
                "CREATE TABLE c AS SELECT * FROM s",
                "SELECT y FROM c WHERE id = 1",
                53,
            ),
        ] {
            run(&mut a, "BEGIN");
            run(&mut a, &format!("UPDATE s SET y = {expected} WHERE id = 1"));
            let waiting = waits(sc, statement);
            run(&mut a, "COMMIT");
            waiting.join().unwrap().unwrap();
            assert_eq!(rows(&mut a, check), [[Some(expected)]], "{statement}");
        }

        run(&mut a, "BEGIN");
        run(&mut a, "SELECT * FROM s");
        passes(sc, "UPDATE s SET y = 60 WHERE id = 1");
        run(
            &mut a,
            "INSERT INTO d SELECT id + 20, x, y FROM s WHERE id = 1",
        );
        run(
            &mut a,
            "INSERT INTO d VALUES (22, 0, (SELECT y FROM s WHERE id = 1))",
        );
        run(
            &mut a,
            "INSERT INTO d SELECT * FROM s WHERE id = 1 ON DUPLICATE KEY UPDATE y = s.y + 1",
        );
        assert_eq!(rows(&mut a, "SELECT y FROM s WHERE id = 1"), [[Some(53)]]);
        assert_eq!(
            rows(
                &mut a,
                "SELECT y FROM d WHERE id IN (1, 21, 22) ORDER BY id"
            ),
            [[Some(61)], [Some(60)], [Some(60)]]
        );
        run(&mut a, "COMMIT");
    });
}

const THREADS: i64 = 6;
const ROUNDS: i64 = 25;

/// Runs `sql` until it is no victim of a deadlock.
fn insist(session: &mut Session, sql: &str) {
    while let Err(err) = session.execute_one(sql) {
        assert_eq!(err.errno, 1213, "{sql}\n  -> {err}");
    }
}

/// Each statement writes a number made from all the rows there are: two that ran at the same time
/// on the same rows would write the same one.
#[test]
fn writes_that_read_each_other_run_one_after_the_other() {
    for (table, step) in [
        (
            "CREATE TABLE n (v INT)",
            "INSERT INTO n SELECT COALESCE(MAX(v), 0) + 1 FROM n",
        ),
        (
            "CREATE TABLE n (id INT AUTO_INCREMENT PRIMARY KEY, v INT)",
            "INSERT INTO n (v) SELECT COUNT(*) + 1 FROM n",
        ),
        (
            "CREATE TABLE n (id INT AUTO_INCREMENT PRIMARY KEY, v INT, KEY (v))",
            "INSERT INTO n (v) VALUES ((SELECT c + 1 FROM (SELECT COUNT(*) c FROM n) q))",
        ),
    ] {
        on_both_catalogs("each_other", |sc| {
            run(&mut session(sc), table);
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        let mut session = session(sc);
                        for _ in 0..ROUNDS {
                            insist(&mut session, step);
                        }
                    });
                }
            });
            let found = rows(&mut session(sc), "SELECT v FROM n ORDER BY v");
            let expected: Vec<_> = (1..=THREADS * ROUNDS).map(|n| vec![Some(n)]).collect();
            assert_eq!(found, expected, "{step}");
        });
    }
}

/// Copies made while money moves between accounts: every copy has all of it.
#[test]
fn copies_of_moving_rows_are_complete() {
    on_both_catalogs("copies", |sc| {
        let mut main = session(sc);
        run(&mut main, "CREATE TABLE a (id INT PRIMARY KEY, v INT)");
        run(
            &mut main,
            "INSERT INTO a VALUES (1,100),(2,100),(3,100),(4,100)",
        );
        run(&mut main, "CREATE TABLE sums (v INT, u INT)");
        run(&mut main, "INSERT INTO sums VALUES (400, 400)");
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                scope.spawn(move || {
                    let mut session = session(sc);
                    for round in 0..ROUNDS {
                        if thread % 3 == 0 {
                            insist(
                                &mut session,
                                "INSERT INTO sums SELECT SUM(v), SUM(v) FROM a",
                            );
                            insist(
                                &mut session,
                                "UPDATE sums SET u = (SELECT SUM(v) FROM a) LIMIT 1",
                            );
                            continue;
                        }
                        let (from, to) = (1 + (thread + round) % 4, 1 + (thread + round * 3) % 4);
                        loop {
                            run(&mut session, "BEGIN");
                            let moved = [(from, -1), (to, 1)].iter().all(|(id, by)| {
                                let sql = format!("UPDATE a SET v = v + {by} WHERE id = {id}");
                                match session.execute_one(&sql) {
                                    Ok(_) => true,
                                    Err(err) if err.errno == 1213 => false,
                                    Err(err) => panic!("{err}"),
                                }
                            });
                            if moved {
                                run(&mut session, "COMMIT");
                                break;
                            }
                        }
                    }
                });
            }
        });
        let wrong = rows(
            &mut main,
            "SELECT v, u FROM sums WHERE v <> 400 OR u <> 400",
        );
        assert_eq!(wrong, Vec::<Vec<Option<i64>>>::new());
        assert_eq!(sc.lock_metrics().active_locks, 0);
    });
}

const UNIQUE: &[&str] = &[
    "CREATE TABLE t (id INT PRIMARY KEY, u INT, v INT, UNIQUE KEY (u))",
    "INSERT INTO t VALUES (1,1,1),(2,2,2),(3,3,3)",
];

/// Whether a value that an open transaction is taking away is free shows when that one ends.
#[test]
fn a_write_of_a_value_being_removed_waits() {
    let removals = [
        "DELETE FROM t WHERE id = 1",
        "DELETE FROM t WHERE u = 1",
        "UPDATE t SET u = 10 WHERE id = 1",
        "UPDATE t SET id = 10, u = 10 WHERE id = 1",
        "REPLACE INTO t VALUES (1, 10, 1)",
        "INSERT INTO t VALUES (1, 10, 1) ON DUPLICATE KEY UPDATE u = 10",
        "DELETE t FROM t JOIN (SELECT 1 AS k) q ON q.k = t.id",
        "UPDATE t JOIN (SELECT 1 AS k) q ON q.k = t.id SET t.u = 10",
    ];
    let writes = [
        "INSERT INTO t VALUES (11, 1, 1)",
        "INSERT IGNORE INTO t VALUES (11, 1, 1)",
        "UPDATE t SET u = 1 WHERE id = 3",
        "INSERT INTO t VALUES (11, 1, 1) ON DUPLICATE KEY UPDATE v = 100",
        "REPLACE INTO t VALUES (11, 1, 1)",
    ];
    on_both_catalogs("removed", |sc| {
        for (i, removal) in removals.iter().enumerate() {
            for (k, write) in writes.iter().enumerate() {
                // Every combination takes a while: each removal meets two of the writes.
                if i % writes.len() != k && (i + 2) % writes.len() != k {
                    continue;
                }
                let mut a = session(sc);
                run(&mut a, "DROP TABLE IF EXISTS t");
                for sql in UNIQUE {
                    run(&mut a, sql);
                }
                run(&mut a, "BEGIN");
                run(&mut a, removal);
                let waiting = waits(sc, write);
                run(&mut a, "COMMIT");
                waiting.join().unwrap().unwrap();
                assert_eq!(
                    rows(&mut a, "SELECT COUNT(*) FROM t WHERE u = 1 AND v <> 100"),
                    [[Some(1)]],
                    "{removal}; {write}"
                );

                run(&mut a, "DELETE FROM t");
                run(&mut a, UNIQUE[1]);
                run(&mut a, "BEGIN");
                run(&mut a, removal);
                let waiting = waits(sc, writes[0]);
                run(&mut a, "ROLLBACK");
                let err = waiting.join().unwrap().unwrap_err();
                assert_eq!(err.errno, 1062, "{removal}");
            }
        }
    });
}

#[test]
fn a_value_that_stays_is_a_duplicate_at_once() {
    on_both_catalogs("stays", |sc| {
        let mut a = session(sc);
        for sql in UNIQUE {
            run(&mut a, sql);
        }
        for change in [
            "UPDATE t SET v = 9 WHERE id = 1",
            "SELECT * FROM t WHERE id = 1 FOR UPDATE",
        ] {
            run(&mut a, "BEGIN");
            run(&mut a, change);
            let err = start(sc, "INSERT INTO t VALUES (11, 1, 1)");
            assert_eq!(err.join().unwrap().unwrap_err().errno, 1062, "{change}");
            run(&mut a, "ROLLBACK");
        }
    });
}

/// The announcement of a write outlives the statement that made it.
#[test]
fn a_failed_statement_keeps_the_table_announced() {
    on_both_catalogs("announced", |sc| {
        let mut a = session(sc);
        for sql in TABLES {
            run(&mut a, sql);
        }
        run(&mut a, "BEGIN");
        let err = (a.execute_one("INSERT INTO d SELECT * FROM d WHERE x > 0")).unwrap_err();
        assert_eq!(err.errno, 1062);
        run(&mut a, "UPDATE d SET y = 7 WHERE id = 1");
        let waiting = waits(sc, "INSERT INTO h SELECT x, y FROM d WHERE x > 0");
        run(&mut a, "COMMIT");
        waiting.join().unwrap().unwrap();
        assert_eq!(
            rows(&mut a, "SELECT COUNT(*) FROM h WHERE b = 7"),
            [[Some(1)]]
        );
    });
}
