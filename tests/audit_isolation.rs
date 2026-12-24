//! Audit regressions for isolation: what a transaction sees once it holds a lock that another
//! transaction has just given up by committing.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_isolation_{tag}_{}_{seq}",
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
    Session::with_shared_catalog(config, sc.clone())
}

fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        panic!("{sql}\n  -> {err}");
    }
}

fn number(session: &mut Session, sql: &str) -> i64 {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => match &rows[0][0] {
            Value::Int(n) => i64::from(*n),
            Value::BigInt(n) => *n,
            other => panic!("{sql}\n  -> {other:?}"),
        },
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

const THREADS: i64 = 8;
const ROUNDS: i64 = 60;

/// Runs `step` in `THREADS` sessions, `ROUNDS` times each, always between locking the one row of
/// `m` and `COMMIT`: the transactions run one after the other, so each must see all of the last.
fn one_after_the_other(
    tag: &str,
    isolation: &str,
    setup: &[&str],
    step: impl Fn(&mut Session, i64) + Sync,
    check: impl Fn(&mut Session),
) {
    let tmp = TempDir::new(tag);
    let shared = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&shared);
    run(&mut main, "CREATE TABLE m (id INT PRIMARY KEY)");
    run(&mut main, "INSERT INTO m VALUES (1)");
    for sql in setup {
        run(&mut main, sql);
    }
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (shared, step) = (shared.clone(), &step);
            scope.spawn(move || {
                let mut session = session(&shared);
                run(
                    &mut session,
                    &format!("SET SESSION TRANSACTION ISOLATION LEVEL {isolation}"),
                );
                run(&mut session, "SET SESSION innodb_lock_wait_timeout = 60");
                for round in 0..ROUNDS {
                    run(&mut session, "BEGIN");
                    run(&mut session, "SELECT id FROM m WHERE id = 1 FOR UPDATE");
                    step(&mut session, thread * ROUNDS + round);
                    run(&mut session, "COMMIT");
                }
            });
        }
    });
    check(&mut main);
}

/// Lock one row, read another, write what was read plus one: no increment may be lost.
#[test]
fn a_plain_read_behind_a_lock_sees_the_last_holder() {
    for isolation in ["REPEATABLE READ", "READ COMMITTED"] {
        one_after_the_other(
            "plain",
            isolation,
            &[
                "CREATE TABLE c (id INT PRIMARY KEY, v INT)",
                "INSERT INTO c VALUES (1, 0)",
            ],
            |session, _| {
                let v = number(session, "SELECT v FROM c WHERE id = 1");
                run(session, &format!("UPDATE c SET v = {} WHERE id = 1", v + 1));
            },
            |session| {
                let v = number(session, "SELECT v FROM c WHERE id = 1");
                assert_eq!(v, THREADS * ROUNDS, "{isolation}");
            },
        );
    }
}

/// The same for the reads inside of `INSERT ... SELECT`, `SET` subqueries and `WHERE` subqueries.
#[test]
fn the_reads_of_a_write_behind_a_lock_see_the_last_holder() {
    one_after_the_other(
        "insert_select",
        "REPEATABLE READ",
        &[
            "CREATE TABLE c (id INT PRIMARY KEY, v INT)",
            "INSERT INTO c VALUES (0, 0)",
        ],
        |session, _| {
            run(session, "INSERT INTO c SELECT MAX(id) + 1, COUNT(*) FROM c");
        },
        |session| {
            let rows = number(session, "SELECT COUNT(*) FROM c WHERE id = v");
            assert_eq!(rows, THREADS * ROUNDS + 1);
        },
    );
    one_after_the_other(
        "set_subquery",
        "REPEATABLE READ",
        &[
            "CREATE TABLE a (id INT PRIMARY KEY, v INT)",
            "CREATE TABLE b (id INT PRIMARY KEY, v INT)",
            "INSERT INTO a VALUES (1, 0)",
            "INSERT INTO b VALUES (1, 0)",
        ],
        |session, _| {
            run(
                session,
                "UPDATE a SET v = (SELECT v FROM b WHERE id = 1) + 1 WHERE id = 1",
            );
            run(
                session,
                "UPDATE b SET v = (SELECT v FROM a WHERE id = 1) WHERE id = 1",
            );
        },
        |session| {
            let v = number(session, "SELECT v FROM b WHERE id = 1");
            assert_eq!(v, THREADS * ROUNDS);
        },
    );
}

/// A row that the last holder of the lock added is found by a range `UPDATE` and `DELETE`, by a
/// joined `UPDATE`, and by the subquery of a locking read.
#[test]
fn a_range_write_behind_a_lock_finds_the_rows_of_the_last_holder() {
    one_after_the_other(
        "range",
        "READ COMMITTED",
        &["CREATE TABLE q (id INT PRIMARY KEY, st INT, KEY (st))"],
        |session, n| {
            // Exactly one row waits at any time: the one that the last transaction left.
            match session.execute_one("UPDATE q SET st = 1 WHERE st = 0") {
                Ok(QueryOutput::Exec { matched_rows, .. }) => {
                    let done = number(session, "SELECT COUNT(*) FROM q WHERE st = 1");
                    assert!(matched_rows == 1 || done == 0, "{matched_rows} of {done}");
                }
                other => panic!("{other:?}"),
            }
            run(session, &format!("INSERT INTO q VALUES ({n}, 0)"));
        },
        |session| {
            let left = number(session, "SELECT COUNT(*) FROM q WHERE st = 0");
            assert_eq!(left, 1);
        },
    );
    one_after_the_other(
        "join",
        "READ COMMITTED",
        &[
            "CREATE TABLE q (id INT PRIMARY KEY, st INT)",
            "CREATE TABLE seen (id INT PRIMARY KEY)",
            "INSERT INTO q VALUES (-1, 0)",
            "INSERT INTO seen VALUES (-1)",
        ],
        |session, n| {
            let sql = "SELECT id FROM q WHERE id = (SELECT MIN(id) FROM seen) FOR UPDATE";
            match session.execute_one(sql) {
                Ok(QueryOutput::Rows { rows, .. }) => assert_eq!(rows.len(), 1),
                other => panic!("{other:?}"),
            }
            run(session, "DELETE FROM q WHERE id < 1000000");
            run(session, "DELETE FROM seen WHERE id < 1000000");
            run(session, &format!("INSERT INTO q VALUES ({n}, 0)"));
            run(session, &format!("INSERT INTO seen VALUES ({n})"));
        },
        |session| {
            assert_eq!(number(session, "SELECT COUNT(*) FROM q"), 1);
            assert_eq!(number(session, "SELECT COUNT(*) FROM seen"), 1);
        },
    );
}

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<i64>> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| row.iter().map(|v| v.to_string().parse().unwrap()).collect())
            .collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

/// Under `REPEATABLE READ` only `SELECT` reads the snapshot of the transaction. Statements that
/// write read the latest committed rows, as MySQL does: otherwise a transaction that copies rows
/// and then deletes them would delete rows it never copied.
#[test]
fn the_reads_of_a_write_see_the_latest_rows_and_not_the_snapshot() {
    for persistent in [true, false] {
        let tmp = TempDir::new("latest");
        let shared = if persistent {
            SharedCatalog::open(&tmp.0).unwrap()
        } else {
            SharedCatalog::new()
        };
        let (mut a, mut b) = (session(&shared), session(&shared));
        for sql in [
            "CREATE TABLE t (id INT PRIMARY KEY, v INT)",
            "INSERT INTO t VALUES (1, 10), (2, 20)",
            "CREATE TABLE copy (id INT PRIMARY KEY, v INT)",
            "CREATE TABLE sums (id INT PRIMARY KEY, n INT)",
            "CREATE TABLE one (id INT PRIMARY KEY)",
            "INSERT INTO one VALUES (1)",
            "CREATE TRIGGER sums_bu BEFORE UPDATE ON sums FOR EACH ROW SET @seen = NEW.n",
            "CREATE TABLE fire (id INT PRIMARY KEY)",
            "CREATE TRIGGER fire_ai AFTER INSERT ON fire FOR EACH ROW \
             REPLACE INTO copy SELECT id + 100, v FROM t",
        ] {
            run(&mut b, sql);
        }
        run(&mut a, "BEGIN");
        assert_eq!(number(&mut a, "SELECT COUNT(*) FROM t"), 2);
        run(&mut b, "INSERT INTO t VALUES (3, 30)");

        run(&mut a, "INSERT INTO copy SELECT * FROM t WHERE id < 10");
        assert_eq!(number(&mut a, "SELECT COUNT(*) FROM copy"), 3);
        run(&mut a, "INSERT INTO fire VALUES (1)");
        assert_eq!(number(&mut a, "SELECT COUNT(*) FROM copy"), 6);
        run(&mut a, "INSERT INTO sums VALUES (1, 0)");
        run(
            &mut a,
            "UPDATE sums JOIN one ON one.id = sums.id SET n = 100 + (SELECT COUNT(*) FROM t)",
        );
        assert_eq!(rows(&mut a, "SELECT * FROM sums"), [[1, 103]]);
        run(&mut a, "SET @n = (SELECT COUNT(*) FROM t)");
        assert_eq!(number(&mut a, "SELECT @n"), 3);
        // The snapshot itself has not moved.
        assert_eq!(number(&mut a, "SELECT COUNT(*) FROM t"), 2);
        run(&mut a, "DELETE FROM t WHERE id < 10");
        run(&mut a, "COMMIT");
        assert_eq!(rows(&mut a, "SELECT * FROM t"), Vec::<Vec<i64>>::new());

        // Such a read does not fix the snapshot either. It locks `t`, as in MySQL.
        run(&mut a, "BEGIN");
        run(&mut a, "INSERT INTO copy SELECT 50, COUNT(*) FROM t");
        run(&mut b, "INSERT INTO one VALUES (4)");
        assert_eq!(number(&mut a, "SELECT COUNT(*) FROM one"), 2);
        run(&mut a, "COMMIT");
    }
}
