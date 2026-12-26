//! What ends the wait of a statement for a lock: `KILL QUERY` every statement, and
//! `max_execution_time` a `SELECT`, as in MySQL 8.4.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use rustsql::{Session, SessionConfig, SharedCatalog};

#[path = "support/waits.rs"]
mod waits;
use waits::until_row_lock_wait;

/// The waits end long before this, or the test fails with 1205.
const LOCK_WAIT_SECONDS: u32 = 20;

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

#[track_caller]
fn exec(s: &mut Session, sql: &str) {
    if let Err(e) = s.execute_one(sql) {
        panic!("{sql}: {} {}", e.errno, e.message);
    }
}

fn catalog() -> SharedCatalog {
    let sc = SharedCatalog::new();
    let mut s = session(&sc);
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, u INT UNIQUE, v INT)",
        "INSERT INTO t VALUES (1, 1, 1), (2, 2, 2)",
        "CREATE TABLE w (id INT PRIMARY KEY)",
        "CREATE TRIGGER w_ai AFTER INSERT ON w FOR EACH ROW INSERT INTO t VALUES (NEW.id, NEW.id, 0)",
        "CREATE TABLE w2 (id INT PRIMARY KEY, x INT)",
        "INSERT INTO w2 VALUES (1, 0)",
        "CREATE TRIGGER w2_au AFTER UPDATE ON w2 FOR EACH ROW UPDATE t SET u = 10 WHERE id = 2",
        "CREATE TABLE p (id INT PRIMARY KEY)",
        "INSERT INTO p VALUES (1)",
        "CREATE TABLE c (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p (id))",
        "CREATE TABLE copy (id INT, u INT, v INT)",
    ] {
        exec(&mut s, sql);
    }
    sc
}

/// Runs `sql` behind a transaction that did `holds`, and kills it once it waits: it ends with 1317,
/// in a transaction that goes on as well as on its own.
#[track_caller]
fn killed(holds: &str, sql: &str) {
    for in_transaction in [false, true] {
        let sc = catalog();
        let mut holder = session(&sc);
        exec(&mut holder, "BEGIN");
        exec(&mut holder, holds);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut waiter = session(&sc).with_cancel_flag(Arc::clone(&cancel));
        exec(
            &mut waiter,
            &format!("SET SESSION innodb_lock_wait_timeout = {LOCK_WAIT_SECONDS}"),
        );
        if in_transaction {
            exec(&mut waiter, "BEGIN");
        }
        let text = sql.to_owned();
        let handle = thread::spawn(move || {
            let result = waiter.execute_one(&text);
            (result.map(|_| ()).map_err(|e| e.errno), waiter)
        });
        until_row_lock_wait(&sc, 1, &handle);
        cancel.store(true, Ordering::Relaxed);
        let (result, mut waiter) = handle.join().unwrap();
        assert_eq!(result, Err(1317), "{sql}, transaction: {in_transaction}");
        assert_eq!(sc.lock_mgr().metrics().active_waiters, 0, "{sql}");
        cancel.store(false, Ordering::Relaxed);
        exec(&mut holder, "ROLLBACK");
        // Nothing of the statement is left.
        if in_transaction {
            exec(&mut waiter, "COMMIT");
        }
        exec(&mut waiter, "INSERT INTO t VALUES (10, 10, 10)");
    }
}

/// An insert or update that meets the uncommitted duplicate of another transaction.
#[test]
fn kill_query_ends_a_wait_for_an_uncommitted_duplicate() {
    let holds = "INSERT INTO t VALUES (10, 10, 1)";
    for sql in [
        "INSERT INTO t VALUES (10, 11, 2)",
        "INSERT INTO t VALUES (11, 10, 2)",
        "INSERT IGNORE INTO t VALUES (10, 11, 2)",
        "INSERT INTO t VALUES (1, 5, 5) ON DUPLICATE KEY UPDATE u = 10",
        "INSERT INTO t VALUES (10, 5, 5) ON DUPLICATE KEY UPDATE v = 0",
        "REPLACE INTO t VALUES (10, 11, 2)",
        "REPLACE INTO t VALUES (11, 10, 2)",
        "UPDATE t SET u = 10 WHERE id = 1",
        "UPDATE t SET id = 10 WHERE id = 1",
        "INSERT INTO w VALUES (10)",
        "UPDATE w2 SET x = 1",
    ] {
        killed(holds, sql);
    }
}

#[test]
fn kill_query_ends_a_wait_for_rows_parents_and_tables() {
    let row = "UPDATE t SET v = 9 WHERE id = 1";
    for sql in [
        "UPDATE t SET v = 3 WHERE id = 1",
        "DELETE FROM t WHERE id = 1",
        "SELECT * FROM t WHERE id = 1 FOR UPDATE",
        "SELECT * FROM t FOR SHARE",
    ] {
        killed(row, sql);
    }
    // A foreign key.
    killed("DELETE FROM p WHERE id = 1", "INSERT INTO c VALUES (1, 1)");
    // Another statement has read all of the table and keeps it as it is.
    let read = "INSERT INTO copy SELECT * FROM t";
    for sql in [
        "INSERT INTO t VALUES (3, 3, 3)",
        "UPDATE t SET v = 3",
        "DELETE FROM t",
    ] {
        killed(read, sql);
    }
}

/// `max_execution_time` ends the wait of a `SELECT` that locks. MySQL says 3024 for it; here it is
/// 1317 as for every statement that runs for too long.
#[test]
fn max_execution_time_ends_the_wait_of_a_locking_select() {
    for (before, sql) in [
        (None, "SELECT * FROM t WHERE id = 1 FOR UPDATE"),
        (None, "SELECT * FROM t WHERE id = 1 FOR SHARE"),
        (None, "SELECT * FROM t ORDER BY v FOR UPDATE"),
        (None, "SELECT * FROM t a JOIN t b ON a.id = b.id FOR UPDATE"),
        (
            Some("SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE"),
            "SELECT * FROM t WHERE id = 1",
        ),
    ] {
        let sc = catalog();
        let mut holder = session(&sc);
        exec(&mut holder, "BEGIN");
        exec(&mut holder, "UPDATE t SET v = 9 WHERE id = 1");
        let mut waiter = session(&sc);
        if let Some(before) = before {
            exec(&mut waiter, before);
            exec(&mut waiter, "BEGIN");
        }
        exec(
            &mut waiter,
            &format!("SET SESSION innodb_lock_wait_timeout = {LOCK_WAIT_SECONDS}"),
        );
        exec(&mut waiter, "SET SESSION max_execution_time = 1000");
        let error = waiter.execute_one(sql).map(|_| ()).map_err(|e| e.errno);
        assert_eq!(error, Err(1317), "{sql}");
        assert_eq!(sc.lock_mgr().metrics().total_lock_waits, 1, "{sql}");
    }
}
