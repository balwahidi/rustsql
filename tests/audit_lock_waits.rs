//! What ends the wait of a statement for a lock: `KILL QUERY` every statement,
//! `max_execution_time` a `SELECT`, and `lock_wait_timeout` a wait for a table, as in MySQL 8.4.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

#[path = "support/waits.rs"]
mod waits;
use waits::{until_row_lock_wait, wait_until};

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
        // Keys that cascade, and ones that set NULL.
        "CREATE TABLE p2 (id INT PRIMARY KEY, x INT)",
        "INSERT INTO p2 VALUES (1, 0), (2, 0)",
        "CREATE TABLE c2 (id INT PRIMARY KEY, pid INT, x INT, \
         FOREIGN KEY (pid) REFERENCES p2 (id) ON DELETE CASCADE ON UPDATE CASCADE)",
        "INSERT INTO c2 VALUES (1, 1, 0), (2, 2, 0)",
        "CREATE TABLE p3 (id INT PRIMARY KEY)",
        "INSERT INTO p3 VALUES (1), (2)",
        "CREATE TABLE c3 (id INT PRIMARY KEY, pid INT, x INT, \
         FOREIGN KEY (pid) REFERENCES p3 (id) ON DELETE SET NULL ON UPDATE SET NULL)",
        "INSERT INTO c3 VALUES (1, 1, 0), (2, 2, 0)",
        // Tables with triggers, whose rows are changed one by one.
        "CREATE TABLE tt (id INT PRIMARY KEY, u INT UNIQUE, v INT)",
        "INSERT INTO tt VALUES (1, 1, 1), (2, 2, 2)",
        "CREATE TABLE tc (id INT PRIMARY KEY, pid INT, x INT, \
         FOREIGN KEY (pid) REFERENCES tt (id) ON DELETE CASCADE ON UPDATE CASCADE)",
        "INSERT INTO tc VALUES (1, 1, 0), (2, 2, 0)",
        "CREATE TABLE tn (id INT PRIMARY KEY, pid INT, x INT, \
         FOREIGN KEY (pid) REFERENCES tt (u) ON DELETE SET NULL ON UPDATE SET NULL)",
        "INSERT INTO tn VALUES (1, 1, 0), (2, 2, 0)",
        "CREATE TRIGGER tt_bu BEFORE UPDATE ON tt FOR EACH ROW SET @seen = 1",
        "CREATE TRIGGER tt_bd BEFORE DELETE ON tt FOR EACH ROW SET @seen = 1",
        "CREATE TABLE tp (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p (id))",
        "INSERT INTO tp VALUES (1, NULL), (2, NULL)",
        "CREATE TRIGGER tp_bu BEFORE UPDATE ON tp FOR EACH ROW SET @seen = 1",
        "CREATE TABLE ai (id INT AUTO_INCREMENT PRIMARY KEY, u INT UNIQUE)",
        "INSERT INTO ai VALUES (1, 1), (2, 2)",
    ] {
        exec(&mut s, sql);
    }
    sc
}

/// The rows of all tables.
fn contents(sc: &SharedCatalog) -> Vec<QueryOutput> {
    let tables = [
        "t", "w", "w2", "p", "c", "copy", "p2", "c2", "p3", "c3", "tt", "tc", "tn", "tp", "ai",
    ];
    let mut s = session(sc);
    (tables.iter())
        .map(|table| {
            let sql = format!("SELECT * FROM {table} ORDER BY id");
            s.execute_one(&sql).expect(&sql)
        })
        .collect()
}

/// Runs `sql` behind a transaction that did `holds`, and kills it once it waits: it ends with 1317,
/// in a transaction that goes on as well as on its own, and nothing of it is left.
#[track_caller]
fn killed(holds: &str, sql: &str) {
    for in_transaction in [false, true] {
        let sc = catalog();
        let before = contents(&sc);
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
        if in_transaction {
            exec(&mut waiter, "COMMIT");
        }
        assert_eq!(
            contents(&sc),
            before,
            "{sql}, transaction: {in_transaction}"
        );
        exec(&mut waiter, "INSERT INTO t VALUES (10, 10, 10)");
    }
}

/// An insert or update that meets the uncommitted duplicate of another transaction. Each changes a
/// row before it has to wait, where it can.
#[test]
fn kill_query_ends_a_wait_for_an_uncommitted_duplicate() {
    let holds = "INSERT INTO t VALUES (10, 10, 1)";
    for sql in [
        "INSERT INTO t VALUES (20, 20, 2), (10, 11, 2)",
        "INSERT INTO t VALUES (20, 20, 2), (11, 10, 2)",
        "INSERT IGNORE INTO t VALUES (20, 20, 2), (10, 11, 2)",
        "INSERT IGNORE INTO t VALUES (20, 20, 2), (11, 10, 2)",
        "INSERT INTO t VALUES (20, 20, 5), (1, 5, 5) ON DUPLICATE KEY UPDATE u = 10",
        "INSERT INTO t VALUES (20, 20, 5), (10, 5, 5) ON DUPLICATE KEY UPDATE v = 0",
        "REPLACE INTO t VALUES (20, 20, 2), (10, 11, 2)",
        "REPLACE INTO t VALUES (20, 20, 2), (11, 10, 2)",
        "UPDATE t SET u = u + 8",
        "UPDATE t SET id = id + 8",
        "INSERT INTO w VALUES (20), (10)",
        "UPDATE w2 SET x = 1",
    ] {
        killed(holds, sql);
    }
    for sql in ["UPDATE tt SET u = u + 8", "UPDATE tt SET id = id + 8"] {
        killed("INSERT INTO tt VALUES (10, 10, 1)", sql);
    }
}

/// The id that `AUTO_INCREMENT` makes is one that another transaction has locked.
#[test]
fn kill_query_ends_a_wait_for_a_generated_id() {
    for sql in [
        "INSERT INTO ai (u) VALUES (50), (51)",
        "INSERT IGNORE INTO ai (u) VALUES (50), (51)",
        "INSERT IGNORE INTO ai (u) VALUES (1), (50)",
        "REPLACE INTO ai (u) VALUES (50), (51)",
        "REPLACE INTO ai (u) VALUES (1), (50)",
        "INSERT INTO ai (u) VALUES (1), (50) ON DUPLICATE KEY UPDATE u = 9",
    ] {
        killed("DELETE FROM ai WHERE id = 3", sql);
    }
}

/// The same once the statement has waited for one id, found it taken, and made the next one.
#[test]
fn kill_query_ends_a_wait_for_the_next_generated_id() {
    for sql in [
        "INSERT INTO ai (u) VALUES (50)",
        "INSERT IGNORE INTO ai (u) VALUES (50)",
        "INSERT IGNORE INTO ai (u) VALUES (1), (50)",
        "REPLACE INTO ai (u) VALUES (50)",
        "INSERT INTO ai (u) VALUES (50) ON DUPLICATE KEY UPDATE u = 9",
    ] {
        let sc = catalog();
        let holder = |id: u32| {
            let mut holder = session(&sc);
            exec(&mut holder, "BEGIN");
            exec(&mut holder, &format!("DELETE FROM ai WHERE id = {id}"));
            holder
        };
        let (mut first, mut next) = (holder(3), holder(4));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut waiter = session(&sc).with_cancel_flag(Arc::clone(&cancel));
        exec(
            &mut waiter,
            &format!("SET SESSION innodb_lock_wait_timeout = {LOCK_WAIT_SECONDS}"),
        );
        let handle = thread::spawn(move || errno(&mut waiter, sql));
        until_row_lock_wait(&sc, 1, &handle);
        exec(&mut first, "INSERT INTO ai VALUES (3, 30)");
        exec(&mut first, "COMMIT");
        wait_until("the wait for the next id", || {
            assert!(!handle.is_finished(), "{sql}");
            let metrics = sc.lock_mgr().metrics();
            metrics.total_lock_waits == 2 && metrics.active_waiters == 1
        });
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(handle.join().unwrap(), 1317, "{sql}");
        exec(&mut next, "ROLLBACK");
        let mut reader = session(&sc);
        let left = reader.execute_one("SELECT id, u FROM ai ORDER BY id");
        let expected =
            reader.execute_one("SELECT 1, 1 UNION ALL SELECT 2, 2 UNION ALL SELECT 3, 30");
        let rows = |output: QueryOutput| match output {
            QueryOutput::Rows { rows, .. } => format!("{rows:?}").replace("BigInt", "Int"),
            other => panic!("{other:?}"),
        };
        assert_eq!(rows(left.unwrap()), rows(expected.unwrap()), "{sql}");
    }
}

#[test]
fn kill_query_ends_a_wait_for_rows_parents_and_tables() {
    let row = "UPDATE t SET v = 9 WHERE id = 2";
    for sql in [
        "INSERT IGNORE INTO t VALUES (20, 20, 2), (2, 9, 9)",
        "REPLACE INTO t VALUES (20, 20, 2), (2, 9, 9)",
        "REPLACE INTO t VALUES (20, 20, 2), (9, 2, 9)",
        "INSERT INTO t VALUES (20, 20, 2), (2, 2, 2) ON DUPLICATE KEY UPDATE v = 0",
        "INSERT INTO t VALUES (20, 20, 2), (9, 2, 2) ON DUPLICATE KEY UPDATE v = 0",
        "UPDATE t SET v = 3",
        "DELETE FROM t",
        "SELECT * FROM t FOR UPDATE",
        "SELECT * FROM t FOR SHARE",
    ] {
        killed(row, sql);
    }
    // A foreign key.
    killed(
        "DELETE FROM p WHERE id = 1",
        "INSERT INTO c VALUES (2, NULL), (1, 1)",
    );
    killed("DELETE FROM p WHERE id = 1", "UPDATE tp SET pid = id % 2");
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

/// The rows that a foreign key changes along with those of the statement.
#[test]
fn kill_query_ends_a_wait_of_a_cascade() {
    for sql in [
        "DELETE FROM p2",
        "UPDATE p2 SET id = id + 10",
        "REPLACE INTO p2 VALUES (1, 5), (2, 5)",
        "INSERT INTO p2 VALUES (1, 0), (2, 0) ON DUPLICATE KEY UPDATE id = id + 10",
    ] {
        killed("UPDATE c2 SET x = 1 WHERE id = 2", sql);
    }
    for sql in [
        "DELETE FROM p3",
        "UPDATE p3 SET id = id + 10",
        "REPLACE INTO p3 VALUES (1), (2)",
    ] {
        killed("UPDATE c3 SET x = 1 WHERE id = 2", sql);
    }
}

#[test]
fn kill_query_ends_a_wait_in_a_table_with_triggers() {
    for sql in [
        "UPDATE tt SET v = 3",
        "DELETE FROM tt",
        "DELETE FROM tt ORDER BY id LIMIT 2",
    ] {
        killed("UPDATE tt SET v = 9 WHERE id = 2", sql);
    }
    for sql in [
        "REPLACE INTO tt VALUES (20, 20, 2), (2, 9, 9)",
        "INSERT INTO tt VALUES (20, 20, 2), (2, 9, 9) ON DUPLICATE KEY UPDATE v = 0",
    ] {
        killed("UPDATE tt SET v = 9 WHERE id = 2", sql);
    }
    for sql in ["DELETE FROM tt", "UPDATE tt SET id = id + 10"] {
        killed("UPDATE tc SET x = 1 WHERE id = 2", sql);
    }
    for sql in ["DELETE FROM tt", "UPDATE tt SET u = u + 10"] {
        killed("UPDATE tn SET x = 1 WHERE id = 2", sql);
    }
}

fn errno(session: &mut Session, sql: &str) -> u16 {
    session.execute_one(sql).map_or_else(|e| e.errno, |_| 0)
}

/// `max_execution_time` and the hint `MAX_EXECUTION_TIME` end the wait of a `SELECT` for a row.
#[test]
fn max_execution_time_ends_the_wait_of_a_select_for_a_row() {
    let serializable = Some("SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE");
    let limit = "SET SESSION max_execution_time = 1000";
    let long = "SET SESSION max_execution_time = 60000";
    for (before, set, sql) in [
        (None, limit, "SELECT * FROM t WHERE id = 1 FOR UPDATE"),
        (None, limit, "SELECT * FROM t WHERE id = 1 FOR SHARE"),
        (None, limit, "SELECT * FROM t ORDER BY v FOR UPDATE"),
        (
            None,
            limit,
            "SELECT * FROM t a JOIN t b ON a.id = b.id FOR UPDATE",
        ),
        (serializable, limit, "SELECT * FROM t WHERE id = 1"),
        // The hint, which counts for more than the variable. 0 leaves the variable.
        (
            None,
            long,
            "SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM t FOR UPDATE",
        ),
        (
            None,
            long,
            "(select /*+ max_execution_time(1000) */ * from t for update)",
        ),
        (
            None,
            long,
            "WITH a AS (SELECT 1) SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM t FOR UPDATE",
        ),
        (
            None,
            limit,
            "SELECT /*+ MAX_EXECUTION_TIME(0) */ * FROM t FOR UPDATE",
        ),
        (
            serializable,
            long,
            "SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM t",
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
        exec(&mut waiter, set);
        assert_eq!(errno(&mut waiter, sql), 3024, "{sql}");
        assert_eq!(sc.lock_mgr().metrics().total_lock_waits, 1, "{sql}");
    }
    // Only the hint of the statement itself counts.
    for sql in [
        "SELECT *, (SELECT /*+ MAX_EXECUTION_TIME(1) */ 1) FROM t FOR UPDATE",
        "WITH a AS (SELECT /*+ MAX_EXECUTION_TIME(1) */ 1) SELECT * FROM t FOR UPDATE",
        "SELECT * FROM t WHERE '/*+ MAX_EXECUTION_TIME(1) */' <> '' FOR UPDATE",
    ] {
        let sc = catalog();
        let mut holder = session(&sc);
        exec(&mut holder, "BEGIN");
        exec(&mut holder, "UPDATE t SET v = 9 WHERE id = 1");
        let mut waiter = session(&sc);
        exec(&mut waiter, "SET SESSION innodb_lock_wait_timeout = 1");
        assert_eq!(errno(&mut waiter, sql), 1205, "{sql}");
    }
}

/// The time is for the statement, not for each row that it waits for. Each wait here is shorter
/// than the limit, and the third row would be free after all of them.
#[test]
fn max_execution_time_is_one_limit_for_all_rows_of_a_statement() {
    let serializable = "SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE";
    let cases = [
        (None, "SELECT * FROM t FOR UPDATE"),
        (Some(serializable), "SELECT * FROM t WHERE id IN (1, 2, 3)"),
    ];
    let cases = cases.map(|(before, sql)| {
        thread::spawn(move || {
            let sc = catalog();
            exec(&mut session(&sc), "INSERT INTO t VALUES (3, 3, 3)");
            let mut holders: Vec<Session> = (1..=3)
                .map(|id| {
                    let mut holder = session(&sc);
                    exec(&mut holder, "BEGIN");
                    exec(&mut holder, &format!("UPDATE t SET v = 9 WHERE id = {id}"));
                    holder
                })
                .collect();
            let mut waiter = session(&sc);
            if let Some(before) = before {
                exec(&mut waiter, before);
                exec(&mut waiter, "BEGIN");
            }
            exec(&mut waiter, "SET SESSION innodb_lock_wait_timeout = 60");
            exec(&mut waiter, "SET SESSION max_execution_time = 3000");
            let handle = thread::spawn(move || errno(&mut waiter, sql));
            until_row_lock_wait(&sc, 1, &handle);
            for holder in &mut holders {
                thread::sleep(Duration::from_millis(1800));
                exec(holder, "ROLLBACK");
            }
            assert_eq!(handle.join().unwrap(), 3024, "{sql}");
            // The time is up while it waits for the second row, so it never asks for the third.
            assert_eq!(sc.lock_mgr().metrics().total_lock_waits, 2, "{sql}");
        })
    });
    for case in cases {
        case.join().unwrap();
    }
}

/// A wait for a table that `LOCK TABLES` has, or that DDL waits to change.
#[test]
fn max_execution_time_ends_the_wait_of_a_select_for_a_table() {
    let sc = catalog();
    let mut holder = session(&sc);
    exec(&mut holder, "CREATE VIEW seen AS SELECT * FROM t");
    exec(&mut holder, "LOCK TABLES t WRITE");
    let mut waiter = session(&sc);
    exec(&mut waiter, "SET SESSION max_execution_time = 300");
    for sql in [
        "SELECT * FROM t",
        "SELECT * FROM t WHERE id = 1",
        "SELECT * FROM seen",
        "SELECT * FROM t FOR UPDATE",
        "EXPLAIN SELECT * FROM t",
        "SELECT /*+ MAX_EXECUTION_TIME(200) */ (SELECT MAX(v) FROM t)",
    ] {
        // The second time, a `SELECT` may have a cached plan.
        assert_eq!(errno(&mut waiter, sql), 3024, "{sql}");
        assert_eq!(errno(&mut waiter, sql), 3024, "{sql}");
    }
    exec(&mut waiter, "BEGIN");
    assert_eq!(errno(&mut waiter, "SELECT * FROM t"), 3024);
    exec(&mut waiter, "ROLLBACK");
    exec(&mut holder, "UNLOCK TABLES");
    exec(&mut waiter, "SELECT * FROM t");

    // Behind DDL that waits for a transaction.
    exec(&mut holder, "BEGIN");
    exec(&mut holder, "SELECT * FROM t");
    let mut ddl = session(&sc);
    let ddl = thread::spawn(move || errno(&mut ddl, "ALTER TABLE t ADD COLUMN z INT"));
    exec(&mut waiter, "BEGIN");
    wait_until("a transaction behind the DDL", || {
        // The DDL lets others pass between two attempts.
        match errno(&mut waiter, "SELECT * FROM t") {
            3024 => true,
            error => {
                assert_eq!(error, 0);
                exec(&mut waiter, "ROLLBACK");
                exec(&mut waiter, "BEGIN");
                false
            }
        }
    });
    exec(&mut holder, "ROLLBACK");
    assert_eq!(ddl.join().unwrap(), 0);
}

/// `max_execution_time` is for `SELECT`: other statements wait on.
#[test]
fn max_execution_time_leaves_writes_and_lock_tables_alone() {
    for (holds, sql) in [
        ("UPDATE t SET v = 9 WHERE id = 1", "UPDATE t SET v = 3"),
        ("UPDATE t SET v = 9 WHERE id = 1", "DELETE FROM t"),
        (
            "INSERT INTO t VALUES (10, 10, 1)",
            "INSERT INTO t VALUES (10, 10, 1)",
        ),
        (
            "UPDATE t SET v = 9 WHERE id = 1",
            "INSERT INTO copy SELECT * FROM t WHERE id = 1",
        ),
        ("UPDATE t SET v = 9 WHERE id = 1", "LOCK TABLES t WRITE"),
    ] {
        let sc = catalog();
        let mut holder = session(&sc);
        exec(&mut holder, "BEGIN");
        exec(&mut holder, holds);
        let mut waiter = session(&sc);
        exec(&mut waiter, "SET SESSION max_execution_time = 100");
        let text = sql.to_owned();
        let handle = thread::spawn(move || errno(&mut waiter, &text));
        wait_until("a wait", || {
            assert!(!handle.is_finished(), "{sql}");
            sc.lock_mgr().metrics().active_waiters + sc.table_lock_mgr().active_waiters() > 0
        });
        // Longer than the limit.
        thread::sleep(Duration::from_millis(400));
        assert!(!handle.is_finished(), "{sql}");
        exec(&mut holder, "ROLLBACK");
        assert_eq!(handle.join().unwrap(), 0, "{sql}");
    }
}

/// Waits for tables, and for the definitions of tables, end by `lock_wait_timeout`, not by the
/// limit for rows.
#[test]
fn lock_wait_timeout_ends_the_waits_for_tables() {
    let sc = catalog();
    let mut holder = session(&sc);
    exec(&mut holder, "LOCK TABLES t WRITE");
    let mut waiter = session(&sc);
    exec(&mut waiter, "SET SESSION innodb_lock_wait_timeout = 600");
    exec(&mut waiter, "SET SESSION lock_wait_timeout = 1");
    for sql in [
        "SELECT * FROM t",
        "UPDATE t SET v = 0",
        "LOCK TABLES t READ",
        "ALTER TABLE t ADD COLUMN z INT",
    ] {
        assert_eq!(errno(&mut waiter, sql), 1205, "{sql}");
    }

    // The limit for rows does not end them.
    exec(&mut waiter, "SET SESSION innodb_lock_wait_timeout = 1");
    exec(&mut waiter, "SET SESSION lock_wait_timeout = DEFAULT");
    let handle = thread::spawn(move || errno(&mut waiter, "SELECT * FROM t"));
    wait_until("a table lock wait", || {
        sc.table_lock_mgr().active_waiters() > 0
    });
    thread::sleep(Duration::from_millis(1300));
    assert!(!handle.is_finished());
    exec(&mut holder, "UNLOCK TABLES");
    assert_eq!(handle.join().unwrap(), 0);
}
