//! A `TIMESTAMP` is stored in UTC, and so is every key made of it, whatever the time zone of the
//! session that writes, reads or locks. The expectations are what MySQL 8.4 does.

mod dml_support;

use dml_support::{TempDir, check, run_script, session};
use rustsql::admin::{export_logical_sql_from_dir, import_logical_sql};
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

/// Sessions with a time zone need a data directory.
fn check_stored(tag: &str, script: &str) {
    let dir = TempDir::new(tag);
    run_script(&SharedCatalog::open(&dir.0).unwrap(), script);
}

const PRIMARY: &str = "
    0: SET time_zone = '+00:00'
    0: CREATE TABLE t (id TIMESTAMP(6) PRIMARY KEY, a INT, n INT, KEY ka (a))
    0: CREATE TABLE c (id INT PRIMARY KEY, p TIMESTAMP(6) NULL, FOREIGN KEY (p) REFERENCES t (id) ON DELETE CASCADE ON UPDATE CASCADE)
    0: INSERT INTO t VALUES ('2024-01-01 00:00:00', 1, 1), ('2024-01-02 00:00:00.5', 2, 2)
    0: INSERT INTO c VALUES (1, '2024-01-01 00:00:00'), (2, '2024-01-02 00:00:00.5')
    A: SET time_zone = '+05:30'
    A: UPDATE t SET n = n + 10 -> 2
    0: SELECT * FROM t FORCE INDEX (ka) WHERE a = 1 -> 2024-01-01 00:00:00,1,11
    0: SELECT * FROM t WHERE id = '2024-01-01' -> 2024-01-01 00:00:00,1,11
    0: SELECT COUNT(*) FROM t -> 2
    A: SELECT id FROM t ORDER BY id -> 2024-01-01 05:30:00; 2024-01-02 05:30:00.500000
    A: INSERT INTO t VALUES ('2024-01-01 05:30:00', 3, 3) -> 1062 Duplicate entry '2024-01-01 05:30:00.000000' for key 't.PRIMARY'
    A: INSERT INTO t VALUES ('2024-01-01 05:30:00', 3, 3) ON DUPLICATE KEY UPDATE n = n + 100 -> 2
    A: REPLACE INTO t VALUES ('2024-01-02 05:30:00.5', 2, 40) -> 2
    A: SELECT * FROM c ORDER BY id -> 1,2024-01-01 05:30:00
    A: SELECT n FROM t WHERE id = '2024-01-01 05:30:00' -> 111
    A: SELECT n FROM t WHERE id IN ('2024-01-01 05:30:00', '2024-01-02 05:30:00.5') ORDER BY id -> 111; 40
    A: SELECT n FROM t WHERE id > '2024-01-01 05:30:00' -> 40
    A: SELECT n FROM t WHERE id <= '2024-01-01 05:30:00' -> 111
    A: SELECT n FROM t WHERE id BETWEEN '2024-01-01 05:30:00' AND '2024-01-01 06:00:00' -> 111
    A: SELECT MIN(id), MAX(id) FROM t -> 2024-01-01 05:30:00,2024-01-02 05:30:00.500000
    A: SELECT t.n FROM c JOIN t ON t.id = c.p -> 111
    A: INSERT INTO c VALUES (3, '2024-01-01 05:30:00') -> 1
    A: UPDATE t SET id = '2024-05-01 05:30:00' WHERE id = '2024-01-01 05:30:00' -> 1
    0: SELECT * FROM c ORDER BY id -> 1,2024-05-01 00:00:00; 3,2024-05-01 00:00:00
    0: DELETE FROM t WHERE id = '2024-05-01' -> 1
    A: SELECT COUNT(*) FROM c -> 0
    A: SELECT id, n FROM t -> 2024-01-02 05:30:00.500000,40
    A: CHECK TABLE t -> app.t,check,status,OK
";

#[test]
fn a_primary_key_is_the_same_in_every_time_zone() {
    check_stored("ts_primary", PRIMARY);
}

/// A transaction keeps the rows that it changed, whatever zone it goes on in.
#[test]
fn rows_of_an_open_transaction_keep_their_keys() {
    check_stored(
        "ts_open",
        "
        0: SET time_zone = '+00:00'
        0: CREATE TABLE u (id TIMESTAMP PRIMARY KEY, a INT, n INT, KEY ka (a))
        A: SET time_zone = '+05:30'
        A: INSERT INTO u VALUES ('2024-01-01', 1, 1) -> 1
        A: BEGIN
        A: UPDATE u SET n = n + 10 -> 1
        A: SELECT * FROM u FORCE INDEX (ka) WHERE a = 1 -> 2024-01-01 00:00:00,1,11
        A: INSERT INTO u VALUES ('2025-01-01 05:30:00', 2, 2) -> 1
        A: SET time_zone = '-01:00'
        A: SELECT * FROM u ORDER BY id -> 2023-12-31 17:30:00,1,11; 2024-12-31 23:00:00,2,2
        A: SELECT n FROM u WHERE id = '2024-12-31 23:00:00' -> 2
        A: INSERT INTO u VALUES ('2024-12-31 23:00:00', 3, 3) -> 1062 Duplicate entry '2024-12-31 23:00:00' for key 'u.PRIMARY'
        A: UPDATE u SET n = n + 1 WHERE id = '2024-12-31 23:00:00' -> 1
        A: DELETE FROM u WHERE id = '2023-12-31 17:30:00' -> 1
        A: INSERT INTO u VALUES ('2023-12-31 17:30:00', 4, 4) -> 1
        A: SET time_zone = '+09:00'
        A: COMMIT
        0: SELECT * FROM u -> 2023-12-31 18:30:00,4,4; 2025-01-01 00:00:00,2,3
        0: CHECK TABLE u -> app.u,check,status,OK
        ",
    );
}

/// Sessions of different zones lock the same row.
#[test]
fn sessions_of_different_zones_lock_the_same_rows() {
    check_stored(
        "ts_locks",
        "
        0: SET time_zone = '+00:00'
        0: CREATE TABLE t (id TIMESTAMP PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES ('2024-01-01', 1), ('2024-01-02', 2)
        A: SET time_zone = '+05:00'
        B: SET time_zone = '-05:00'
        A: BEGIN
        A: SELECT v FROM t WHERE id = '2024-01-01 05:00:00' FOR UPDATE -> 1
        B? UPDATE t SET v = 20 WHERE id = '2024-01-01 19:00:00' -> 1
        B? UPDATE t SET v = 10 WHERE id = '2023-12-31 19:00:00' -> waits
        A: UPDATE t SET v = v + 100 WHERE id = '2024-01-01 05:00:00' -> 1
        A: COMMIT
        B. -> 1
        0: SELECT v FROM t ORDER BY id -> 10; 20
        A: BEGIN
        A: INSERT INTO t VALUES ('2024-01-03 05:00:00', 3) -> 1
        B? INSERT INTO t VALUES ('2024-01-02 19:00:00', 4) -> waits
        A: COMMIT
        B. -> 1062 Duplicate entry '2024-01-02 19:00:00' for key 't.PRIMARY'
        ",
    );
}

/// The keys of several columns and of secondary indexes were right before, and stay so.
#[test]
fn composite_and_secondary_keys_are_the_same_in_every_time_zone() {
    check_stored(
        "ts_composite",
        "
        0: SET time_zone = '+00:00'
        0: CREATE TABLE m (a TIMESTAMP, b INT, v INT, u TIMESTAMP NULL, PRIMARY KEY (a, b), UNIQUE KEY u (u))
        0: INSERT INTO m VALUES ('2024-01-01', 1, 1, '2024-02-01')
        A: SET time_zone = '-08:00'
        A: SELECT v FROM m WHERE a = '2023-12-31 16:00:00' AND b = 1 -> 1
        A: INSERT INTO m VALUES ('2023-12-31 16:00:00', 1, 5, NULL) -> 1062 Duplicate entry '2023-12-31 16:00:00-1' for key 'm.PRIMARY'
        A: INSERT INTO m VALUES ('2023-12-31 16:00:00', 2, 5, '2024-01-31 16:00:00') -> 1062 Duplicate entry '2024-01-31 16:00:00' for key 'm.u'
        A: UPDATE m SET v = v + 1 WHERE a = '2023-12-31 16:00:00' -> 1
        A: SELECT a, v FROM m WHERE u = '2024-01-31 16:00:00' -> 2023-12-31 16:00:00,2
        A: DELETE FROM m WHERE a = '2023-12-31 16:00:00' -> 1
        0: SELECT COUNT(*) FROM m -> 0
        ",
    );
}

/// A statement that rewrites a table computes with stored values. A temporary table of the session
/// keeps the keys of its own values.
#[test]
fn a_temporary_table_keeps_its_keys_when_another_table_is_rewritten() {
    check_stored(
        "ts_temporary",
        "
        0: CREATE TABLE p (x INT)
        A: SET time_zone = '+01:00'
        A: CREATE TEMPORARY TABLE tt (id TIMESTAMP PRIMARY KEY, a INT, KEY (a))
        A: INSERT INTO tt VALUES ('2024-01-01', 1), ('2024-01-02', 2)
        A: ALTER TABLE p ADD COLUMN y INT
        A: SELECT a FROM tt WHERE id = '2024-01-01' -> 1
        A: SELECT id FROM tt FORCE INDEX (a) WHERE a = 2 -> 2024-01-02 00:00:00
        A: INSERT INTO tt VALUES ('2024-01-01', 3) -> 1062 Duplicate entry '2024-01-01 00:00:00' for key 'tt.PRIMARY'
        A: BEGIN
        A: UPDATE tt SET a = a + 10 -> 2
        A: SET time_zone = '-01:00'
        A: ALTER TABLE p ADD COLUMN z INT
        A: SELECT a FROM tt WHERE id = '2023-12-31 22:00:00' -> 11
        A: DELETE FROM tt WHERE id = '2023-12-31 22:00:00' -> 1
        A: SELECT a FROM tt FORCE INDEX (a) WHERE a > 0 -> 12
        ",
    );
}

/// In memory only UTC can be set, and the keys are the same as ever.
#[test]
fn keys_in_utc_in_memory_and_stored() {
    check(
        "ts_utc",
        "
        0: CREATE TABLE t (id TIMESTAMP PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES ('2024-01-02', 2), ('2024-01-01', 1)
        0: SELECT id FROM t WHERE id >= '2024-01-01' -> 2024-01-01 00:00:00; 2024-01-02 00:00:00
        0: SELECT v FROM t WHERE id = '2024-01-02' -> 2
        ",
    );
}

/// The keys are still the same after the catalog is opened again, and when the last commits are
/// only in the log.
#[test]
fn keys_are_the_same_after_a_restart() {
    let dir = TempDir::new("ts_restart");
    run_script(&SharedCatalog::open(&dir.0).unwrap(), PRIMARY);
    let sc = SharedCatalog::open(&dir.0).unwrap();
    run_script(
        &sc,
        "
        A: SET time_zone = '-03:00'
        A: SELECT n FROM t WHERE id = '2024-01-01 21:00:00.5' -> 40
        A: INSERT INTO t VALUES ('2024-01-01 21:00:00.5', 0, 0) -> 1062 Duplicate entry '2024-01-01 21:00:00.500000' for key 't.PRIMARY'
        A: CHECK TABLE t -> app.t,check,status,OK
        ",
    );
}

fn column(s: &mut Session, sql: &str) -> Vec<String> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => rows.iter().map(|row| row[0].to_string()).collect(),
        _ => Vec::new(),
    }
}

/// Another thread can apply the commit of a session while it has the catalog locked. The values
/// are those of the session that wrote them.
#[test]
fn commits_applied_by_another_thread_keep_their_time_zone() {
    const ROWS: i64 = 300;
    let dir = TempDir::new("ts_threads");
    let sc = SharedCatalog::open(&dir.0).unwrap();
    column(
        &mut session(&sc),
        "CREATE TABLE w (id INT PRIMARY KEY, ts TIMESTAMP, KEY (ts))",
    );
    let zones = ["+00:00", "+05:00", "-08:00", "+09:30"];
    std::thread::scope(|scope| {
        for (z, zone) in zones.iter().enumerate() {
            let sc = sc.clone();
            scope.spawn(move || {
                let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
                column(&mut s, "USE app");
                column(&mut s, &format!("SET time_zone = '{zone}'"));
                for i in 0..ROWS {
                    let id = i * 10 + z as i64;
                    let sql =
                        format!("INSERT INTO w VALUES ({id}, FROM_UNIXTIME(1700000000 + {id}))");
                    column(&mut s, &sql);
                }
            });
        }
    });
    let mut s = session(&sc);
    let wrong = "SELECT COUNT(*) FROM w WHERE UNIX_TIMESTAMP(ts) <> 1700000000 + id";
    assert_eq!(column(&mut s, wrong), ["0"]);
}

/// A dump has the values in UTC, and says so to the session that reads it.
#[test]
fn a_dump_keeps_its_times_in_a_session_of_another_zone() {
    let source = TempDir::new("ts_dump");
    let sc = SharedCatalog::open(&source.0).unwrap();
    run_script(
        &sc,
        "
        A: SET time_zone = '+05:30'
        A: CREATE TABLE t (id TIMESTAMP PRIMARY KEY, a INT, b TIMESTAMP DEFAULT '2024-02-02 00:00:00', KEY (b))
        A: INSERT INTO t (id, a) VALUES ('2024-01-01 05:30:00', 1), ('2024-01-02 05:30:00', 2) -> 2
        ",
    );
    drop(sc);
    let dump = export_logical_sql_from_dir(&source.0).unwrap();

    let target = TempDir::new("ts_import");
    let mut s = Session::open(&target.0).unwrap();
    s.execute_one("SET time_zone = '-07:00'").unwrap();
    import_logical_sql(&mut s, &dump).unwrap();
    s.execute_one("USE app").unwrap();
    assert_eq!(column(&mut s, "SELECT @@time_zone"), ["-07:00"]);
    s.execute_one("SET time_zone = '+00:00'").unwrap();
    for (sql, expected) in [
        (
            "SELECT id FROM t",
            ["2024-01-01 00:00:00", "2024-01-02 00:00:00"],
        ),
        (
            "SELECT b FROM t",
            ["2024-02-01 18:30:00", "2024-02-01 18:30:00"],
        ),
    ] {
        assert_eq!(column(&mut s, sql), expected, "{sql}\n{dump}");
    }
    s.execute_one("INSERT INTO t (id, a) VALUES ('2024-01-03 00:00:00', 3)")
        .unwrap();
    assert_eq!(
        column(&mut s, "SELECT b FROM t WHERE a = 3"),
        ["2024-02-01 18:30:00"]
    );
}
