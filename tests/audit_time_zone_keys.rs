//! `TIMESTAMP` columns read over the wire, and index keys that depend on session settings. The keys
//! are the same whichever session writes, changes or deletes the row. (MySQL 8.4 corrupts the index
//! in these cases; the expected rows are those it returns without the index.)

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::session::WireQueryOutput;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let name = format!("rustsql_tz_keys_{}_{seq}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn session(catalog: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), catalog.clone())
}

fn run(s: &mut Session, statements: &[&str]) {
    for sql in statements {
        s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

fn joined(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        .map(|row| {
            row.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => joined(&rows),
        other => panic!("{sql}: {other:?}"),
    }
}

/// The rows as the server sends them.
fn wire_rows(s: &mut Session, sql: &str) -> Vec<String> {
    let batch = match s
        .execute_one_wire(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
    {
        WireQueryOutput::Rows { rows, .. } => return joined(&rows),
        WireQueryOutput::WireTextRows { batch, .. } => batch,
        other => panic!("{sql}: {other:?}"),
    };
    let row = |&(start, len): &(usize, usize)| {
        let mut bytes = &batch.arena[start..start + len];
        let mut values = Vec::new();
        while let Some((&size, rest)) = bytes.split_first() {
            assert!(size < 251, "a short value that is not NULL");
            let (value, rest) = rest.split_at(usize::from(size));
            values.push(String::from_utf8(value.to_vec()).unwrap());
            bytes = rest;
        }
        values.join("|")
    };
    batch.rows.iter().map(row).collect()
}

#[test]
fn the_wire_path_reads_timestamps_in_the_session_time_zone() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&catalog);
    run(
        &mut s,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, ts TIMESTAMP, n INT, KEY (n))",
            "SET time_zone = '+00:00'",
            "INSERT INTO t VALUES (1, '2024-01-01 05:00:00', 7)",
            "SET time_zone = '-08:00'",
        ],
    );
    for (sql, expected) in [
        ("SELECT * FROM t", "1|2023-12-31 21:00:00|7"),
        ("SELECT * FROM t WHERE id = 1", "1|2023-12-31 21:00:00|7"),
        ("SELECT ts FROM t WHERE n = 7", "2023-12-31 21:00:00"),
        ("SELECT ts FROM t ORDER BY n", "2023-12-31 21:00:00"),
        ("SELECT id FROM t WHERE ts = '2023-12-31 21:00:00'", "1"),
    ] {
        assert_eq!(wire_rows(&mut s, sql), [expected], "{sql}");
        assert_eq!(rows(&mut s, sql), [expected], "{sql}");
    }
}

const TABLES: [&str; 2] = [
    "CREATE TABLE v (id INT PRIMARY KEY, ts TIMESTAMP, h INT AS (HOUR(ts)) VIRTUAL, KEY k (h))",
    "CREATE TABLE f (id INT PRIMARY KEY, ts TIMESTAMP, KEY k ((HOUR(ts))))",
];

#[test]
fn sessions_in_different_time_zones_share_an_index() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let (mut utc, mut west) = (session(&catalog), session(&catalog));
    run(&mut utc, &["SET time_zone = '+00:00'"]);
    run(&mut west, &["SET time_zone = '-08:00'"]);
    run(&mut utc, &TABLES);
    for (table, key) in [("v", "h"), ("f", "HOUR(ts)")] {
        let q = |sql: &str| sql.replace("{t}", table).replace("{k}", key);
        run(
            &mut utc,
            &[
                &q("INSERT INTO {t} (id, ts) VALUES (1, '2024-01-01 05:00:00')"),
                &q("INSERT INTO {t} (id, ts) VALUES (2, '2024-01-01 06:00:00')"),
            ],
        );
        run(
            &mut west,
            &[&q(
                "INSERT INTO {t} (id, ts) VALUES (3, '2024-01-01 05:00:00')",
            )],
        );
        // Each session finds a row by the hour that it sees, with the index and without.
        for hint in ["", "FORCE INDEX (k)", "IGNORE INDEX (k)"] {
            let find = |hour: u8| {
                q(&format!(
                    "SELECT id FROM {{t}} {hint} WHERE {{k}} = {hour} ORDER BY id"
                ))
            };
            assert_eq!(rows(&mut utc, &find(5)), ["1"], "{hint}");
            assert_eq!(rows(&mut utc, &find(13)), ["3"], "{hint}");
            assert_eq!(rows(&mut utc, &find(21)), [""; 0], "{hint}");
            assert_eq!(rows(&mut west, &find(21)), ["1"], "{hint}");
            assert_eq!(rows(&mut west, &find(5)), ["3"], "{hint}");
        }
        assert_eq!(
            rows(&mut west, &q("SELECT {k} FROM {t} ORDER BY {k}")),
            ["5", "21", "22"]
        );
        // The other session changes and removes the rows, in and outside a transaction.
        run(
            &mut west,
            &[
                &q("UPDATE {t} SET ts = '2024-01-01 07:00:00' WHERE id = 1"),
                "BEGIN",
                &q("DELETE FROM {t} WHERE {k} = 22"),
                "COMMIT",
            ],
        );
        assert_eq!(
            rows(
                &mut utc,
                &q("SELECT id, {k} FROM {t} WHERE {k} >= 0 ORDER BY id")
            ),
            ["1|15", "3|13"]
        );
        run(&mut utc, &[&q("DELETE FROM {t} WHERE id = 3")]);
        run(&mut west, &[&q("DELETE FROM {t} WHERE id = 1")]);
        assert_eq!(
            rows(&mut utc, &q("SELECT COUNT(*) FROM {t} WHERE {k} >= 0")),
            ["0"]
        );
        let check = rows(&mut utc, &q("CHECK TABLE {t}"));
        assert_eq!(check.len(), 1, "{check:?}");
        assert!(check[0].ends_with("|check|status|OK"), "{check:?}");
    }
}

/// An open snapshot reads old rows from the version store, which holds them for all sessions.
#[test]
fn old_rows_of_a_snapshot_are_computed_for_the_reader() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let (mut utc, mut west) = (session(&catalog), session(&catalog));
    run(&mut utc, &["SET time_zone = '+00:00'"]);
    run(&mut west, &["SET time_zone = '-08:00'"]);
    run(&mut utc, &TABLES);
    run(
        &mut utc,
        &["INSERT INTO v (id, ts) VALUES (1, '2024-01-01 05:00:00')"],
    );
    for (reader, writer, seen, after) in [
        (&mut utc, "west", "1|2024-01-01 05:00:00|5", "09"),
        (&mut west, "utc", "1|2024-01-01 01:00:00|1", "03"),
    ] {
        let mut other = session(&catalog);
        let zone = if writer == "west" { "-08:00" } else { "+00:00" };
        run(&mut other, &[&format!("SET time_zone = '{zone}'")]);
        run(reader, &["START TRANSACTION WITH CONSISTENT SNAPSHOT"]);
        assert_eq!(rows(reader, "SELECT * FROM v"), [seen]);
        let hour = if writer == "west" { "01" } else { after };
        run(
            &mut other,
            &[&format!(
                "UPDATE v SET ts = '2024-01-01 {hour}:00:00' WHERE id = 1"
            )],
        );
        for sql in [
            "SELECT * FROM v",
            "SELECT * FROM v WHERE id = 1",
            "SELECT * FROM v WHERE h < 24",
        ] {
            assert_eq!(rows(reader, sql), [seen], "{writer}: {sql}");
        }
        run(reader, &["COMMIT"]);
    }
}

/// `/` and `WEEK()` depend on session variables too.
#[test]
fn keys_do_not_depend_on_division_digits_or_the_week_format() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let (mut a, mut b) = (session(&catalog), session(&catalog));
    run(
        &mut a,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, n INT, d DATE, \
             w INT AS (WEEK(d)) VIRTUAL, q DECIMAL(20,10) AS (n / 3) VIRTUAL, KEY (w), KEY (q))",
            "INSERT INTO t (id, n, d) VALUES (1, 1, '2024-01-01'), (2, 2, '2024-12-30')",
        ],
    );
    run(
        &mut b,
        &[
            "SET default_week_format = 3, div_precision_increment = 9",
            "INSERT INTO t (id, n, d) VALUES (3, 1, '2024-01-01')",
        ],
    );
    assert_eq!(
        rows(&mut a, "SELECT id, w FROM t WHERE w < 10"),
        ["1|0", "3|0"]
    );
    // `WEEK(d)` keeps the mode that `default_week_format` had when the table was created.
    assert_eq!(
        rows(&mut b, "SELECT id, w FROM t WHERE w < 10 ORDER BY id"),
        ["1|0", "3|0"]
    );
    run(&mut b, &["DELETE FROM t WHERE id IN (1, 2)"]);
    run(&mut a, &["DELETE FROM t WHERE id = 3"]);
    assert_eq!(rows(&mut a, "SELECT COUNT(*) FROM t WHERE w >= 0"), ["0"]);
    let check = rows(&mut a, "CHECK TABLE t");
    assert!(check[0].ends_with("|check|status|OK"), "{check:?}");
}

/// `EXTRACT(WEEK FROM d)` has no mode to keep, so a virtual column gives what the session's
/// `default_week_format` says, and a stored one what the session of the write said.
#[test]
fn a_virtual_week_follows_the_session() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&catalog);
    run(
        &mut s,
        &[
            "SET default_week_format = 3",
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, w INT AS (WEEK(d)) STORED, \
             e INT AS (EXTRACT(WEEK FROM d)) STORED, v INT AS (EXTRACT(WEEK FROM d)))",
            "INSERT INTO t (id, d) VALUES (1, '2024-12-30'), (2, '2021-01-03')",
        ],
    );
    let select = "SELECT id, w, e, v FROM t ORDER BY id";
    assert_eq!(rows(&mut s, select), ["1|1|1|1", "2|53|53|53"]);
    run(&mut s, &["SET default_week_format = 0"]);
    assert_eq!(rows(&mut s, select), ["1|1|1|52", "2|53|53|1"]);
    run(&mut s, &["SET default_week_format = 1"]);
    assert_eq!(rows(&mut s, select), ["1|1|1|53", "2|53|53|0"]);
}

/// Changes that a transaction has not committed yet are values of the session, and stay the same
/// points in time when its time zone changes. They were stored as if they were in the new one.
#[test]
fn uncommitted_changes_follow_the_time_zone() {
    const BY_TS: &str = "SELECT id, ts FROM t WHERE ts > '2024-01-01 00:00:00' ORDER BY ts, id";
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let s = &mut session(&catalog);
    let is_sound = |s: &mut Session| {
        let check = rows(s, "CHECK TABLE t");
        assert!(check[0].ends_with("|check|status|OK"), "{check:?}");
        assert_eq!(
            rows(s, "SELECT COUNT(*) FROM t WHERE ts > '2024-01-01'"),
            ["3"]
        );
    };
    run(
        s,
        &[
            "SET time_zone = '+00:00'",
            "CREATE TABLE t (id INT PRIMARY KEY, ts TIMESTAMP NULL, v INT, \
             h INT AS (HOUR(ts)) VIRTUAL, KEY (ts), KEY (v))",
            "INSERT INTO t (id, ts, v) VALUES (1, '2024-01-01 10:00:00', 1), \
             (2, '2024-01-01 11:00:00', 2)",
            "BEGIN",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR, v = v + 10",
            "INSERT INTO t (id, ts, v) VALUES (3, '2024-01-01 13:00:00', 13)",
            "SET time_zone = '+05:00'",
        ],
    );
    let moved = [
        "1|2024-01-01 16:00:00",
        "2|2024-01-01 17:00:00",
        "3|2024-01-01 18:00:00",
    ];
    assert_eq!(rows(s, BY_TS), moved);
    assert_eq!(rows(s, "SELECT h FROM t ORDER BY id"), ["16", "17", "18"]);
    run(s, &["COMMIT"]);
    assert_eq!(rows(s, BY_TS), moved);
    is_sound(s);

    // Back to a savepoint of the time zone before, and one more change of the same rows.
    run(
        s,
        &[
            "BEGIN",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR WHERE id < 3",
            "SAVEPOINT a",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR WHERE id > 1",
            "SET time_zone = '+00:00'",
            "ROLLBACK TO a",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR, v = 0 WHERE id = 2",
            "COMMIT",
        ],
    );
    let moved = [
        "1|2024-01-01 12:00:00",
        "3|2024-01-01 13:00:00",
        "2|2024-01-01 14:00:00",
    ];
    assert_eq!(rows(s, BY_TS), moved);
    is_sound(s);

    // Ended by a statement that keeps stored values as they are, and by `SET` itself.
    run(
        s,
        &[
            "BEGIN",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR WHERE id = 1",
            "SET time_zone = '+05:00'",
            "ALTER TABLE t ADD COLUMN n INT",
            "SET autocommit = 0",
            "UPDATE t SET ts = ts + INTERVAL 1 HOUR WHERE id = 3",
            "SET time_zone = '+00:00', autocommit = 1",
        ],
    );
    let moved = [
        "1|2024-01-01 13:00:00",
        "2|2024-01-01 14:00:00",
        "3|2024-01-01 14:00:00",
    ];
    assert_eq!(rows(s, BY_TS), moved);
    is_sound(s);
}

/// The same for virtual columns that depend on other settings.
#[test]
fn uncommitted_changes_follow_the_settings_of_virtual_columns() {
    let dir = TempDir::new();
    let catalog = SharedCatalog::open(&dir.0).unwrap();
    let s = &mut session(&catalog);
    run(
        s,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, w INT AS (WEEK(d)) VIRTUAL, KEY (w))",
            "BEGIN",
            "SET default_week_format = 3",
            "INSERT INTO t (id, d) VALUES (1, '2024-01-01'), (2, '2024-12-30')",
            "SET default_week_format = 0",
        ],
    );
    assert_eq!(rows(s, "SELECT id, w FROM t ORDER BY id"), ["1|0", "2|52"]);
    run(s, &["COMMIT"]);
    assert_eq!(rows(s, "SELECT id FROM t WHERE w = 52"), ["2"]);
    let check = rows(s, "CHECK TABLE t");
    assert!(check[0].ends_with("|check|status|OK"), "{check:?}");
    run(s, &["DELETE FROM t"]);
    assert_eq!(rows(s, "SELECT COUNT(*) FROM t WHERE w >= 0"), ["0"]);
}
