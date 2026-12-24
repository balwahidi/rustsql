//! Values of different types are compared and converted as MySQL 8.4 does it.
//!
//! `tests/data/convert_matrix.txt` holds statements over one table with a column of every type and
//! the answer that MySQL 8.4.9 gave for each, asked once without indexes. Indexes must not change
//! an answer, so each statement runs with them, without them, and with the index paths turned off.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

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
            "rustsql_audit_convert_{}_{nanos}_{seq}",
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

fn session(sc: &SharedCatalog, force_full_scan: bool) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
        force_full_scan,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn database() -> (TempDir, SharedCatalog) {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    (dir, sc)
}

/// The rows of a statement as `1,0,N;2,1,N`, or `E` and the error number.
fn answer(s: &mut Session, sql: &str) -> String {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| row.iter().map(cell).collect::<Vec<_>>().join(","))
            .collect::<Vec<_>>()
            .join(";"),
        Ok(_) => "OK".to_owned(),
        Err(e) => format!("E{}", e.errno),
    }
}

fn cell(value: &Value) -> String {
    match value {
        Value::Null => "N".to_owned(),
        Value::SmallInt(n) => n.to_string(),
        Value::TinyInt(n) => n.to_string(),
        Value::Int(n) => n.to_string(),
        Value::BigInt(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Float(n) => n.to_string(),
        Value::Decimal(n) => n.to_string(),
        Value::Text(s) => s.to_string(),
        other => format!("{other:?}"),
    }
}

#[test]
fn comparisons_between_types_answer_as_mysql_does() {
    let data = include_str!("data/convert_matrix.txt").replace('\r', "");
    let (setup, queries) = data.split_once("\n\n").unwrap();
    let mut failures = Vec::new();
    for (name, indexes, force_full_scan) in [
        ("indexed", true, false),
        ("forced scan", true, true),
        ("no indexes", false, false),
    ] {
        let (_dir, sc) = database();
        let mut s = session(&sc, force_full_scan);
        for statement in setup.lines() {
            if indexes || !statement.starts_with("CREATE INDEX") {
                s.execute_one(statement)
                    .unwrap_or_else(|e| panic!("{statement}: {}", e.message));
            }
        }
        for line in queries.lines() {
            let (sql, expected) = line.split_once('\t').unwrap();
            let got = answer(&mut s, sql);
            if got != expected {
                failures.push(format!("{name}: {sql}\n  MySQL {expected}\n  here  {got}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} differences:\n{}",
        failures.len(),
        failures[..failures.len().min(20)].join("\n")
    );
}

fn check(cases: &[(&str, &str)]) {
    for force_full_scan in [false, true] {
        let (_dir, sc) = database();
        let mut s = session(&sc, force_full_scan);
        for &(sql, expected) in cases {
            assert_eq!(answer(&mut s, sql), expected, "{sql}");
        }
    }
}

#[test]
fn strings_are_numbers_where_a_number_is_needed() {
    check(&[
        (
            "SELECT '12abc' + 1 = 13, '' + 0 = 0, '1e2x' + 0 = 100",
            "1,1,1",
        ),
        ("SELECT 'abc' OR 1, NOT 'abc', -'5' = -5", "1,1,1"),
        ("CREATE TABLE t (s VARCHAR(10))", "OK"),
        ("INSERT INTO t VALUES ('3x'), ('4'), ('y')", "OK"),
        ("SELECT SUM(s) = 7 FROM t", "1"),
        ("SELECT s FROM t WHERE s", "3x;4"),
    ]);
}

#[test]
fn a_statement_that_writes_fails_on_a_string_read_in_part() {
    check(&[
        (
            "CREATE TABLE t (i INT PRIMARY KEY, d DATE, KEY kd (d))",
            "OK",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-03-15'), (9, '2024-01-01')",
            "OK",
        ),
        ("SELECT i FROM t WHERE i = '9x'", "9"),
        ("DELETE FROM t WHERE i = '9x'", "E1292"),
        ("UPDATE t SET i = i + 1 WHERE i = '9x'", "E1292"),
        ("UPDATE t SET i = '2' + '1x'", "E1292"),
        ("SELECT i FROM t ORDER BY i", "1;9"),
        ("DELETE FROM t WHERE i = '9'", "OK"),
        ("SELECT i FROM t", "1"),
    ]);
}

#[test]
fn keys_are_found_with_constants_of_other_types() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(10), KEY ks (s))",
            "OK",
        ),
        (
            "INSERT INTO t VALUES (1, '1'), (2, '01'), (3, '1.0'), (4, ' 1'), (5, 'a')",
            "OK",
        ),
        ("SELECT id FROM t WHERE id = '2'", "2"),
        ("SELECT id FROM t WHERE id = '2abc'", "2"),
        ("SELECT id FROM t WHERE id = '2.5'", ""),
        ("SELECT id FROM t WHERE id > '2.5' ORDER BY id", "3;4;5"),
        ("SELECT id FROM t WHERE id <= '2.5' ORDER BY id", "1;2"),
        ("SELECT id FROM t WHERE s = 1 ORDER BY id", "1;2;3;4"),
        ("SELECT id FROM t WHERE s IN (1, 7) ORDER BY id", "1;2;3;4"),
        (
            "SELECT id FROM t WHERE s BETWEEN '0' AND 1 AND id < 5 ORDER BY id",
            "1;2;3;4",
        ),
    ]);
}

#[test]
fn a_string_with_a_date_keeps_it_and_a_column_may_be_named_by_a_string() {
    check(&[
        (
            "SELECT ADDTIME('2024-03-15 13:45:30', '1:00:00') = '2024-03-15 14:45:30'",
            "1",
        ),
        ("SELECT 5 AS 'quoted alias'", "5"),
    ]);
}

#[test]
fn dates_and_times_are_stored_from_the_formats_mysql_reads() {
    check(&[
        ("CREATE TABLE t (i INT, d DATE, dt DATETIME, tm TIME)", "OK"),
        (
            "INSERT INTO t VALUES (1, '24/03/15', '2024-1-2 3:4:5', 101112), \
             (2, '2024.03.15', 20240315101112, '10:00')",
            "OK",
        ),
        ("SELECT i FROM t WHERE d = '2024-03-15' ORDER BY i", "1;2"),
        ("SELECT i FROM t WHERE dt = '2024-01-02 03:04:05'", "1"),
        ("SELECT i FROM t WHERE dt = '2024-03-15 10:11:12'", "2"),
        ("SELECT i FROM t WHERE tm = '10:11:12'", "1"),
        (
            "INSERT INTO t (dt) VALUES ('2024-03-15T10:11:12.999Z')",
            "E1292",
        ),
        ("SELECT i FROM t WHERE d = 'abc'", "E1525"),
    ]);
}

#[test]
fn a_string_column_joins_a_number_column_by_value() {
    check(&[
        ("CREATE TABLE a (id INT)", "OK"),
        ("CREATE TABLE b (s VARCHAR(10))", "OK"),
        ("INSERT INTO a VALUES (1), (2), (3), (NULL)", "OK"),
        (
            "INSERT INTO b VALUES ('1'), ('01'), ('1.0'), (' 2'), ('2.5'), ('x'), (NULL)",
            "OK",
        ),
        ("SELECT COUNT(*) FROM a JOIN b ON a.id = b.s", "4"),
        ("SELECT COUNT(*) FROM b, a WHERE a.id = b.s", "4"),
        (
            "SELECT a.id, COUNT(b.s) FROM a LEFT JOIN b ON b.s = a.id GROUP BY a.id ORDER BY a.id",
            "N,0;1,3;2,1;3,0",
        ),
    ]);
}

#[test]
fn a_parameter_next_to_a_date_that_is_no_date_matches_nothing() {
    let (_dir, sc) = database();
    let mut s = session(&sc, false);
    answer(&mut s, "CREATE TABLE t (i INT, d DATE, KEY kd (d))");
    answer(&mut s, "INSERT INTO t VALUES (1, '2024-03-15')");
    for value in [Value::Text("abc".to_owned()), Value::Int(1)] {
        for sql in ["SELECT i FROM t WHERE d = ?", "SELECT i FROM t WHERE d > ?"] {
            let got = s.execute_with_params(sql, std::slice::from_ref(&value));
            assert!(
                matches!(&got, Ok(QueryOutput::Rows { rows, .. }) if rows.is_empty()),
                "{sql} {value:?}: {got:?}"
            );
        }
    }
}

#[test]
fn a_recursive_column_is_as_wide_as_its_anchor_string_and_any_width_for_a_parameter() {
    let (_dir, sc) = database();
    let mut s = session(&sc, false);
    let sql = |anchor: &str| {
        format!(
            "WITH RECURSIVE r(s, n) AS (SELECT {anchor}, 0 UNION ALL \
             SELECT CONCAT(s, 'a'), n + 1 FROM r WHERE n < 1) SELECT n FROM r ORDER BY n"
        )
    };
    assert_eq!(answer(&mut s, &sql("''")), "E1406");
    let got = s.execute_with_params(&sql("?"), &[Value::Text(String::new())]);
    assert!(
        matches!(&got, Ok(QueryOutput::Rows { rows, .. }) if rows.len() == 2),
        "{got:?}"
    );
}
