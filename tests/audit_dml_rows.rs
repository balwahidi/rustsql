//! Audit regressions for what `INSERT`, `REPLACE`, `UPDATE` and `DELETE` do to the rows, and the
//! errors they give. The expectations were read from MySQL 8.4.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_dml_rows_{}_{seq}",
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

/// Rows as `a,b;c,d`, a change as `affected`, an error as `errno message`; then any warnings.
fn run(s: &mut Session, sql: &str) -> String {
    let result = match s.execute_one(sql) {
        Err(e) => return format!("{} {}", e.errno, e.message),
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| row.iter().map(ToString::to_string).collect::<Vec<_>>())
            .map(|row| row.join(","))
            .collect::<Vec<_>>()
            .join(";"),
        Ok(QueryOutput::Exec { affected_rows, .. }) => affected_rows.to_string(),
    };
    let warnings = s.last_warnings().iter();
    warnings.fold(result, |all, w| format!("{all} | {} {}", w.code, w.message))
}

/// Runs the script on every kind of catalog: of one session or shared, in memory or stored. A
/// shared one is used with autocommit and in transactions.
#[track_caller]
fn check(script: &[(&str, &str)]) {
    let own = TempDir::new();
    let shared = TempDir::new();
    let (memory, stored) = (
        SharedCatalog::new(),
        SharedCatalog::open(&shared.0).unwrap(),
    );
    let on =
        |sc: &SharedCatalog| Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    for (kind, begin, mut session) in [
        ("own in memory", false, Session::new()),
        ("own stored", false, Session::open(&own.0).unwrap()),
        ("shared in memory", false, on(&memory)),
        ("shared stored", false, on(&stored)),
        ("shared in memory", true, on(&memory)),
        ("shared stored", true, on(&stored)),
    ] {
        run(
            &mut session,
            &format!("CREATE DATABASE db{}", u8::from(begin)),
        );
        run(&mut session, &format!("USE db{}", u8::from(begin)));
        for (sql, expected) in script {
            if begin {
                run(&mut session, "BEGIN");
            }
            let found = run(&mut session, sql);
            assert_eq!(found, *expected, "{kind}, transaction: {begin}: {sql}");
            if begin {
                run(&mut session, "COMMIT");
            }
        }
    }
}

#[test]
fn a_duplicate_is_shown_by_its_value() {
    let long = "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'";
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a VARCHAR(20), b VARBINARY(100), c DECIMAL(8,2), \
             d DATETIME(2), f BIT(10), g TIME(1), UNIQUE KEY ka (a(3)), UNIQUE KEY kb (b), \
             UNIQUE KEY kc ((c + 1)), UNIQUE KEY kd (d), UNIQUE KEY kf (f), UNIQUE KEY kg (g), \
             UNIQUE KEY kl ((LOWER(a)), c))",
            "0",
        ),
        (
            "INSERT INTO t VALUES \
             (1, 'Abcd', X'001f20417e7fff', 1.5, '2024-01-02 03:04:05.67', 5, '10:11:12.3')",
            "1",
        ),
        (
            "INSERT INTO t (id, a) VALUES (2, 'AbcD')",
            "1062 Duplicate entry 'Abc' for key 't.ka'",
        ),
        (
            "INSERT INTO t (id, b) VALUES (2, X'001f20417e7fff')",
            "1062 Duplicate entry '\\x00\\x1F A~\\x7F\\xFF' for key 't.kb'",
        ),
        (
            "INSERT INTO t (id, c) VALUES (2, 1.5)",
            "1062 Duplicate entry '2.50' for key 't.kc'",
        ),
        (
            "INSERT INTO t (id, d) VALUES (2, '2024-01-02 03:04:05.67')",
            "1062 Duplicate entry '2024-01-02 03:04:05.67' for key 't.kd'",
        ),
        (
            "INSERT INTO t (id, f) VALUES (2, 5)",
            "1062 Duplicate entry '\\x00\\x05' for key 't.kf'",
        ),
        (
            "INSERT INTO t (id, g) VALUES (2, '10:11:12.3')",
            "1062 Duplicate entry '10:11:12.3' for key 't.kg'",
        ),
        ("CREATE TABLE l (a VARCHAR(300) PRIMARY KEY, b INT)", "0"),
        (
            "INSERT INTO l VALUES (REPEAT('a', 100), 1), (REPEAT('ä', 100), 2)",
            "2",
        ),
        (
            "INSERT INTO l VALUES (REPEAT('a', 100), 1)",
            &format!("1062 Duplicate entry {long} for key 'l.PRIMARY'"),
        ),
        (
            "INSERT INTO l VALUES (REPEAT('ä', 100), 1)",
            &format!(
                "1062 Duplicate entry '{}' for key 'l.PRIMARY'",
                "ä".repeat(32)
            ),
        ),
    ]);
}
