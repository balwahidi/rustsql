//! Writes of many rows do less work for a row that stays as it is, and keep what they change in
//! blocks. These are the cases that such a shortcut can get wrong. The expected values were read
//! from MySQL 8.4.10.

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
            "rustsql_audit_dml_bulk_{}_{seq}",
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

/// Runs `test` on a catalog in memory and on one in a data directory.
fn on_both(test: impl Fn(&SharedCatalog)) {
    let memory = SharedCatalog::default();
    let dir = TempDir::new();
    let stored = SharedCatalog::open(&dir.0).unwrap();
    for sc in [memory, stored] {
        run(&mut session(&sc), "CREATE DATABASE IF NOT EXISTS app");
        test(&sc);
    }
}

/// Rows as `a,b;c,d`, a change as `affected rows/info`, an error as `E<errno>`.
fn run(s: &mut Session, sql: &str) -> String {
    match s.execute_one(sql) {
        Err(e) => format!("E{}", e.errno),
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join(";"),
        Ok(QueryOutput::Exec { affected_rows, .. }) => {
            format!("{affected_rows}/{}", s.last_info().unwrap_or(""))
        }
    }
}

#[track_caller]
fn check(s: &mut Session, script: &[(&str, &str)]) {
    for (sql, expected) in script {
        assert_eq!(run(s, sql), *expected, "{sql}");
    }
}

fn warnings(s: &Session) -> Vec<u16> {
    s.last_warnings().iter().map(|w| w.code).collect()
}

#[test]
fn a_set_that_changes_nothing_stamps_nothing() {
    on_both(|sc| {
        let mut s = session(sc);
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id INT PRIMARY KEY, a INT, s VARCHAR(8), d DECIMAL(10,2), \
                     f DOUBLE, e ENUM('x','y'), \
                     ts TIMESTAMP(6) NULL ON UPDATE CURRENT_TIMESTAMP(6), KEY (a), UNIQUE KEY (s))",
                    "0/",
                ),
                (
                    "INSERT INTO t VALUES (1,1,'one',1.50,0e0,'x',NULL), \
                     (2,2,'two',2.25,-1.5,'y',NULL), (3,NULL,NULL,NULL,NULL,NULL,NULL)",
                    "3/Records: 3  Duplicates: 0  Warnings: 0",
                ),
                (
                    "UPDATE t SET a=a, s=s, d=d, f=f, e=e",
                    "0/Rows matched: 3  Changed: 0  Warnings: 0",
                ),
                (
                    "UPDATE t SET id=id, a=a+0, d=d+0.00, f=f*1",
                    "0/Rows matched: 3  Changed: 0  Warnings: 0",
                ),
                ("SELECT COUNT(ts) FROM t", "0"),
                (
                    "UPDATE t SET a=1 WHERE id<=2",
                    "1/Rows matched: 2  Changed: 1  Warnings: 0",
                ),
                ("SELECT id, a, ts IS NULL FROM t", "1,1,1;2,1,0;3,NULL,1"),
                // A later assignment reads what an earlier one has set, or left.
                (
                    "UPDATE t SET a=a, d=a WHERE id=1",
                    "1/Rows matched: 1  Changed: 1  Warnings: 0",
                ),
                (
                    "UPDATE t SET a=a+1, d=a WHERE id=2",
                    "1/Rows matched: 1  Changed: 1  Warnings: 0",
                ),
                (
                    "SELECT id, a, d FROM t WHERE id<=2",
                    "1,1,1.00;2,2,2.00",
                ),
                // Only some of the rows change, and only they are stamped.
                (
                    "UPDATE t SET ts=NULL",
                    "2/Rows matched: 3  Changed: 2  Warnings: 0",
                ),
                (
                    "UPDATE t SET e='x'",
                    "2/Rows matched: 3  Changed: 2  Warnings: 0",
                ),
                (
                    "SELECT id, e, ts IS NULL FROM t",
                    "1,x,1;2,x,0;3,x,0",
                ),
                (
                    "SELECT id FROM t WHERE s='two' OR a=1 ORDER BY id",
                    "1;2",
                ),
                // The key stays or moves.
                (
                    "UPDATE t SET id=id+1 ORDER BY id DESC",
                    "3/Rows matched: 3  Changed: 3  Warnings: 0",
                ),
                ("UPDATE t SET id=3 WHERE id=2", "E1062"),
                ("UPDATE t SET s='two' WHERE id=2", "E1062"),
                (
                    "SELECT id, s FROM t ORDER BY id",
                    "2,one;3,two;4,NULL",
                ),
            ],
        );
    });
}

#[test]
fn a_value_cut_to_the_one_that_is_there_warns_and_changes_nothing() {
    on_both(|sc| {
        let mut s = session(sc);
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(4), n TINYINT, \
                     ts TIMESTAMP NULL ON UPDATE CURRENT_TIMESTAMP)",
                    "0/",
                ),
                (
                    "INSERT INTO t VALUES (1,'full',127,NULL), (2,'full',127,NULL)",
                    "2/Records: 2  Duplicates: 0  Warnings: 0",
                ),
                ("UPDATE t SET s=CONCAT(s,'er')", "E1406"),
                ("UPDATE t SET n=n+1", "E1264"),
                ("SET sql_mode=''", "0/"),
                (
                    "UPDATE t SET s=CONCAT(s,'er')",
                    "0/Rows matched: 2  Changed: 0  Warnings: 2",
                ),
            ],
        );
        assert_eq!(warnings(&s), [1265, 1265]);
        check(
            &mut s,
            &[(
                "UPDATE t SET n=n+1",
                "0/Rows matched: 2  Changed: 0  Warnings: 2",
            )],
        );
        assert_eq!(warnings(&s), [1264, 1264]);
        check(&mut s, &[("SELECT COUNT(ts) FROM t", "0")]);
    });
}

#[test]
fn generated_and_virtual_columns_of_rows_that_stay() {
    on_both(|sc| {
        let mut s = session(sc);
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT AS (a*2) STORED, \
                     c INT AS (a+1) VIRTUAL, ts TIMESTAMP NULL ON UPDATE CURRENT_TIMESTAMP, \
                     KEY (c), KEY ((a+id)))",
                    "0/",
                ),
                (
                    "INSERT INTO t (id, a) VALUES (1,1), (2,2)",
                    "2/Records: 2  Duplicates: 0  Warnings: 0",
                ),
                (
                    "UPDATE t SET a=a",
                    "0/Rows matched: 2  Changed: 0  Warnings: 0",
                ),
                ("SELECT COUNT(ts) FROM t", "0"),
                (
                    "UPDATE t SET a=2",
                    "1/Rows matched: 2  Changed: 1  Warnings: 0",
                ),
                ("SELECT id, a, b, c, ts IS NULL FROM t", "1,2,4,3,0;2,2,4,3,1"),
                ("SELECT id FROM t FORCE INDEX (c) WHERE c=3", "1;2"),
                ("SELECT id FROM t WHERE a+id=3", "1"),
            ],
        );
    });
}
