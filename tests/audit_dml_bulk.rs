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

/// Runs `test` on a catalog in a data directory, the only kind that has other time zones than UTC.
fn on_stored(test: impl Fn(&SharedCatalog)) {
    let dir = TempDir::new();
    let stored = SharedCatalog::open(&dir.0).unwrap();
    run(&mut session(&stored), "CREATE DATABASE IF NOT EXISTS app");
    test(&stored);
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
                ("SELECT id, a, d FROM t WHERE id<=2", "1,1,1.00;2,2,2.00"),
                // Only some of the rows change, and only they are stamped.
                (
                    "UPDATE t SET ts=NULL",
                    "2/Rows matched: 3  Changed: 2  Warnings: 0",
                ),
                (
                    "UPDATE t SET e='x'",
                    "2/Rows matched: 3  Changed: 2  Warnings: 0",
                ),
                ("SELECT id, e, ts IS NULL FROM t", "1,x,1;2,x,0;3,x,0"),
                ("SELECT id FROM t WHERE s='two' OR a=1 ORDER BY id", "1;2"),
                // The key stays or moves.
                (
                    "UPDATE t SET id=id+1 ORDER BY id DESC",
                    "3/Rows matched: 3  Changed: 3  Warnings: 0",
                ),
                ("UPDATE t SET id=3 WHERE id=2", "E1062"),
                ("UPDATE t SET s='two' WHERE id=2", "E1062"),
                ("SELECT id, s FROM t ORDER BY id", "2,one;3,two;4,NULL"),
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
                (
                    "SELECT id, a, b, c, ts IS NULL FROM t",
                    "1,2,4,3,0;2,2,4,3,1",
                ),
                ("SELECT id FROM t FORCE INDEX (c) WHERE c=3", "1;2"),
                ("SELECT id FROM t WHERE a+id=3", "1"),
            ],
        );
    });
}

#[test]
fn savepoints_and_failed_statements_around_rows_updated_twice() {
    on_both(|sc| {
        let mut s = session(sc);
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, KEY (a), UNIQUE KEY (b))",
                    "0/",
                ),
                (
                    "INSERT INTO t VALUES (1,1,1), (2,2,2), (3,3,3)",
                    "3/Records: 3  Duplicates: 0  Warnings: 0",
                ),
                ("BEGIN", "0/"),
                // The first statement of the transaction buffers its rows together.
                (
                    "UPDATE t SET a=a+10",
                    "3/Rows matched: 3  Changed: 3  Warnings: 0",
                ),
                ("SAVEPOINT s1", "0/"),
                (
                    "UPDATE t SET a=a+100 WHERE id<=2",
                    "2/Rows matched: 2  Changed: 2  Warnings: 0",
                ),
                (
                    "INSERT INTO t VALUES (4,4,4), (5,5,5)",
                    "2/Records: 2  Duplicates: 0  Warnings: 0",
                ),
                ("SAVEPOINT s2", "0/"),
                (
                    "UPDATE t SET a=0, b=b+10",
                    "5/Rows matched: 5  Changed: 5  Warnings: 0",
                ),
                ("ROLLBACK TO s2", "0/"),
                (
                    "SELECT id, a, b FROM t ORDER BY id",
                    "1,111,1;2,112,2;3,13,3;4,4,4;5,5,5",
                ),
                // Fails at its last row, so that nothing of it stays.
                ("UPDATE t SET b=IF(id=5, 21, b+20) ORDER BY id", "E1062"),
                (
                    "SELECT id, a, b FROM t ORDER BY id",
                    "1,111,1;2,112,2;3,13,3;4,4,4;5,5,5",
                ),
                ("SELECT id FROM t WHERE a>100 ORDER BY id", "1;2"),
                ("ROLLBACK TO s1", "0/"),
                ("SELECT id, a, b FROM t ORDER BY id", "1,11,1;2,12,2;3,13,3"),
                (
                    "UPDATE t SET a=a+1",
                    "3/Rows matched: 3  Changed: 3  Warnings: 0",
                ),
                ("COMMIT", "0/"),
                ("SELECT id, a, b FROM t ORDER BY id", "1,12,1;2,13,2;3,14,3"),
                ("SELECT id FROM t WHERE a=13", "2"),
                // A first statement that fails leaves nothing to commit.
                ("BEGIN", "0/"),
                ("UPDATE t SET b=IF(id=3, 21, b+20) ORDER BY id", "E1062"),
                ("INSERT INTO t VALUES (6,6,6), (7,7,1)", "E1062"),
                (
                    "UPDATE t SET a=a+1 WHERE id=1",
                    "1/Rows matched: 1  Changed: 1  Warnings: 0",
                ),
                ("COMMIT", "0/"),
                ("SELECT id, a, b FROM t ORDER BY id", "1,13,1;2,13,2;3,14,3"),
            ],
        );
    });
}

#[test]
fn old_snapshots_read_rows_that_later_commits_changed() {
    on_both(|sc| {
        let mut writer = session(sc);
        check(
            &mut writer,
            &[
                (
                    "CREATE TABLE t (id INT PRIMARY KEY, a INT, s VARCHAR(20), KEY (a))",
                    "0/",
                ),
                (
                    "INSERT INTO t VALUES (1,1,'x'), (2,2,'y'), (3,3,'z')",
                    "3/Records: 3  Duplicates: 0  Warnings: 0",
                ),
            ],
        );
        let rows = "SELECT id, a, s FROM t ORDER BY id";
        let mut first = session(sc);
        check(&mut first, &[("BEGIN", "0/"), (rows, "1,1,x;2,2,y;3,3,z")]);
        check(
            &mut writer,
            &[(
                "UPDATE t SET a=a+10",
                "3/Rows matched: 3  Changed: 3  Warnings: 0",
            )],
        );
        let mut second = session(sc);
        check(
            &mut second,
            &[("BEGIN", "0/"), (rows, "1,11,x;2,12,y;3,13,z")],
        );
        check(
            &mut writer,
            &[
                (
                    "UPDATE t SET a=a+10, s=CONCAT(s,s) WHERE id<3",
                    "2/Rows matched: 2  Changed: 2  Warnings: 0",
                ),
                ("DELETE FROM t WHERE id=3", "1/"),
                (
                    "INSERT INTO t VALUES (4,4,'w'), (5,5,'v')",
                    "2/Records: 2  Duplicates: 0  Warnings: 0",
                ),
                (
                    "UPDATE t SET a=a+10",
                    "4/Rows matched: 4  Changed: 4  Warnings: 0",
                ),
            ],
        );
        check(
            &mut first,
            &[
                (rows, "1,1,x;2,2,y;3,3,z"),
                ("SELECT id FROM t WHERE a=2", "2"),
                ("COMMIT", "0/"),
                (rows, "1,31,xx;2,32,yy;4,14,w;5,15,v"),
            ],
        );
        check(
            &mut second,
            &[
                (rows, "1,11,x;2,12,y;3,13,z"),
                ("SELECT id FROM t WHERE a=13", "3"),
                ("COMMIT", "0/"),
                (rows, "1,31,xx;2,32,yy;4,14,w;5,15,v"),
            ],
        );
    });
}

#[test]
fn a_row_with_the_key_of_an_earlier_row_of_its_insert() {
    on_both(|sc| {
        let mut s = session(sc);
        let primary = "INSERT INTO t VALUES ('a',1), ('b',2), ('a',3)";
        let unique = "INSERT INTO t VALUES ('c',4), ('d',5), ('e',4)";
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id VARCHAR(5) PRIMARY KEY, a INT, UNIQUE KEY (a))",
                    "0/",
                ),
                (primary, "E1062"),
                (unique, "E1062"),
                ("BEGIN", "0/"),
                (primary, "E1062"),
                (unique, "E1062"),
                ("SELECT COUNT(*) FROM t", "0"),
                ("COMMIT", "0/"),
                ("CREATE TABLE u (id INT PRIMARY KEY, a INT)", "0/"),
                ("INSERT INTO u VALUES (1,1), (2,2), (1,3)", "E1062"),
                (
                    "INSERT INTO u SELECT a, a FROM u",
                    "0/Records: 0  Duplicates: 0  Warnings: 0",
                ),
                ("SELECT COUNT(*) FROM u", "0"),
            ],
        );
    });
}

#[test]
fn a_unique_key_over_a_column_that_is_not_assigned_is_checked() {
    on_both(|sc| {
        let mut s = session(sc);
        // A stored column, one that is set on update, and an expression.
        let tables = [
            (
                "g",
                "(id INT PRIMARY KEY, a INT, b INT AS (a*2) STORED, UNIQUE KEY (b))",
                "UPDATE g SET a = 2 WHERE id = 1",
            ),
            (
                "m",
                "(id INT PRIMARY KEY, a INT, ts DATETIME NULL ON UPDATE CURRENT_TIMESTAMP, \
                 UNIQUE KEY (ts))",
                "UPDATE m SET a = a + 1",
            ),
            (
                "x",
                "(id INT PRIMARY KEY, a INT, UNIQUE KEY ((a+1)))",
                "UPDATE x SET a = 2",
            ),
        ];
        for (name, columns, update) in tables {
            check(
                &mut s,
                &[
                    (&format!("CREATE TABLE {name} {columns}"), "0/"),
                    (
                        &format!("INSERT INTO {name} (id, a) VALUES (1,1), (2,2)"),
                        "2/Records: 2  Duplicates: 0  Warnings: 0",
                    ),
                    // In a transaction, where nothing but the statement checks the keys.
                    ("BEGIN", "0/"),
                    (update, "E1062"),
                    (&format!("SELECT id, a FROM {name} ORDER BY id"), "1,1;2,2"),
                    ("COMMIT", "0/"),
                    (update, "E1062"),
                    (&format!("SELECT id, a FROM {name} ORDER BY id"), "1,1;2,2"),
                ],
            );
        }
    });
}

#[test]
fn a_timestamp_in_the_primary_key_updated_from_another_time_zone() {
    on_stored(|sc| {
        let mut s = session(sc);
        check(&mut s, &[("CREATE TABLE u (a INT, n INT)", "0/")]);
        // All rows change, and all but the first.
        for (only, first) in [("", "1,11"), (" WHERE a > 1", "1,1")] {
            let all = format!("{first};2,12;3,13");
            check(
                &mut s,
                &[
                    ("SET time_zone='+00:00'", "0/"),
                    ("DROP TABLE IF EXISTS t", "0/"),
                    (
                        "CREATE TABLE t (id TIMESTAMP PRIMARY KEY, a INT, n INT)",
                        "0/",
                    ),
                    (
                        "INSERT INTO t VALUES ('2024-01-01',1,1), ('2024-01-02',2,2), \
                         ('2024-06-01 12:00:00',3,3)",
                        "3/Records: 3  Duplicates: 0  Warnings: 0",
                    ),
                    ("SET time_zone='+05:30'", "0/"),
                    ("BEGIN", "0/"),
                ],
            );
            run(&mut s, &format!("UPDATE t SET n = n + 10{only}"));
            check(
                &mut s,
                &[
                    (
                        "INSERT INTO u SELECT a, n FROM t ORDER BY id",
                        "3/Records: 3  Duplicates: 0  Warnings: 0",
                    ),
                    ("SELECT a, n FROM u ORDER BY a, n", all.as_str()),
                    ("SELECT a, n FROM t ORDER BY id DESC LIMIT 2", "3,13;2,12"),
                    (
                        "SELECT a, n FROM t WHERE id > '2000-01-01' ORDER BY id",
                        all.as_str(),
                    ),
                ],
            );
            // A row that stays keeps the key of the other zone, and is not found by its value.
            if only.is_empty() {
                check(
                    &mut s,
                    &[
                        (
                            "SELECT x.a, y.n FROM t x JOIN t y ON x.id = y.id ORDER BY x.a, y.n",
                            all.as_str(),
                        ),
                        ("SELECT a, n FROM t WHERE id = '2024-01-01 05:30:00'", first),
                    ],
                );
            }
            check(&mut s, &[("ROLLBACK", "0/")]);
        }
    });
}

#[test]
fn a_row_with_a_timestamp_key_moves_to_the_key_of_the_session_that_writes_it() {
    on_stored(|sc| {
        let mut s = session(sc);
        check(
            &mut s,
            &[
                ("CREATE TABLE p (id INT PRIMARY KEY)", "0/"),
                (
                    "CREATE TABLE c (id TIMESTAMP PRIMARY KEY, p INT, \
                     FOREIGN KEY (p) REFERENCES p (id) ON DELETE SET NULL)",
                    "0/",
                ),
                ("SET time_zone='+05:30'", "0/"),
                ("INSERT INTO p VALUES (1)", "1/"),
                ("INSERT INTO c VALUES ('2024-01-01 05:30:00', 1)", "1/"),
                ("SET time_zone='+00:00'", "0/"),
                // The foreign key writes the row anew, so it is found by its value here.
                ("DELETE FROM p", "1/"),
                (
                    "SELECT p IS NULL FROM c WHERE id = '2024-01-01 00:00:00'",
                    "1",
                ),
            ],
        );
    });
}
