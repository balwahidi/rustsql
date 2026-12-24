//! Times stored in string and number columns, and `ALTER TABLE` in a session whose time zone is not
//! UTC. The expected values are those of MySQL 8.4.10.

use std::fs;
use std::path::PathBuf;

use rustsql::{QueryOutput, Session};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let name = format!("rustsql_stored_times_{name}_{}", std::process::id());
        let path = std::env::temp_dir().join(name);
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

fn run(s: &mut Session, statements: &[&str]) {
    for sql in statements {
        s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect(),
        other => panic!("{sql}: {other:?}"),
    }
}

/// Runs `test` on a session in memory and on one with files.
fn on_both(name: &str, test: impl Fn(&mut Session)) {
    test(&mut Session::new());
    let dir = TempDir::new(name);
    test(&mut Session::open(&dir.0).unwrap());
}

const DAY: &str = "2024-01-02 03:04:05";

#[test]
fn a_string_column_gets_all_fraction_digits_of_the_type() {
    on_both("text", |s| {
        run(
            s,
            &[
                "CREATE TABLE a (id INT PRIMARY KEY, d DATETIME(3), t TIME(1), s VARCHAR(40), x TEXT)",
                "CREATE TABLE b (id INT PRIMARY KEY, s VARCHAR(40), x TEXT)",
                "INSERT INTO a (id, d, t) VALUES (1, '2024-01-02 03:04:05.1', '01:02:03.4'),
                 (2, '2024-01-02 03:04:05', '01:02:03')",
            ],
        );
        let full = [
            format!("1|{DAY}.100|01:02:03.4"),
            format!("2|{DAY}.000|01:02:03.0"),
        ];
        let copied = "SELECT id, s, x FROM b ORDER BY id";
        for sql in [
            "INSERT INTO b SELECT id, d, t FROM a",
            "INSERT INTO b SELECT id, d, t FROM a WHERE id = 1 UNION ALL
             SELECT id, d, t FROM a WHERE id = 2",
            "REPLACE INTO b SELECT id, MAX(d), MIN(t) FROM a GROUP BY id",
            "INSERT INTO b VALUES (1, (SELECT d FROM a WHERE id = 1), TIME'01:02:03.4'),
             (2, TIMESTAMP'2024-01-02 03:04:05.000', CAST('01:02:03' AS TIME(1)))",
        ] {
            run(s, &["DELETE FROM b", sql]);
            assert_eq!(rows(s, copied), full, "{sql}");
        }
        for sql in [
            "UPDATE b JOIN a ON a.id = b.id SET b.s = a.d, b.x = a.t",
            "UPDATE b SET s = (SELECT d FROM a WHERE a.id = b.id), x = (SELECT t FROM a WHERE a.id = b.id)",
            "INSERT INTO b (id) SELECT id FROM a ON DUPLICATE KEY UPDATE s = a.d, x = a.t",
        ] {
            run(s, &["UPDATE b SET s = NULL, x = NULL", sql]);
            assert_eq!(rows(s, copied), full, "{sql}");
        }
        let own = "SELECT id, s, x FROM a ORDER BY id";
        for sql in [
            "UPDATE a SET s = d, x = t",
            "UPDATE a SET s = IFNULL(d, d), x = ADDTIME(t, '00:00:00')",
            "INSERT INTO a (id, d, t) VALUES (1, '2024-01-02 03:04:05.1', '01:02:03.4'),
             (2, '2024-01-02 03:04:05', '01:02:03') AS n ON DUPLICATE KEY UPDATE s = n.d, x = n.t",
            "INSERT INTO a (id, d, t) VALUES (1, '2024-01-02 03:04:05.1', '01:02:03.4'),
             (2, '2024-01-02 03:04:05', '01:02:03') AS n(i, p, q) ON DUPLICATE KEY UPDATE s = p, x = q",
            "INSERT INTO a (id, d, t) VALUES (1, '2024-01-02 03:04:05.1', '01:02:03.4'),
             (2, '2024-01-02 03:04:05', '01:02:03')
             ON DUPLICATE KEY UPDATE s = VALUES(d), x = VALUES(t)",
        ] {
            run(s, &["UPDATE a SET s = NULL, x = NULL", sql]);
            assert_eq!(rows(s, own), full, "{sql}");
        }
        run(
            s,
            &[
                "DELETE FROM a WHERE id > 2",
                "INSERT INTO a SET id = 3, d = '2024-01-02 03:04:05.1', s = d",
                "CREATE TRIGGER ba BEFORE INSERT ON a FOR EACH ROW SET NEW.x = NEW.d",
                "INSERT INTO a (id, d, s) VALUES (4, '2024-01-02 03:04:05', TIME'01:00:00.50')",
            ],
        );
        assert_eq!(
            rows(s, "SELECT id, s, x FROM a WHERE id > 2 ORDER BY id"),
            [
                format!("3|{DAY}.100|NULL"),
                format!("4|01:00:00.50|{DAY}.000")
            ]
        );
        run(
            s,
            &[
                "CREATE TABLE c (id INT PRIMARY KEY,
                 g VARCHAR(30) DEFAULT (CAST('2024-01-02 03:04:05' AS DATETIME(2))))",
                "INSERT INTO c (id) VALUES (1)",
                "ALTER TABLE a MODIFY d VARCHAR(40), MODIFY t TEXT",
            ],
        );
        assert_eq!(rows(s, "SELECT g FROM c"), [format!("{DAY}.00")]);
        assert_eq!(
            rows(s, "SELECT id, d, t FROM a WHERE id < 3 ORDER BY id"),
            full
        );
    });
}

#[test]
fn a_number_column_takes_a_time_as_its_digits() {
    on_both("number", |s| {
        run(
            s,
            &[
                "CREATE TABLE n (a BIGINT, b DOUBLE, c DECIMAL(20,1))",
                "INSERT INTO n VALUES (TIMESTAMP'2024-12-31 23:59:59.65',
                 TIMESTAMP'2024-12-31 23:59:59.65', TIMESTAMP'2024-12-31 23:59:59.65')",
                "INSERT INTO n VALUES (TIME'-01:59:59.5', TIME'-01:59:59.5', TIME'-01:59:59.55')",
                "INSERT INTO n VALUES (DATE'2024-01-02', DATE'2024-01-02', DATE'2024-01-02')",
                "CREATE TABLE t (d DATETIME(1), t TIME, y DATE)",
                "INSERT INTO t VALUES ('2024-01-02 03:04:05.6', '01:02:03', '2024-01-02')",
            ],
        );
        assert_eq!(
            rows(s, "SELECT * FROM n"),
            [
                "20250101000000|20241231235959.65|20241231235959.7",
                "-20000|-15959.5|-15959.6",
                "20240102|20240102|20240102.0",
            ]
        );
        let error = s
            .execute_one("ALTER TABLE t MODIFY d INT")
            .expect_err("too large");
        assert_eq!(error.errno, 1264);
        run(
            s,
            &["ALTER TABLE t MODIFY d DECIMAL(20,2), MODIFY t BIGINT, MODIFY y INT"],
        );
        assert_eq!(
            rows(s, "SELECT * FROM t"),
            ["20240102030405.60|10203|20240102"]
        );
    });
}

/// `ALTER TABLE` moved values by the offset of the session when a column became a `TIMESTAMP` or
/// stopped being one, and computed new columns and checks with the times in UTC.
#[test]
fn alter_table_reads_timestamps_in_the_time_zone_of_the_session() {
    // Only databases with files have time zones other than UTC.
    let dir = TempDir::new("zone");
    let s = &mut Session::open(&dir.0).unwrap();
    run(
        s,
        &[
            "SET time_zone = '+03:00'",
            "CREATE TABLE g (id INT PRIMARY KEY, a TIMESTAMP(1) NULL, b TIMESTAMP NULL,
                 c DATETIME, d TIMESTAMP NULL, e TIMESTAMP NULL, k TIMESTAMP NULL, z VARCHAR(30),
                 n TIMESTAMP NULL, w INT, v DATETIME AS (n) STORED, KEY (k), UNIQUE (n))",
            "INSERT INTO g (id, a, b, c, d, e, k, z, n, w) VALUES (1, '2024-01-02 01:04:05.1',
                 '2024-01-02 01:04:05', '2024-01-02 01:04:05', '2024-01-02 01:04:05',
                 '2024-01-02 01:04:05', '2024-01-02 01:04:05', '2024-01-02 01:04:05',
                 '2024-01-02 01:04:05', 1)",
            "ALTER TABLE g MODIFY a VARCHAR(40), MODIFY b DATETIME, MODIFY c TIMESTAMP NULL",
            "ALTER TABLE g MODIFY d DATE",
            "ALTER TABLE g MODIFY e TIME",
            "ALTER TABLE g CHANGE k k2 DATETIME(2)",
            "ALTER TABLE g MODIFY z TIMESTAMP NULL",
            "ALTER TABLE g MODIFY w BIGINT",
            "ALTER TABLE g ADD h INT AS (HOUR(n)) STORED",
            "ALTER TABLE g ADD CHECK (n > '2024-01-02 00:00:00')",
            "ALTER TABLE g ADD x TIMESTAMP DEFAULT '2024-05-05 05:05:05'
                 CHECK (x < '2024-05-05 06:00:00')",
            "ALTER TABLE g ADD y TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                 ADD y2 DATETIME DEFAULT CURRENT_TIMESTAMP",
        ],
    );
    let fail = s
        .execute_one("ALTER TABLE g ADD CHECK (n < '2024-01-02 00:00:00')")
        .unwrap_err();
    assert_eq!(fail.errno, 3819);
    let t = "2024-01-02 01:04:05";
    let all = "SELECT a, b, c, d, e, CAST(k2 AS CHAR), z, n, v, h, x, y = y2 FROM g";
    assert_eq!(
        rows(s, all),
        [format!(
            "{t}.1|{t}|{t}|2024-01-02|01:04:05|{t}.00|{t}|{t}|{t}|1|2024-05-05 05:05:05|1"
        )]
    );
    for column in ["k2", "n", "c", "z"] {
        let found = rows(s, &format!("SELECT id FROM g WHERE {column} = '{t}'"));
        assert_eq!(found, ["1"], "{column}");
    }
    run(s, &["SET time_zone = '+00:00'"]);
    assert_eq!(
        rows(s, "SELECT b, c, n, v, x FROM g"),
        [format!(
            "{t}|2024-01-01 22:04:05|2024-01-01 22:04:05|{t}|2024-05-05 02:05:05"
        )]
    );
}
