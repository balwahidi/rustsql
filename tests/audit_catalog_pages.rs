//! The catalog is written in place: many tables, counters that move, and a catalog that grows
//! and shrinks have to be the same after the database is opened again.

use std::fs;
use std::path::PathBuf;

use rustsql::{QueryOutput, Session, Value};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exec(s: &mut Session, sql: &str) {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows,
        other => panic!("{sql}: {other:?}"),
    }
}

/// Everything the catalog says about the tables, and the counters it keeps.
fn describe(s: &mut Session) -> Vec<Vec<Value>> {
    let mut all = rows(
        s,
        "SELECT table_name, auto_increment FROM information_schema.tables \
         WHERE table_schema = DATABASE() ORDER BY table_name",
    );
    for table in all.clone() {
        let Value::Text(name) = &table[0] else {
            panic!("{table:?}");
        };
        all.extend(rows(s, &format!("SHOW CREATE TABLE {name}")));
        all.extend(rows(s, &format!("SELECT * FROM {name} ORDER BY id")));
    }
    all
}

#[test]
fn a_catalog_written_in_place_is_read_back_whole() {
    let name = format!("rustsql_catalog_pages_{}", std::process::id());
    let dir = TempDir(std::env::temp_dir().join(name));
    let _ = fs::remove_dir_all(&dir.0);
    let mut s = Session::open(&dir.0).unwrap();
    for t in 0..70 {
        exec(
            &mut s,
            &format!(
                "CREATE TABLE t{t:02} (id BIGINT AUTO_INCREMENT PRIMARY KEY, a_long_column_name \
                 VARCHAR(40) NOT NULL DEFAULT 'a default that takes room', n INT, KEY (n))"
            ),
        );
    }
    for round in 0..3 {
        for t in (0..70).step_by(7) {
            exec(&mut s, &format!("INSERT INTO t{t:02} (n) VALUES (1), (2)"));
        }
        // A transaction that is given up leaves the pages of the catalog as they were.
        exec(&mut s, "BEGIN");
        exec(&mut s, "INSERT INTO t35 (id, n) VALUES (900000, 1)");
        exec(&mut s, "ROLLBACK");
        match round {
            0 => exec(&mut s, "ALTER TABLE t20 ADD COLUMN extra INT COMMENT 'x'"),
            1 => (40..69).for_each(|t| exec(&mut s, &format!("DROP TABLE t{t:02}"))),
            _ => {
                exec(&mut s, "TRUNCATE TABLE t07");
                exec(&mut s, "CREATE TABLE u (id INT PRIMARY KEY)");
            }
        }
        if round == 1 {
            for t in (42..69).step_by(7) {
                exec(
                    &mut s,
                    &format!("CREATE TABLE t{t:02} (id INT AUTO_INCREMENT PRIMARY KEY, n INT)"),
                );
            }
        }
        let expected = describe(&mut s);
        drop(s);
        s = Session::open(&dir.0).unwrap();
        assert_eq!(describe(&mut s), expected, "round {round}");
        assert_eq!(
            rows(&mut s, "CHECK TABLE t00")[0][3],
            Value::Text("OK".into())
        );
    }
}
