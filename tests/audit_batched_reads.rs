//! Rows that an index range finds are read in the order of the table, and come in the order of the
//! index.

use std::fs;
use std::path::PathBuf;

use rustsql::{QueryOutput, Session, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let name = format!("rustsql_batched_{name}_{}", std::process::id());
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

/// Reads with and without the index must agree, also in a transaction that has changed rows.
fn compare(s: &mut Session, what: &str) {
    for condition in [
        "p BETWEEN 500 AND 3000",
        "p BETWEEN 500 AND 3000 AND q = 3",
        "p BETWEEN 500 AND 3000 AND q = 9",
        "p = 1777 AND q = 1",
        "p IN (1777, 5, 3554, 9999) AND q < 6",
        "p > 3900 AND pad LIKE 'x%' AND id <> 7",
        "p > 1000 AND LENGTH(big) > 100",
    ] {
        for query in [
            "SELECT id, p, q, pad FROM t INDEX WHERE ... ORDER BY p",
            "SELECT id, p, q, pad FROM t INDEX WHERE ... ORDER BY p LIMIT 5",
            "SELECT id, p, q, pad FROM t INDEX WHERE ... ORDER BY p LIMIT 150",
            "SELECT id, q FROM t INDEX WHERE ... ORDER BY p DESC LIMIT 7",
            "SELECT id FROM t INDEX WHERE ... ORDER BY p LIMIT 0",
            "SELECT q, COUNT(*), SUM(LENGTH(pad)) FROM t INDEX WHERE ... GROUP BY q ORDER BY q",
            "SELECT COUNT(DISTINCT q), MAX(pad), SUM(LENGTH(big)) FROM t INDEX WHERE ...",
            "SELECT id, q FROM t INDEX WHERE ... AND q IN (SELECT q FROM t WHERE id < 9) ORDER BY p",
        ] {
            let read = |s: &mut Session, index: &str| {
                rows(s, &query.replace("INDEX", index).replace("...", condition))
            };
            let found = read(s, "FORCE INDEX (p)");
            let expected = read(s, "IGNORE INDEX (p)");
            assert!(found == expected, "{what}: {query} with {condition}");
        }
    }
}

#[test]
fn an_index_range_gives_its_rows_in_the_order_of_the_index() {
    for (n, key) in [
        "id INT PRIMARY KEY",
        "id INT",
        "id VARCHAR(12) PRIMARY KEY",
        "id BIGINT UNSIGNED PRIMARY KEY",
        "id SMALLINT, PRIMARY KEY (id, p)",
    ]
    .iter()
    .enumerate()
    {
        let dir = TempDir::new(&n.to_string());
        let mut on_disk = Session::open(&dir.0).unwrap();
        for s in [&mut on_disk, &mut Session::new()] {
            exec(
                s,
                &format!(
                    "CREATE TABLE t ({key}, p INT, q INT, pad VARCHAR(200), big LONGTEXT, KEY (p))"
                )
                .replace("PRIMARY KEY (id, p), p INT", "p INT, PRIMARY KEY (id, p)"),
            );
            // A step that is prime to the number of rows scatters the prices over the table.
            for part in 0..10 {
                let values: Vec<String> = (part * 400..(part + 1) * 400)
                    .map(|i| {
                        let big = if i % 100 == 3 { 20_000 } else { 3 };
                        let (p, q, len) = (i * 1777 % 4000, i % 7, i % 190);
                        format!("({i}, {p}, {q}, REPEAT('x', {len}), REPEAT('y', {big}))")
                    })
                    .collect();
                exec(s, &format!("INSERT INTO t VALUES {}", values.join(",")));
            }
            compare(s, key);
            exec(s, "BEGIN");
            exec(s, "UPDATE t SET p = p + 4000, q = 3 WHERE id % 50 = 1");
            exec(s, "DELETE FROM t WHERE id % 70 = 2");
            compare(s, &format!("{key}, in a transaction"));
            exec(s, "ROLLBACK");
            compare(s, &format!("{key}, rolled back"));
        }
    }
}

#[test]
fn a_union_keeps_rows_that_only_look_equal_in_one_operand() {
    let mut s = Session::new();
    exec(
        &mut s,
        "CREATE TABLE u (a INT, s VARCHAR(5) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec(
        &mut s,
        "INSERT INTO u VALUES (1, 'a'), (1, 'A'), (2, 'b'), (NULL, NULL), (NULL, 'a')",
    );
    for (sql, count) in [
        ("SELECT a FROM u UNION SELECT a + 1 FROM u", 4),
        (
            "SELECT a FROM u UNION ALL SELECT a FROM u UNION SELECT 1",
            3,
        ),
        (
            "SELECT a FROM u UNION SELECT 1 UNION ALL SELECT a FROM u",
            8,
        ),
        ("SELECT s FROM u UNION SELECT s FROM u", 3),
        ("SELECT s FROM u UNION SELECT 'A' COLLATE utf8mb4_bin", 4),
    ] {
        assert_eq!(rows(&mut s, sql).len(), count, "{sql}");
    }
}

#[test]
fn a_query_finds_the_columns_of_a_derived_table_under_any_spelling() {
    let mut s = Session::new();
    exec(
        &mut s,
        "CREATE TABLE p (id INT PRIMARY KEY, a INT, b VARCHAR(20), `Id 2` INT)",
    );
    exec(
        &mut s,
        "INSERT INTO p VALUES (1, 5, 'x', 9), (2, 6, 'y', 8), (3, 5, 'z', NULL)",
    );
    for (sql, expected) in [
        ("SELECT COUNT(*) FROM (SELECT * FROM p) x", "3"),
        (
            "SELECT `id 2` FROM (SELECT * FROM p) x ORDER BY ID",
            "9;8;NULL",
        ),
        (
            "SELECT x.A, y.b FROM (SELECT * FROM p) x JOIN (SELECT id, b FROM p) y ON x.id = y.id ORDER BY 2",
            "5|x;6|y;5|z",
        ),
        (
            "SELECT a FROM (SELECT * FROM p) x NATURAL JOIN (SELECT id, b FROM p) y ORDER BY b",
            "5;6;5",
        ),
        (
            "SELECT (SELECT x.b) FROM (SELECT * FROM p) x ORDER BY id",
            "x;y;z",
        ),
        (
            "WITH p AS (SELECT * FROM p) SELECT b FROM p ORDER BY id DESC",
            "z;y;x",
        ),
        (
            "WITH c AS (SELECT * FROM p), d AS (SELECT b, a FROM c) SELECT a FROM d ORDER BY b",
            "5;6;5",
        ),
        (
            "WITH c (q, r, s, t) AS (SELECT * FROM p) SELECT s FROM c ORDER BY q",
            "x;y;z",
        ),
    ] {
        let found: Vec<String> = rows(&mut s, sql)
            .iter()
            .map(|row| {
                let values: Vec<String> = row.iter().map(ToString::to_string).collect();
                values.join("|")
            })
            .collect();
        assert_eq!(found.join(";"), expected, "{sql}");
    }
}
