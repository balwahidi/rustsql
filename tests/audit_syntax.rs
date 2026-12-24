#![forbid(unsafe_code)]

//! MySQL operators and SQL syntax that RustSQL lacked. Every expected value here was taken from
//! a MySQL 8.4.9 server.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustsql::{QueryOutput, Session, Value};

fn exec_ok(session: &mut Session, sql: &str) {
    session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"));
}

fn exec_all(session: &mut Session, script: &[&str]) {
    for sql in script {
        exec_ok(session, sql);
    }
}

fn output(session: &mut Session, sql: &str) -> (Vec<String>, Vec<String>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows } => (
            columns.iter().map(|c| c.name.clone()).collect(),
            rows.iter()
                .map(|row| {
                    row.iter()
                        .map(Value::to_string)
                        .collect::<Vec<_>>()
                        .join("|")
                })
                .collect(),
        ),
        QueryOutput::Exec { .. } => panic!("expected rows for: {sql}"),
    }
}

/// All rows, `|` between values and `;` between rows.
fn text(session: &mut Session, sql: &str) -> String {
    output(session, sql).1.join(";")
}

fn errno(session: &mut Session, sql: &str) -> u16 {
    session
        .execute_one(sql)
        .expect_err(&format!("expected an error for: {sql}"))
        .errno
}

fn check(session: &mut Session, table: &[(&str, &str)]) {
    let mut wrong = Vec::new();
    for &(sql, expected) in table {
        match session.execute_one(sql) {
            Ok(_) => {
                let got = text(session, sql);
                if got != expected {
                    wrong.push(format!("{sql}\n  expected {expected}\n  got      {got}"));
                }
            }
            Err(e) => wrong.push(format!("{sql}\n  expected {expected}\n  error    {e:?}")),
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("rustsql_syntax_{tag}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// ---------------------------------------------------------------------------------------------
// Operators
// ---------------------------------------------------------------------------------------------

#[test]
fn logical_operators() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("SELECT 1 && 0, 1 || 0, 1 XOR 1, 1 XOR NULL", "0|1|0|NULL"),
            ("SELECT !0, !NULL, !1 = 0, NOT 1 = 0", "1|NULL|1|1"),
            // MySQL reads `!!` as one `!`.
            ("SELECT !!1, !(!1), ! ! 1, !!!1, !!0, !!5", "0|1|1|1|1|0"),
            ("SELECT -!1, !-1, !1 BETWEEN 0 AND 1, !1 IS NULL", "0|0|1|0"),
            ("SELECT 1 XOR 1 OR 1, 1 OR 1 XOR 1, 0 AND 1 XOR 1", "1|1|1"),
            (
                "SELECT 1 AND 1 XOR 0, 0 XOR 0 XOR 1, NULL XOR NULL",
                "1|1|NULL",
            ),
            (
                "SELECT 6 && NULL, 0 && NULL, 1 || NULL, 0 || NULL",
                "NULL|0|1|NULL",
            ),
        ],
    );
}

#[test]
fn bit_operators_and_integer_division() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "SELECT 5 & 3, 5 | 2, 5 ^ 3, ~5",
                "1|7|6|18446744073709551610",
            ),
            ("SELECT 1 << 4, 256 >> 4, 1 << 64, 1 << -1", "16|16|0|0"),
            ("SELECT -1 & 3, -1 >> 1", "3|9223372036854775807"),
            (
                "SELECT 2 ^ 3 * 2, -2 ^ 1, ~1 ^ 1",
                "2|18446744073709551615|18446744073709551615",
            ),
            (
                "SELECT 1 + 1 << 2, 1 << 2 & 6, 6 & 3 | 8, 1 | 2 = 3",
                "8|4|10|1",
            ),
            (
                "SELECT 7.6 & 3, '5' & 3, '5' | '2', x'0F' & x'F0', 5 & NULL",
                "0|1|7|0|NULL",
            ),
            (
                "SELECT 2.5 | 0, -2.5 | 0, b'101' & 3, '2.5' | 0, 'abc' & 1",
                "3|18446744073709551613|1|2|0",
            ),
            (
                "SELECT 1.5e0 | 0, 2.5e0 | 0, 3.5e0 | 0, '7abc' & 7",
                "2|2|4|7",
            ),
            (
                "SELECT 18446744073709551615 & 1, 1 << 63, DATE '2024-01-02' | 0",
                "1|9223372036854775808|20240102",
            ),
            (
                "SELECT 5 DIV 2, -5 DIV 2, 5.9 DIV 1.2, 5 DIV 0, 5 MOD 3",
                "2|-2|4|NULL|2",
            ),
            (
                "SELECT '7' DIV '2', 5.5 DIV 1, -7 DIV 2.5, 7 DIV -2",
                "3|5|-2|-3",
            ),
            ("SELECT NULL DIV 1, 1e2 DIV 3, '10.9' DIV 3", "NULL|33|3"),
            ("SELECT 9223372036854775807 DIV -1", "-9223372036854775807"),
            (
                "SELECT CAST(0 AS UNSIGNED) DIV -1, CAST(1 AS UNSIGNED) DIV -2",
                "0|0",
            ),
        ],
    );
    assert_eq!(errno(&mut s, "SELECT -9223372036854775808 DIV -1"), 1690);
    assert_eq!(errno(&mut s, "SELECT CAST(5 AS UNSIGNED) DIV -1"), 1690);
    assert_eq!(errno(&mut s, "SELECT DIV(5, 2)"), 1064);
}

#[test]
fn is_true_and_comparison_chains() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("SELECT 1 IS TRUE, 0 IS FALSE, NULL IS UNKNOWN", "1|1|1"),
            (
                "SELECT NULL IS NOT TRUE, 2 IS NOT FALSE, 1 = 1 IS TRUE",
                "1|1|1",
            ),
            ("SELECT NULL IS TRUE, '1' IS TRUE, 'abc' IS TRUE", "0|1|0"),
            ("SELECT 1 BETWEEN 0 AND 2 IS TRUE, 1 IN (1) IS FALSE", "1|0"),
            (
                "SELECT 1 = 1 = 1, 2 = 2 = 2, 1 < 2 < 3, 5 > 4 > 3",
                "1|0|1|0",
            ),
            ("SELECT 1 IS NULL = 0, 1 = 1 IS NULL", "1|0"),
        ],
    );
}

#[test]
fn row_comparisons() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "SELECT (1,2) = (1,2), (1,NULL) = (1,2), (1,NULL) = (2,2)",
                "1|NULL|0",
            ),
            (
                "SELECT (1,2) <> (1,3), (1,2) < (1,3), (2,NULL) > (1,1)",
                "1|1|1",
            ),
            (
                "SELECT (1,NULL) < (1,2), (1,2) <=> (1,2), (1,NULL) <=> (1,NULL)",
                "NULL|1|1",
            ),
            ("SELECT (1,2) <= (1,2), ROW(1,2) = ROW(1,2)", "1|1"),
            (
                "SELECT (1,2) IN ((1,2),(3,4)), (1,NULL) IN ((1,2)), (3,NULL) IN ((1,2)), (1,2) NOT IN ((3,4))",
                "1|NULL|0|1",
            ),
            (
                "SELECT (1,2) IN (SELECT 1,2), (1,NULL) IN (SELECT 1,2), (3,NULL) IN (SELECT 1,2), (1,2) NOT IN (SELECT 1,3)",
                "1|NULL|0|1",
            ),
            ("SELECT ((1,2),3) = ((1,2),4)", "0"),
        ],
    );
    for (sql, columns) in [
        ("SELECT (1,2,3) = (1,2)", 1241),
        ("SELECT (1,2)", 1241),
        ("SELECT 1 = (1,2)", 1241),
        ("SELECT 1 WHERE (1,2) BETWEEN (1,1) AND (2,2)", 1241),
        ("SELECT (1,2) IN (SELECT 1)", 1241),
    ] {
        assert_eq!(errno(&mut s, sql), columns, "{sql}");
    }

    exec_all(
        &mut s,
        &[
            "CREATE TABLE t (a INT, b INT, c INT, PRIMARY KEY (a, b))",
            "INSERT INTO t VALUES (1,1,1),(1,2,2),(2,1,3),(2,2,4)",
        ],
    );
    check(
        &mut s,
        &[
            ("SELECT c FROM t WHERE (a,b) = (1,2)", "2"),
            ("SELECT c FROM t WHERE (a,b) > (1,1) ORDER BY a, b", "2;3;4"),
            (
                "SELECT c FROM t WHERE (a,b) <= (2,1) ORDER BY a, b",
                "1;2;3",
            ),
            (
                "SELECT c FROM t WHERE (a,b) IN ((1,2),(2,1)) ORDER BY c",
                "2;3",
            ),
        ],
    );
    // The first column of the row narrows the index range.
    let plan = text(
        &mut s,
        "EXPLAIN SELECT * FROM t WHERE (a,b) IN ((1,2),(2,1))",
    );
    assert!(plan.contains("range|PRIMARY"), "{plan}");
    let plan = text(&mut s, "EXPLAIN SELECT * FROM t WHERE (a,b) = (1,2)");
    assert!(plan.contains("const|PRIMARY"), "{plan}");
    exec_ok(&mut s, "UPDATE t SET c = 9 WHERE (a,b) = (2,2)");
    exec_ok(&mut s, "DELETE FROM t WHERE (a,b) IN ((1,1))");
    check(
        &mut s,
        &[
            ("SELECT a, b, c FROM t ORDER BY a, b", "1|2|2;2|1|3;2|2|9"),
            (
                "SELECT c FROM t WHERE (a,b) IN (SELECT a, b FROM t WHERE c = 9)",
                "9",
            ),
            (
                "SELECT c FROM t WHERE (a,b) NOT IN (SELECT a, b FROM t WHERE c = 9) ORDER BY a, b",
                "2;3",
            ),
            (
                "SELECT c FROM t WHERE (a,b) = ANY (SELECT a, b FROM t WHERE c = 9)",
                "9",
            ),
            (
                "SELECT c FROM t WHERE (a,b) IN (SELECT x.a, x.b FROM t x WHERE x.c = t.c) ORDER BY c",
                "2;3;9",
            ),
        ],
    );
}

#[test]
fn literals() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "SELECT DATE '2024-01-02', TIME '10:20:30', TIMESTAMP '2024-01-02 10:20:30'",
                "2024-01-02|10:20:30|2024-01-02 10:20:30",
            ),
            (
                "SELECT TIME '10:20:30.5', TIMESTAMP '2024-01-02 10:20:30.123456'",
                "10:20:30.500000|2024-01-02 10:20:30.123456",
            ),
            (r#"SELECT "abc", 'a' 'b', 'a' "b" 'c'"#, "abc|ab|abc"),
            ("SELECT _utf8mb4'x', N'abc', n'q', _latin1'y'", "x|abc|q|y"),
            ("SELECT _utf8mb4 0x41, _utf8mb4'a' 'b'", "A|ab"),
            (
                r#"SELECT "say ""hi""", "a'b", 'a"b', "x\ny""#,
                "say \"hi\"|a'b|a\"b|x\ny",
            ),
            ("SELECT 1 FROM DUAL", "1"),
            ("SELECT COUNT(*) FROM DUAL WHERE 1 = 1", "1"),
            ("SELECT 1 FROM DUAL WHERE 1 = 0", ""),
            ("SELECT 1 WHERE 1 = 0", ""),
        ],
    );
    let (names, _) = output(
        &mut s,
        "SELECT 'a' 'b', DATE '2024-01-02', 'a' 'b' AS c, 5 DIV 2",
    );
    assert_eq!(names, ["a", "DATE '2024-01-02'", "c", "5 DIV 2"]);
    assert_eq!(errno(&mut s, "SELECT DATE '2024-13-02'"), 1525);
    assert_eq!(errno(&mut s, "SELECT TIME 'abc'"), 1525);
}

#[test]
fn count_distinct_columns_and_cast_types() {
    let mut s = Session::new();
    exec_all(
        &mut s,
        &[
            "CREATE TABLE t (a INT, b VARCHAR(10) COLLATE utf8mb4_0900_ai_ci, KEY (a, b))",
            "INSERT INTO t VALUES (1,'a'),(1,'A'),(1,NULL),(2,'b'),(2,'b'),(NULL,'c')",
        ],
    );
    check(
        &mut s,
        &[
            (
                "SELECT COUNT(DISTINCT a, b), COUNT(DISTINCT b, a) FROM t",
                "2|2",
            ),
            (
                "SELECT a, COUNT(DISTINCT b, a) FROM t GROUP BY a ORDER BY a",
                "NULL|0;1|1;2|1",
            ),
            (
                "SELECT CAST('2024' AS YEAR), CAST(24 AS YEAR), CAST(70 AS YEAR)",
                "2024|2024|1970",
            ),
            (
                "SELECT CAST(1999.6 AS YEAR), CAST(1800 AS YEAR), CAST('abc' AS YEAR)",
                "2000|NULL|NULL",
            ),
            (
                "SELECT CAST(NULL AS YEAR), CAST(0 AS YEAR), CAST('0' AS YEAR)",
                "NULL|0|2000",
            ),
            ("SELECT CAST(DATE '2024-05-05' AS YEAR)", "2024"),
            ("SELECT CAST('a' AS NCHAR), CAST('abc' AS NCHAR(2))", "a|ab"),
            ("SELECT CAST('abc' AS CHAR(2) CHARACTER SET utf8mb4)", "ab"),
        ],
    );
    assert_eq!(errno(&mut s, "SELECT COUNT(a, b) FROM t"), 1064);
}

#[test]
fn operators_on_columns_compiled_and_interpreted_agree() {
    let mut s = Session::new();
    exec_all(
        &mut s,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, u BIGINT UNSIGNED)",
            "INSERT INTO t VALUES (1,5,1),(2,NULL,2),(3,-7,18446744073709551615),(4,0,0)",
        ],
    );
    for force in [false, true] {
        s.config_mut().force_full_scan = force;
        check(
            &mut s,
            &[
                ("SELECT id FROM t WHERE a & 1 ORDER BY id", "1;3"),
                ("SELECT id FROM t WHERE a DIV 2 = 2 OR a DIV 2 = -3", "1;3"),
                ("SELECT id FROM t WHERE a XOR 1 ORDER BY id", "4"),
                ("SELECT id FROM t WHERE a IS NOT TRUE ORDER BY id", "2;4"),
                ("SELECT id FROM t WHERE ~u = 0", "3"),
                (
                    "SELECT SUM(a << 1), SUM(a | 0 > 0), MAX(u >> 1) FROM t",
                    "18446744073709551612|2|9223372036854775807",
                ),
                (
                    "SELECT a DIV 2, COUNT(*) FROM t GROUP BY a DIV 2 ORDER BY 1",
                    "NULL|1;-3|1;0|1;2|1",
                ),
            ],
        );
    }
}

#[test]
fn ansi_quotes_and_pipes_as_concat() {
    let dir = temp_dir("modes");
    {
        let mut s = Session::open(&dir).unwrap();
        exec_all(
            &mut s,
            &[
                "CREATE TABLE t (a INT, b VARCHAR(10))",
                "INSERT INTO t VALUES (1, 'x')",
            ],
        );
        check(
            &mut s,
            &[(r#"SELECT "a" FROM t"#, "a"), ("SELECT 1 || 0", "1")],
        );
        exec_ok(
            &mut s,
            "SET sql_mode = 'STRICT_ALL_TABLES,ANSI_QUOTES,PIPES_AS_CONCAT'",
        );
        check(
            &mut s,
            &[
                (r#"SELECT "a", "b" FROM "t" WHERE "a" = 1"#, "1|x"),
                (
                    "SELECT 'a' || 'b', 1 || NULL, 'a' || 'b' || 'c' = 'abc'",
                    "ab|NULL|1",
                ),
                ("SELECT 3 | 2 || 1, -2 || 1, 'x' || 2 ^ 3", "23|-21|3"),
            ],
        );
        assert_eq!(errno(&mut s, r#"SELECT "nope""#), 1054);
        exec_all(
            &mut s,
            &[
                r#"CREATE VIEW v AS SELECT "a" AS "n", "b" || '-' || ('<' || "b") AS c FROM "t""#,
                r#"CREATE TABLE c (a INT CHECK ("a" > 0), b VARCHAR(5), CHECK ("b" || 'x' <> 'yx'))"#,
            ],
        );
    }
    // What was stored does not depend on the mode of the session that reads it.
    let mut s = Session::open(&dir).unwrap();
    check(&mut s, &[("SELECT n, c FROM v", "1|x-<x")]);
    exec_ok(&mut s, "INSERT INTO c VALUES (1, 'z')");
    assert_eq!(errno(&mut s, "INSERT INTO c VALUES (0, 'z')"), 3819);
    assert_eq!(errno(&mut s, "INSERT INTO c VALUES (1, 'y')"), 3819);
    exec_ok(
        &mut s,
        "CREATE VIEW w AS SELECT \"lit\" AS l, a || 0 AS o FROM t",
    );
    exec_ok(
        &mut s,
        "SET sql_mode = 'STRICT_ALL_TABLES,ANSI_QUOTES,PIPES_AS_CONCAT'",
    );
    check(&mut s, &[("SELECT l, o FROM w", "lit|1")]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn operators_in_stored_definitions_survive_a_restart() {
    let dir = temp_dir("stored");
    {
        let mut s = Session::open(&dir).unwrap();
        exec_all(
            &mut s,
            &[
                "CREATE TABLE c (a INT, b INT, CHECK ((a & 1) = 0 || b IS TRUE), \
                 CHECK (a DIV 2 < 10 XOR !b), CHECK ((a,b) <> (1,1)))",
                "CREATE VIEW v AS SELECT a & 1, ~a, a DIV 2, a XOR 1, !a, a IS NOT TRUE, \
                 (a,1) = (1,1), DATE '2024-01-01', \"q\" 'r' FROM c",
                "INSERT INTO c VALUES (2, 1)",
            ],
        );
    }
    let mut s = Session::open(&dir).unwrap();
    check(
        &mut s,
        &[(
            "SELECT * FROM v",
            "0|18446744073709551613|1|0|0|0|0|2024-01-01|qr",
        )],
    );
    assert_eq!(errno(&mut s, "INSERT INTO c VALUES (1, 0)"), 3819);
    assert!(text(&mut s, "SHOW CREATE TABLE c").contains("CHECK"));
    drop(s);
    let dump = rustsql::export_logical_sql_from_dir(&dir).unwrap();
    let copy = temp_dir("stored_copy");
    rustsql::import_logical_sql(&mut Session::open(&copy).unwrap(), &dump).unwrap();
    let mut s = Session::open(&copy).unwrap();
    assert_eq!(errno(&mut s, "INSERT INTO c VALUES (1, 0)"), 3819);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&copy);
}

// ---------------------------------------------------------------------------------------------
// DML
// ---------------------------------------------------------------------------------------------

/// `affected_rows` of a statement.
fn affected(session: &mut Session, sql: &str) -> u64 {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Exec { affected_rows, .. } => affected_rows,
        QueryOutput::Rows { .. } => panic!("expected no rows for: {sql}"),
    }
}

/// Runs `body` on an in-memory session, on a data directory, and there inside a transaction.
fn everywhere(tag: &str, body: fn(&mut Session)) {
    body(&mut Session::new());
    for begin in [false, true] {
        let dir = temp_dir(tag);
        let mut s = Session::open(&dir).unwrap();
        if begin {
            exec_ok(&mut s, "SET autocommit = 0");
        }
        body(&mut s);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn insert_and_replace_set() {
    everywhere("insert_set", |s| {
        exec_ok(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT DEFAULT 7, \
             b VARCHAR(10) DEFAULT 'dd', u INT UNIQUE)",
        );
        for (sql, rows) in [
            ("INSERT INTO t SET a = 1, b = 'x', u = 1", 1),
            ("INSERT INTO t SET u = 2", 1),
            ("INSERT t SET id = 10, a = DEFAULT, b = DEFAULT, u = 3", 1),
            ("INSERT IGNORE INTO t SET id = 10", 0),
            (
                "INSERT INTO t SET a = 5, u = 1 ON DUPLICATE KEY UPDATE a = a + 100",
                2,
            ),
            (
                "INSERT INTO t SET b = 'n', u = 1 AS new ON DUPLICATE KEY UPDATE b = new.b",
                2,
            ),
            ("REPLACE INTO t SET id = 10, a = 9", 2),
            // A column reads as what was assigned before it, or else as its default.
            ("INSERT INTO t SET id = 20, a = id + 1", 1),
            ("INSERT INTO t SET id = 21, b = 'q', a = LENGTH(b)", 1),
            ("INSERT INTO t SET id = 22, a = a + 1", 1),
        ] {
            assert_eq!(affected(s, sql), rows, "{sql}");
        }
        check(
            s,
            &[(
                "SELECT id, a, b FROM t WHERE id <> 2 ORDER BY id",
                "1|101|n;10|9|dd;20|21|dd;21|1|q;22|8|dd",
            )],
        );
        assert_eq!(errno(s, "INSERT INTO t SET a = 1, a = 2"), 1110);
        assert_eq!(errno(s, "INSERT INTO t SET id = 30, a = b, b = a"), 1366);
        assert_eq!(errno(s, "INSERT INTO t SET nope = 1"), 1054);
    });
}

#[test]
fn values_of_defaults_only() {
    everywhere("empty_values", |s| {
        exec_all(
            s,
            &[
                "CREATE TABLE e (id INT AUTO_INCREMENT PRIMARY KEY, v INT DEFAULT 4)",
                "INSERT INTO e VALUES ()",
                "INSERT INTO e () VALUES (), ()",
                "INSERT INTO e SET id = DEFAULT",
                "CREATE TABLE n (k INT PRIMARY KEY)",
            ],
        );
        check(s, &[("SELECT * FROM e ORDER BY id", "1|4;2|4;3|4;4|4")]);
        assert_eq!(errno(s, "INSERT INTO n VALUES ()"), 1364);
        assert_eq!(errno(s, "INSERT INTO e (v) VALUES ()"), 1136);
        assert_eq!(errno(s, "INSERT INTO e VALUES (), (1, 2)"), 1136);
    });
}

#[test]
fn subqueries_in_values_and_set() {
    everywhere("dml_subqueries", |s| {
        exec_all(
            s,
            &[
                "CREATE TABLE s (k INT PRIMARY KEY, v INT)",
                "INSERT INTO s VALUES (1,10), (2,20), (3,30)",
                "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT, b VARCHAR(10))",
                "INSERT INTO t (a, b) VALUES ((SELECT v FROM s WHERE k = 2), 'x')",
                "INSERT INTO t (a) VALUES ((SELECT MAX(a) FROM t x) + 1)",
                "INSERT INTO t (a) VALUES (EXISTS (SELECT 1 FROM s)), ((SELECT v FROM s WHERE k = 9))",
                "REPLACE INTO t (id, a) VALUES (4, (SELECT SUM(v) FROM s))",
                "INSERT INTO t SET a = (SELECT COUNT(*) FROM s)",
            ],
        );
        check(
            s,
            &[("SELECT id, a FROM t ORDER BY id", "1|20;2|21;3|1;4|60;5|3")],
        );
        for (sql, code) in [
            ("INSERT INTO t (a) VALUES ((SELECT v FROM s))", 1242),
            (
                "INSERT INTO t (a) VALUES ((SELECT k, v FROM s LIMIT 1))",
                1241,
            ),
            ("UPDATE t SET a = (SELECT v FROM s) WHERE id = 1", 1242),
            ("UPDATE t SET a = (SELECT nope FROM s) WHERE id = 1", 1054),
        ] {
            assert_eq!(errno(s, sql), code, "{sql}");
        }
        assert_eq!(
            affected(
                s,
                "UPDATE t SET a = (SELECT v FROM s WHERE k = t.id) WHERE id <= 3"
            ),
            3
        );
        exec_ok(
            s,
            "UPDATE t SET a = (SELECT MAX(v) FROM s), b = CONCAT((SELECT v FROM s WHERE k = 3), '!') \
             WHERE id = 4",
        );
        exec_ok(
            s,
            "UPDATE t SET a = (SELECT v FROM s WHERE k = 1) + a WHERE id IN (SELECT k FROM s)",
        );
        check(
            s,
            &[(
                "SELECT id, a, b FROM t ORDER BY id",
                "1|20|x;2|30|NULL;3|40|NULL;4|30|30!;5|3|NULL",
            )],
        );
    });
}

// ---------------------------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------------------------

fn sales(s: &mut Session) {
    exec_all(
        s,
        &[
            "CREATE TABLE t (a VARCHAR(5), b INT, c INT)",
            "INSERT INTO t VALUES ('x',1,10),('x',2,20),('y',1,30),(NULL,3,40),('y',NULL,50)",
        ],
    );
}

#[test]
fn group_by_with_rollup() {
    everywhere("rollup", |s| {
        sales(s);
        check(
            s,
            &[
                (
                    "SELECT a, SUM(c) FROM t GROUP BY a WITH ROLLUP",
                    "NULL|40;x|30;y|80;NULL|150",
                ),
                (
                    "SELECT a, b, SUM(c), COUNT(*) FROM t GROUP BY a, b WITH ROLLUP",
                    "NULL|3|40|1;NULL|NULL|40|1;x|1|10|1;x|2|20|1;x|NULL|30|2;\
                     y|NULL|50|1;y|1|30|1;y|NULL|80|2;NULL|NULL|150|5",
                ),
                (
                    "SELECT a, b, GROUPING(a), GROUPING(b), GROUPING(a, b) FROM t \
                     GROUP BY a, b WITH ROLLUP",
                    "NULL|3|0|0|0;NULL|NULL|0|1|1;x|1|0|0|0;x|2|0|0|0;x|NULL|0|1|1;\
                     y|NULL|0|0|0;y|1|0|0|0;y|NULL|0|1|1;NULL|NULL|1|1|3",
                ),
                (
                    "SELECT a, SUM(c) s FROM t GROUP BY a WITH ROLLUP HAVING GROUPING(a) = 1",
                    "NULL|150",
                ),
                (
                    "SELECT a, SUM(c) s FROM t GROUP BY a WITH ROLLUP HAVING s > 50",
                    "y|80;NULL|150",
                ),
                (
                    "SELECT IFNULL(a, 'T'), SUM(c) FROM t GROUP BY a WITH ROLLUP",
                    "T|40;x|30;y|80;T|150",
                ),
                (
                    "SELECT IF(GROUPING(a), 'total', a) k, SUM(c) FROM t GROUP BY a WITH ROLLUP",
                    "NULL|40;x|30;y|80;total|150",
                ),
                (
                    "SELECT a, SUM(c) FROM t GROUP BY a WITH ROLLUP ORDER BY SUM(c) DESC",
                    "NULL|150;y|80;NULL|40;x|30",
                ),
                (
                    "SELECT a, SUM(c) FROM t GROUP BY a WITH ROLLUP ORDER BY a DESC",
                    "y|80;x|30;NULL|40;NULL|150",
                ),
                (
                    "SELECT a, SUM(c) FROM t GROUP BY a WITH ROLLUP LIMIT 2",
                    "NULL|40;x|30",
                ),
                (
                    "SELECT a, SUM(c) FROM t WHERE c > 1000 GROUP BY a WITH ROLLUP",
                    "",
                ),
                (
                    "SELECT b + 1 AS k, SUM(c) FROM t GROUP BY b + 1 WITH ROLLUP",
                    "NULL|50;2|40;3|20;4|40;NULL|150",
                ),
                (
                    "SELECT a, SUM(c) FROM t GROUP BY 1 WITH ROLLUP",
                    "NULL|40;x|30;y|80;NULL|150",
                ),
                (
                    "SELECT * FROM (SELECT a, SUM(c) s FROM t GROUP BY a WITH ROLLUP) d \
                     WHERE d.a IS NULL",
                    "NULL|40;NULL|150",
                ),
            ],
        );
        assert_eq!(errno(s, "SELECT GROUPING(a) FROM t GROUP BY a"), 1111);
        assert_eq!(
            errno(s, "SELECT GROUPING(c) FROM t GROUP BY a WITH ROLLUP"),
            3602
        );
    });
}

#[test]
fn named_windows() {
    let mut s = Session::new();
    sales(&mut s);
    check(
        &mut s,
        &[
            (
                "SELECT a, b, SUM(c) OVER w, ROW_NUMBER() OVER w FROM t \
                 WINDOW w AS (PARTITION BY a ORDER BY b)",
                "NULL|3|40|1;x|1|10|1;x|2|30|2;y|NULL|50|1;y|1|80|2",
            ),
            (
                "SELECT a, SUM(c) OVER w1, COUNT(*) OVER w2 FROM t \
                 WINDOW w1 AS (ORDER BY b), w2 AS (w1 ROWS BETWEEN UNBOUNDED PRECEDING AND \
                 CURRENT ROW) ORDER BY b, a",
                "y|50|1;x|90|2;y|90|3;x|110|4;NULL|150|5",
            ),
            (
                "SELECT a, RANK() OVER w FROM t WINDOW w AS (w2 ORDER BY b), \
                 w2 AS (PARTITION BY a) ORDER BY a, b",
                "NULL|1;x|1;x|2;y|1;y|2",
            ),
            (
                "SELECT SUM(c) OVER (w ROWS UNBOUNDED PRECEDING) FROM t WINDOW w AS (ORDER BY a) \
                 ORDER BY 1",
                "40;50;70;100;150",
            ),
        ],
    );
    for (sql, code) in [
        (
            "SELECT SUM(c) OVER (w PARTITION BY b) FROM t WINDOW w AS (PARTITION BY a)",
            3581,
        ),
        (
            "SELECT SUM(c) OVER (w ORDER BY b) FROM t WINDOW w AS (ORDER BY a)",
            3583,
        ),
        (
            "SELECT SUM(c) OVER (w) FROM t WINDOW w AS (ORDER BY a ROWS UNBOUNDED PRECEDING)",
            3582,
        ),
        ("SELECT SUM(c) OVER nope FROM t", 3579),
        ("SELECT 1 FROM t WINDOW w AS (w)", 3580),
        ("SELECT 1 FROM t WINDOW w AS (w2), w2 AS (w)", 3580),
        ("SELECT 1 FROM t WINDOW w AS (), w AS ()", 3591),
    ] {
        assert_eq!(errno(&mut s, sql), code, "{sql}");
    }
}

#[test]
fn table_and_values_statements() {
    let mut s = Session::new();
    sales(&mut s);
    check(
        &mut s,
        &[
            ("TABLE t", "x|1|10;x|2|20;y|1|30;NULL|3|40;y|NULL|50"),
            ("TABLE t ORDER BY c DESC LIMIT 2", "y|NULL|50;NULL|3|40"),
            ("TABLE t LIMIT 1, 2", "x|2|20;y|1|30"),
            ("(TABLE t) ORDER BY b, c LIMIT 1", "y|NULL|50"),
            ("VALUES ROW(1,'a'), ROW(2,'b')", "1|a;2|b"),
            (
                "SELECT * FROM (VALUES ROW(1,2), ROW(3,4)) AS v(x, y) WHERE x > 1",
                "3|4",
            ),
            ("SELECT column_1 FROM (VALUES ROW(1,2), ROW(3,4)) v", "2;4"),
            (
                "WITH q AS (VALUES ROW(1), ROW(2)) SELECT SUM(column_0) FROM q",
                "3",
            ),
            ("SELECT (VALUES ROW(5))", "5"),
        ],
    );
    let (names, _) = output(&mut s, "VALUES ROW(1, 2)");
    assert_eq!(names, ["column_0", "column_1"]);
    exec_all(
        &mut s,
        &[
            "CREATE TABLE one (x INT)",
            "INSERT INTO one VALUES ROW(1), ROW(2)",
            "INSERT INTO one TABLE one",
        ],
    );
    check(
        &mut s,
        &[
            ("SELECT x FROM one ORDER BY x", "1;1;2;2"),
            (
                "SELECT 1 IN (TABLE one), EXISTS (TABLE t), 3 IN (VALUES ROW(3))",
                "1|1|1",
            ),
        ],
    );
    assert_eq!(errno(&mut s, "VALUES ROW(1), ROW(1, 2)"), 1136);
    assert_eq!(errno(&mut s, "VALUES ROW()"), 3942);
}

#[test]
fn select_into_variables() {
    everywhere("into", |s| {
        sales(s);
        exec_ok(s, "SELECT a INTO @v1 FROM t ORDER BY c LIMIT 1");
        exec_ok(s, "SELECT 5, 6 INTO @p, @q");
        exec_ok(s, "SELECT SUM(c) FROM t INTO @s");
        check(s, &[("SELECT @v1, @p, @q, @s", "x|5|6|150")]);
        exec_ok(s, "TABLE t ORDER BY c DESC LIMIT 1 INTO @x, @y, @z");
        exec_ok(s, "SELECT a INTO @v1 FROM t WHERE c = -1");
        check(s, &[("SELECT @x, @y, @z, @v1", "y|NULL|50|x")]);
        assert_eq!(errno(s, "SELECT c INTO @v1 FROM t"), 1172);
        assert_eq!(errno(s, "SELECT a, b INTO @v1 FROM t LIMIT 1"), 1222);
    });
}

#[test]
fn order_by_position() {
    everywhere("positions", |s| {
        sales(s);
        check(
            s,
            &[
                ("SELECT c FROM t ORDER BY 1 DESC", "50;40;30;20;10"),
                ("SELECT c FROM t ORDER BY 1 DESC LIMIT 2", "50;40"),
                (
                    "SELECT * FROM t ORDER BY 3 DESC LIMIT 2",
                    "y|NULL|50;NULL|3|40",
                ),
                (
                    "SELECT a, c FROM t ORDER BY 2 DESC FOR UPDATE",
                    "y|50;NULL|40;y|30;x|20;x|10",
                ),
                ("SELECT c, c + 0 FROM t ORDER BY 2 DESC LIMIT 1", "50|50"),
            ],
        );
        assert_eq!(errno(s, "SELECT c FROM t ORDER BY 2"), 1054);
    });
}

// ---------------------------------------------------------------------------------------------
// Table definitions
// ---------------------------------------------------------------------------------------------

#[test]
fn serial_columns() {
    everywhere("serial", |s| {
        exec_all(
            s,
            &[
                "CREATE TABLE p (id SERIAL, n INT)",
                "INSERT INTO p (n) VALUES (1), (2)",
            ],
        );
        check(s, &[("SELECT id, n FROM p ORDER BY id", "1|1;2|2")]);
        assert_eq!(errno(s, "INSERT INTO p VALUES (1, 3)"), 1062);
    });
}

fn shaped(s: &mut Session) {
    exec_all(
        s,
        &[
            "CREATE TABLE parent (id INT PRIMARY KEY)",
            "INSERT INTO parent VALUES (1), (2)",
            "CREATE TABLE t (id INT NOT NULL, a INT DEFAULT 1, b VARCHAR(5), p INT, \
             UNIQUE KEY ub (b), KEY ka (a), CONSTRAINT c1 CHECK (a < 100), \
             FOREIGN KEY (p) REFERENCES parent (id))",
            "INSERT INTO t VALUES (1,2,'x',1), (2,3,'y',2), (3,3,'z',1)",
        ],
    );
}

fn moved_columns_hold(s: &mut Session) {
    check(
        s,
        &[
            (
                "SELECT * FROM t ORDER BY id",
                "NULL|1|2|NULL|x|7|1;NULL|2|3|NULL|y|7|2;NULL|3|3|NULL|z|7|1",
            ),
            ("SELECT id FROM t WHERE b = 'y'", "2"),
            ("SELECT id FROM t WHERE a = 3 ORDER BY id", "2;3"),
            ("SELECT id FROM t WHERE p = 1 ORDER BY id", "1;3"),
        ],
    );
    assert_eq!(errno(s, "INSERT INTO t (id, b) VALUES (4, 'x')"), 1062);
    assert_eq!(errno(s, "INSERT INTO t (id, p) VALUES (4, 9)"), 1452);
    assert_eq!(errno(s, "INSERT INTO t (id, a) VALUES (4, 200)"), 3819);
}

fn move_them(s: &mut Session) {
    exec_all(
        s,
        &[
            "ALTER TABLE t ADD COLUMN m INT AFTER id",
            "ALTER TABLE t ADD COLUMN f INT FIRST",
            "ALTER TABLE t MODIFY COLUMN m BIGINT AFTER a, ADD COLUMN q INT DEFAULT 7 AFTER b",
        ],
    );
}

#[test]
fn columns_first_and_after() {
    everywhere("after", |s| {
        shaped(s);
        move_them(s);
        moved_columns_hold(s);
        assert_eq!(errno(s, "ALTER TABLE t ADD COLUMN z INT AFTER nope"), 1054);
        // A failed statement leaves nothing behind.
        moved_columns_hold(s);
        exec_ok(s, "ALTER TABLE t CHANGE COLUMN q qq INT FIRST");
        check(
            s,
            &[("SELECT * FROM t WHERE id = 1", "7|NULL|1|2|NULL|x|1")],
        );
    });
}

#[test]
fn reshaped_tables_after_a_restart() {
    let dir = temp_dir("reshape_restart");
    {
        let mut s = Session::open(&dir).unwrap();
        shaped(&mut s);
        move_them(&mut s);
        exec_all(
            &mut s,
            &[
                "ALTER TABLE t ALTER COLUMN a SET DEFAULT 9",
                "ALTER TABLE t RENAME INDEX ka TO kb",
                "ALTER TABLE t ADD PRIMARY KEY (id)",
            ],
        );
    }
    let mut s = Session::open(&dir).unwrap();
    moved_columns_hold(&mut s);
    assert_eq!(errno(&mut s, "INSERT INTO t (id) VALUES (1)"), 1062);
    exec_ok(&mut s, "INSERT INTO t (id) VALUES (5)");
    check(&mut s, &[("SELECT a, q FROM t WHERE id = 5", "9|7")]);
    let created = text(&mut s, "SHOW CREATE TABLE t");
    for part in [
        "PRIMARY KEY (`id`)",
        "KEY `kb` (`a`)",
        "`a` int DEFAULT '9'",
    ] {
        assert!(created.contains(part), "{part} missing in {created}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn column_defaults_primary_keys_and_index_names() {
    everywhere("keys", |s| {
        shaped(s);
        exec_ok(s, "ALTER TABLE t ALTER a SET DEFAULT 9");
        exec_ok(s, "INSERT INTO t (id) VALUES (4)");
        check(s, &[("SELECT a FROM t WHERE id = 4", "9")]);
        assert_eq!(errno(s, "ALTER TABLE t ALTER nope SET DEFAULT 1"), 1054);
        assert_eq!(errno(s, "ALTER TABLE t ADD PRIMARY KEY (a)"), 1062);
        assert_eq!(errno(s, "ALTER TABLE t ADD PRIMARY KEY (b)"), 1138);
        assert_eq!(errno(s, "ALTER TABLE t ADD PRIMARY KEY (nope)"), 1072);
        exec_ok(s, "ALTER TABLE t ADD CONSTRAINT PRIMARY KEY (id)");
        assert_eq!(errno(s, "ALTER TABLE t ADD PRIMARY KEY (id)"), 1068);
        exec_ok(s, "ALTER TABLE t DROP PRIMARY KEY, ADD PRIMARY KEY (id, a)");
        check(s, &[("SELECT id FROM t ORDER BY id, a", "1;2;3;4")]);
        assert_eq!(errno(s, "ALTER TABLE t RENAME INDEX nope TO kc"), 1176);
        assert_eq!(errno(s, "ALTER TABLE t RENAME INDEX ka TO ub"), 1061);
        exec_ok(s, "ALTER TABLE t RENAME KEY ka TO kb");
        exec_ok(s, "ALTER TABLE t DROP INDEX kb");
    });
}

#[test]
fn create_table_like() {
    everywhere("like", |s| {
        shaped(s);
        exec_all(
            s,
            &[
                "CREATE TABLE l LIKE t",
                "CREATE TABLE l2 (LIKE t)",
                "CREATE TABLE IF NOT EXISTS l LIKE t",
            ],
        );
        check(s, &[("SELECT COUNT(*) FROM l", "0")]);
        // Keys, defaults and checks are copied; foreign keys are not.
        exec_ok(s, "INSERT INTO l (id, b, p) VALUES (1, 'x', 99)");
        check(s, &[("SELECT a FROM l", "1")]);
        assert_eq!(errno(s, "INSERT INTO l (id, b) VALUES (2, 'x')"), 1062);
        assert_eq!(errno(s, "INSERT INTO l (id, a) VALUES (2, 200)"), 3819);
        assert!(text(s, "SHOW CREATE TABLE l").contains("`l_chk_1`"));
        assert_eq!(errno(s, "CREATE TABLE l LIKE t"), 1050);
        assert_eq!(errno(s, "CREATE TABLE l3 LIKE nope"), 1146);
    });
}

#[test]
fn on_update_default_expressions_and_column_comments() {
    everywhere("extras", |s| {
        exec_all(
            s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, n INT COMMENT 'the n', \
                 u TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP, \
                 k VARCHAR(8) DEFAULT (CONCAT('k', 'ey')), x INT NOT NULL DEFAULT (1 + 1))",
                "INSERT INTO t (id, n) VALUES (1, 1), (2, 2), (3, 3)",
                "INSERT INTO t (id, k, x) VALUES (4, DEFAULT, DEFAULT)",
            ],
        );
        check(
            s,
            &[(
                "SELECT k, x, u IS NULL FROM t WHERE id IN (1, 4)",
                "key|2|1;key|2|1",
            )],
        );
        // A row that does not change keeps its timestamp.
        exec_ok(s, "UPDATE t SET n = n WHERE id = 1");
        check(s, &[("SELECT u IS NULL FROM t WHERE id = 1", "1")]);
        exec_ok(s, "UPDATE t SET n = 10 WHERE id = 1");
        // An assignment to the column wins.
        exec_ok(s, "UPDATE t SET n = 20, u = NULL WHERE id = 2");
        check(
            s,
            &[("SELECT u IS NULL FROM t WHERE id < 3 ORDER BY id", "0;1")],
        );
        exec_ok(
            s,
            "INSERT INTO t (id) VALUES (2) ON DUPLICATE KEY UPDATE n = 30",
        );
        exec_ok(
            s,
            "UPDATE t a JOIN t b ON a.id = b.id SET a.n = 40 WHERE a.id = 3",
        );
        check(
            s,
            &[(
                "SELECT u IS NULL FROM t WHERE id IN (2, 3) ORDER BY id",
                "0;0",
            )],
        );
        check(
            s,
            &[(
                "SELECT column_default, extra, column_comment FROM information_schema.columns \
                 WHERE table_name = 't' AND column_name IN ('n', 'u', 'x') \
                 ORDER BY ordinal_position",
                "NULL||the n;NULL|on update CURRENT_TIMESTAMP|;1 + 1|DEFAULT_GENERATED|",
            )],
        );
        exec_ok(s, "ALTER TABLE t ALTER x SET DEFAULT 5");
        exec_ok(s, "INSERT INTO t (id) VALUES (5)");
        check(s, &[("SELECT x FROM t WHERE id = 5", "5")]);
        assert_eq!(
            errno(s, "CREATE TABLE bad (a INT ON UPDATE CURRENT_TIMESTAMP)"),
            1294
        );
        assert_eq!(
            errno(
                s,
                "CREATE TABLE bad (a TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP)"
            ),
            1294
        );
    });
}

#[test]
fn column_attributes_survive_reopen_show_create_and_dump() {
    let dir = temp_dir("extras_reopen");
    {
        let mut s = Session::open(&dir).unwrap();
        exec_all(
            &mut s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, n INT COMMENT 'it''s n', \
                 u DATETIME(3) ON UPDATE CURRENT_TIMESTAMP(3), x INT DEFAULT (1 + 1))",
                "CREATE TABLE l LIKE t",
            ],
        );
    }
    let mut s = Session::open(&dir).unwrap();
    let parts = [
        "COMMENT 'it''s n'",
        "ON UPDATE CURRENT_TIMESTAMP(3)",
        "DEFAULT (1 + 1)",
    ];
    for table in ["t", "l"] {
        let created = text(&mut s, &format!("SHOW CREATE TABLE {table}"));
        for part in parts {
            assert!(created.contains(part), "{part} missing in {created}");
        }
    }
    drop(s);
    let dump = rustsql::export_logical_sql_from_dir(&dir).unwrap();
    let copy = temp_dir("extras_import");
    rustsql::import_logical_sql(&mut Session::open(&copy).unwrap(), &dump).unwrap();
    let mut s = Session::open(&copy).unwrap();
    let created = text(&mut s, "SHOW CREATE TABLE t");
    for part in parts {
        assert!(created.contains(part), "{part} missing in {created}");
    }
    exec_ok(&mut s, "INSERT INTO t (id) VALUES (1)");
    check(&mut s, &[("SELECT x FROM t", "2")]);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&copy);
}
