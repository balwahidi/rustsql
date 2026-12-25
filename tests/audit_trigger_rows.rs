//! `NEW.x` and `OLD.x` standing alone in the clauses of a query inside a trigger. The expected
//! results are those of MySQL 8.4.

use rustsql::{QueryOutput, Session, Value};

fn session() -> Session {
    let mut s = Session::new();
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20) COLLATE utf8mb4_general_ci, d DECIMAL(8,3), \
         dt DATETIME(3), e ENUM('x','y'), j JSON, bl BLOB, ub BIGINT UNSIGNED, nn INT NOT NULL)",
        "CREATE TABLE o (id INT PRIMARY KEY, n INT)",
        "CREATE TABLE lg (w VARCHAR(100))",
    ] {
        run(&mut s, sql);
    }
    s
}

fn run(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

/// The rows of a query, each as its values separated by commas.
fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    let QueryOutput::Rows { rows, .. } = run(s, sql) else {
        panic!("{sql}: no rows");
    };
    let text = |value: &Value| match value {
        Value::Null => "NULL".to_owned(),
        value => value.to_string(),
    };
    rows.iter()
        .map(|row| row.iter().map(text).collect::<Vec<_>>().join(","))
        .collect()
}

/// What the body of an `AFTER UPDATE` trigger writes into `lg`.
fn logged(body: &str) -> Vec<String> {
    let mut s = session();
    for sql in [
        "INSERT INTO o VALUES (1, 5), (2, 6), (3, 7)",
        "INSERT INTO t VALUES (1, 'S', 1.5, '2024-01-02 03:04:05.678', 'x', '{\"a\":1}', x'01ff', \
         18446744073709551615, 3)",
        &format!("CREATE TRIGGER tr AFTER UPDATE ON t FOR EACH ROW {body}"),
        "UPDATE t SET id = 2, s = 'S2', d = 2.125, dt = '2025-01-02 03:04:05.6', e = 'y', \
         j = '{\"c\":[1]}', bl = 'a', ub = 7, nn = 4",
    ] {
        run(&mut s, sql);
    }
    rows(&mut s, "SELECT w FROM lg ORDER BY w")
}

#[test]
fn a_select_list_can_be_a_column_of_the_row() {
    for (query, expected) in [
        ("SELECT NEW.s", &["S2"][..]),
        ("SELECT OLD.s AS q", &["S"]),
        ("SELECT NEW.s FROM o WHERE id < 3", &["S2", "S2"]),
        ("SELECT DISTINCT NEW.s FROM o", &["S2"]),
        ("SELECT NEW.s UNION SELECT OLD.s", &["S", "S2"]),
        (
            "SELECT id FROM o WHERE id <= NEW.id UNION ALL SELECT OLD.s FROM o",
            &["1", "2", "S", "S", "S"],
        ),
        (
            "SELECT s FROM (SELECT NEW.s UNION ALL SELECT OLD.s ORDER BY NEW.id, s LIMIT 1) q",
            &["S"],
        ),
        (
            "SELECT CONCAT(id, k) FROM (SELECT NEW.id, OLD.id k) q",
            &["21"],
        ),
        (
            "WITH c AS (SELECT NEW.id, OLD.s) SELECT CONCAT(id, s) FROM c",
            &["2S"],
        ),
        ("WITH c AS (SELECT 1 n) SELECT NEW.s FROM c", &["S2"]),
        (
            "WITH RECURSIVE c AS (SELECT NEW.id n UNION ALL SELECT n + 1 FROM c WHERE n < 4) \
             SELECT n FROM c",
            &["2", "3", "4"],
        ),
        ("SELECT (SELECT NEW.s)", &["S2"]),
        (
            "SELECT (SELECT OLD.s FROM o WHERE o.id = p.id) FROM o p",
            &["S", "S", "S"],
        ),
        ("SELECT p.id FROM o p WHERE p.id IN (SELECT NEW.id)", &["2"]),
        (
            "SELECT p.id FROM o p WHERE p.id = ANY (SELECT NEW.id UNION SELECT 3)",
            &["2", "3"],
        ),
        (
            "SELECT CONCAT(o.id, x.v) FROM o JOIN LATERAL (SELECT NEW.s v) x ON o.id = 1",
            &["1S2"],
        ),
        (
            "SELECT v FROM JSON_TABLE(NEW.j, '$.c[*]' COLUMNS (v INT PATH '$')) q",
            &["1"],
        ),
        ("VALUES ROW(NEW.s), ROW(OLD.s)", &["S", "S2"]),
    ] {
        let found = logged(&format!("INSERT INTO lg {query}"));
        assert_eq!(found, expected, "{query}");
    }
}

#[test]
fn the_row_can_stand_beside_groups_and_in_their_clauses() {
    for (query, expected) in [
        (
            "SELECT CONCAT(MAX(n), k) FROM (SELECT n, NEW.s k FROM o) q GROUP BY k",
            &["7S2"][..],
        ),
        ("SELECT a FROM (SELECT NEW.s a, MAX(n) FROM o) q", &["S2"]),
        ("SELECT COUNT(*) FROM o GROUP BY NEW.id", &["3"]),
        (
            "SELECT COUNT(*) FROM o GROUP BY NEW.id, id",
            &["1", "1", "1"],
        ),
        (
            "SELECT NEW.s FROM o GROUP BY id HAVING MAX(n) > 5",
            &["S2", "S2"],
        ),
        ("SELECT NEW.s FROM o GROUP BY 1", &["S2"]),
        (
            "SELECT NEW.id FROM o GROUP BY id WITH ROLLUP",
            &["2", "2", "2", "2"],
        ),
        ("SELECT id FROM o HAVING id = NEW.id", &["2"]),
        ("SELECT NEW.s FROM o HAVING NEW.id > 100", &[]),
        ("SELECT id FROM o ORDER BY NEW.id, id DESC LIMIT 1", &["3"]),
        ("SELECT NEW.s AS n FROM o ORDER BY n LIMIT 1", &["S2"]),
        (
            "SELECT GROUP_CONCAT(NEW.s ORDER BY NEW.id, o.id) FROM o",
            &["S2,S2,S2"],
        ),
        ("SELECT COUNT(DISTINCT NEW.id) FROM o", &["1"]),
        (
            "SELECT CONCAT(s, r) FROM (SELECT NEW.s, ROW_NUMBER() OVER (PARTITION BY NEW.id \
             ORDER BY OLD.s, id DESC) r FROM o) q WHERE r < 3",
            &["S21", "S22"],
        ),
    ] {
        let found = logged(&format!("INSERT INTO lg {query}"));
        assert_eq!(found, expected, "{query}");
    }
}

#[test]
fn a_selected_column_keeps_its_type() {
    for (column, expression, expected) in [
        ("NEW.d", "CONCAT(k, ',', k + 0)", "2.125,2.125"),
        ("OLD.dt", "k", "2024-01-02 03:04:05.678"),
        ("NEW.dt", "k", "2025-01-02 03:04:05.600"),
        ("NEW.e", "CONCAT(k, k + 0)", "y2"),
        ("NEW.j", "JSON_TYPE(k)", "OBJECT"),
        ("OLD.bl", "HEX(k)", "01FF"),
        ("OLD.ub", "k", "18446744073709551615"),
        ("NEW.s", "COLLATION(k)", "utf8mb4_general_ci"),
        ("NEW.s", "k = 's2'", "1"),
    ] {
        for from in ["", " FROM o LIMIT 1"] {
            let body =
                format!("INSERT INTO lg SELECT {expression} FROM (SELECT {column} k{from}) q");
            assert_eq!(logged(&body), [expected], "{body}");
        }
    }
}

#[test]
fn a_before_trigger_finds_null_in_a_column_that_takes_none() {
    for (body, expected) in [
        (
            "INSERT INTO lg SELECT COALESCE(k, 'none') FROM (SELECT NEW.nn k) q",
            "none",
        ),
        (
            "INSERT INTO lg SELECT COUNT(*) FROM (SELECT NEW.nn k) q WHERE k IS NULL",
            "1",
        ),
        ("INSERT INTO lg SELECT COUNT(NEW.nn) FROM o", "0"),
        (
            "INSERT INTO lg SELECT IFNULL(NEW.nn, 7) FROM o GROUP BY NEW.nn",
            "7",
        ),
    ] {
        let mut s = session();
        run(&mut s, "INSERT INTO o VALUES (1, 5)");
        run(
            &mut s,
            &format!(
                "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN {body}; \
                 SET NEW.nn = (SELECT IFNULL(NEW.nn, 5)); END"
            ),
        );
        run(
            &mut s,
            "INSERT INTO t (id, nn) VALUES (1, (SELECT n FROM o WHERE id = 0))",
        );
        assert_eq!(rows(&mut s, "SELECT w FROM lg"), [expected], "{body}");
        assert_eq!(rows(&mut s, "SELECT nn FROM t"), ["5"], "{body}");
    }
}

#[test]
fn other_statements_select_the_row_too() {
    for (body, expected) in [
        (
            "UPDATE o SET n = (SELECT OLD.id) WHERE id = (SELECT NEW.id)",
            &["1,5", "2,1", "3,7"][..],
        ),
        (
            "UPDATE o JOIN (SELECT NEW.id i) q ON o.id = q.i SET n = 9",
            &["1,5", "2,9", "3,7"],
        ),
        ("DELETE FROM o WHERE id = (SELECT NEW.id)", &["1,5", "3,7"]),
        (
            "INSERT INTO o SELECT NEW.id, 5 ON DUPLICATE KEY UPDATE n = n + OLD.id",
            &["1,5", "2,7", "3,7"],
        ),
        (
            "REPLACE INTO o SELECT NEW.id, OLD.id",
            &["1,5", "2,1", "3,7"],
        ),
        ("IF (SELECT NEW.s) = 'S2' THEN DELETE FROM o; END IF", &[]),
    ] {
        let mut s = session();
        run(&mut s, "INSERT INTO o VALUES (1, 5), (2, 6), (3, 7)");
        run(&mut s, "INSERT INTO t (id, s, nn) VALUES (1, 'S', 1)");
        run(
            &mut s,
            &format!("CREATE TRIGGER tr AFTER UPDATE ON t FOR EACH ROW {body}"),
        );
        run(&mut s, "UPDATE t SET id = 2, s = 'S2'");
        assert_eq!(
            rows(&mut s, "SELECT * FROM o ORDER BY id"),
            expected,
            "{body}"
        );
    }
    let mut s = session();
    let error = s
        .execute_one("CREATE TRIGGER tr AFTER UPDATE ON t FOR EACH ROW INSERT INTO lg SELECT new.x")
        .unwrap_err();
    assert_eq!(
        (error.errno, error.message.as_str()),
        (1054, "Unknown column 'x' in 'NEW'")
    );
}

#[test]
fn a_rollup_groups_by_its_own_column_of_a_name() {
    let mut s = session();
    run(&mut s, "INSERT INTO o VALUES (1, 5), (2, 6)");
    run(&mut s, "CREATE TABLE p (id INT PRIMARY KEY)");
    run(&mut s, "INSERT INTO p VALUES (8), (9)");
    let sql = "SELECT (SELECT p.id FROM o GROUP BY id WITH ROLLUP LIMIT 1) FROM p ORDER BY p.id";
    assert_eq!(rows(&mut s, sql), ["8", "9"]);
    let sql = "SELECT o.id FROM o GROUP BY id WITH ROLLUP";
    assert_eq!(rows(&mut s, sql), ["1", "2", "NULL"]);
}
