//! Conditions, constants and results that once differed from MySQL. All expected results come from
//! MySQL 8.4.

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

fn session(catalog: &SharedCatalog, database: Option<&str>) -> Session {
    let config = SessionConfig {
        database: database.map(str::to_owned),
        max_sql_bytes: 1 << 20,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, catalog.clone())
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("x{digits}")
}

fn text(value: &Value) -> String {
    match value {
        Value::Bytes(bytes) => hex(bytes),
        Value::Bit { value, width } => {
            hex(&value.to_be_bytes()[8 - usize::from(width.div_ceil(8))..])
        }
        value => value.to_string(),
    }
}

/// Runs a statement and joins the values with `|` and the rows with `;`, or gives `E<errno>`.
fn run(session: &mut Session, sql: &str) -> String {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| row.iter().map(text).collect::<Vec<_>>().join("|"))
            .collect::<Vec<_>>()
            .join(";"),
        Ok(QueryOutput::Exec { affected_rows, .. }) => format!("OK {affected_rows}"),
        Err(e) => format!("E{}", e.errno),
    }
}

/// Runs statements in a new database and compares every result.
fn check(cases: &[(&str, &str)]) {
    let catalog = SharedCatalog::new();
    run(
        &mut session(&catalog, None),
        "CREATE DATABASE IF NOT EXISTS app COLLATE utf8mb4_0900_ai_ci",
    );
    let mut session = session(&catalog, Some("app"));
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(sql, expected)| {
            let got = run(&mut session, sql);
            (got != *expected).then(|| format!("{sql}\n  MySQL:   {expected}\n  RustSQL: {got}"))
        })
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn a_condition_is_evaluated_as_far_as_needed() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(20), c VARCHAR(5), d DATE, h DATETIME, tm TIME, y YEAR, bi BIGINT, n INT DEFAULT 0)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,2,2,'2','x','2024-01-01','2024-01-01 10:00:00','10:00:00',2024,1,0),(2,1,3,'1x','y','2023-12-31','2023-12-31 23:59:59','00:00:01',2023,2,0),(3,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,0)",
            "OK 3",
        ),
        (
            "CREATE TABLE t2 (id INT PRIMARY KEY, a INT, d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO t2 VALUES (1,2,'2024-01-01'),(2,1,NULL)",
            "OK 2",
        ),
        ("UPDATE t SET n = n + 1 WHERE a = 5 AND s = 2", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE s = 2 AND a = 5", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE s = 2 AND a > 5", "E1292"),
        (
            "UPDATE t SET n = n + 1 WHERE s = 2 AND a = b AND a = 7",
            "OK 0",
        ),
        ("UPDATE t SET n = n + 1 WHERE s = 2 AND c = 'q'", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE id > 0 OR s = 2", "OK 3"),
        ("UPDATE t SET n = n + 1 WHERE s = 2 OR id > 0", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE (s = 2) AND 0", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE (s = 2) OR 1", "OK 3"),
        ("UPDATE t SET n = n + 1 WHERE (s = 2) AND NULL", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE NOT ((s = 2) AND 0)", "OK 3"),
        ("UPDATE t SET n = n + 1 WHERE s = 2 AND id IS NULL", "OK 0"),
        (
            "UPDATE t SET n = n + 1 WHERE a = 9 OR (s = 2 AND a = 5)",
            "OK 0",
        ),
        (
            "UPDATE t SET n = n + 1 WHERE NOT (s = 2 AND a = 5)",
            "E1292",
        ),
        ("UPDATE t SET n = n + 1 WHERE a AND s", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE IF(id > 5, s = 2, 0)", "OK 0"),
        (
            "UPDATE t SET n = n + 1 WHERE CASE WHEN id > 5 THEN s = 2 END",
            "OK 0",
        ),
        ("DELETE FROM t WHERE a = 5 AND s = 2", "OK 0"),
        (
            "UPDATE t JOIN t2 ON t2.id = t.id SET t.n = 9 WHERE t.a = 5 AND t.s = 2",
            "OK 0",
        ),
        (
            "UPDATE t JOIN t2 ON t2.id = t.id SET t.n = 9 WHERE t.s = 2 AND t.a > 5",
            "E1292",
        ),
        ("SELECT id FROM t WHERE a = 5 AND s = 2 FOR UPDATE", ""),
        ("SELECT id, n FROM t ORDER BY id", "1|3;2|3;3|3"),
        ("SELECT id FROM t WHERE s = 2 AND a = 5", ""),
        ("SHOW WARNINGS", ""),
        ("SELECT id FROM t WHERE s ORDER BY id", "1;2"),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect DOUBLE value: '1x'",
        ),
    ]);
}

#[test]
fn coalesce_and_greatest_are_read_as_numbers_quietly() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(20), c VARCHAR(5), d DATE, h DATETIME, tm TIME, y YEAR, bi BIGINT, n INT DEFAULT 0)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,2,2,'2','x','2024-01-01','2024-01-01 10:00:00','10:00:00',2024,1,0),(2,1,3,'1x','y','2023-12-31','2023-12-31 23:59:59','00:00:01',2023,2,0),(3,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,0)",
            "OK 3",
        ),
        (
            "CREATE TABLE t2 (id INT PRIMARY KEY, a INT, d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO t2 VALUES (1,2,'2024-01-01'),(2,1,NULL)",
            "OK 2",
        ),
        ("UPDATE t SET n = n + 1 WHERE COALESCE(s, 0) = 2", "OK 1"),
        ("UPDATE t SET n = n + 1 WHERE COALESCE(s, 0)", "OK 2"),
        ("UPDATE t SET n = n + 1 WHERE IFNULL(s, 'q') = 2", "OK 1"),
        ("UPDATE t SET n = n + 1 WHERE GREATEST(s, 1) = 2", "OK 1"),
        ("UPDATE t SET n = n + 1 WHERE GREATEST(s, 1) + 0", "OK 2"),
        (
            "UPDATE t SET n = n + 1 WHERE LEAST(s, 9) BETWEEN 2 AND 3",
            "OK 1",
        ),
        (
            "UPDATE t SET n = n + 1 WHERE s NOT IN (SELECT a FROM t2)",
            "OK 0",
        ),
        (
            "UPDATE t SET n = n + 1 WHERE s IN (SELECT a FROM t2)",
            "E1292",
        ),
        ("UPDATE t SET n = n + 1 WHERE (s = 2) IS NULL", "OK 1"),
        ("UPDATE t SET n = n + 1 WHERE ('z' = 1) IS NULL", "OK 0"),
        (
            "UPDATE t SET n = n + 1 WHERE (s BETWEEN 1 AND 2) IS NULL",
            "E1292",
        ),
        ("UPDATE t SET n = n + 1 WHERE IF(1, s, 0) = 2", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE CONCAT(s) = 2", "E1292"),
        ("SELECT id, n FROM t ORDER BY id", "1|6;2|2;3|1"),
        (
            "SELECT id, COALESCE(s, 0) + 0, IF(COALESCE(s, 0), 1, 2), -GREATEST(s, 0), ROUND(LEAST(s, 9)) FROM t ORDER BY id",
            "1|2|1|-2|2;2|1|1|-1|1;3|0|2|NULL|NULL",
        ),
        ("SHOW WARNINGS", ""),
    ]);
}

#[test]
fn constants_next_to_a_column_are_converted_once() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(20), c VARCHAR(5), d DATE, h DATETIME, tm TIME, y YEAR, bi BIGINT, n INT DEFAULT 0)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,2,2,'2','x','2024-01-01','2024-01-01 10:00:00','10:00:00',2024,1,0),(2,1,3,'1x','y','2023-12-31','2023-12-31 23:59:59','00:00:01',2023,2,0),(3,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,0)",
            "OK 3",
        ),
        (
            "CREATE TABLE t2 (id INT PRIMARY KEY, a INT, d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO t2 VALUES (1,2,'2024-01-01'),(2,1,NULL)",
            "OK 2",
        ),
        ("UPDATE t SET n = n + 1 WHERE a = 'z'", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE a = 'z' AND 0", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE a = 'z' OR 1", "OK 3"),
        ("UPDATE t SET n = n + 1 WHERE id < 0 AND a = 'z'", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE IF(1, 1, a = 'z')", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE id > 0 OR a = '1x'", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE a IN ('z', 'y')", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE a = '1.5'", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE y = 'z'", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d = 1", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d = 1 OR 1", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE 0 AND d = 1", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d IN (1, 2)", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d = (SELECT 1)", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d BETWEEN 1 AND 2", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE tm = 99999999", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE h > 'abc'", "E1292"),
        ("UPDATE t SET n = n + 1 WHERE d = a", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE d IN (a, 5)", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE 1 IN (d, 1)", "OK 3"),
        (
            "UPDATE t SET n = n + 1 WHERE CASE d WHEN 1 THEN 1 END",
            "OK 0",
        ),
        (
            "UPDATE t SET n = n + 1 WHERE d NOT IN (SELECT a FROM t2)",
            "OK 2",
        ),
        ("UPDATE t SET n = n + 1 WHERE DATE(h) = 1", "OK 0"),
        ("UPDATE t SET n = n + 1 WHERE DATE(h) = 'z'", "E1292"),
        ("SELECT id, n FROM t ORDER BY id", "1|3;2|3;3|2"),
        ("CREATE TABLE e LIKE t", "OK 0"),
        ("UPDATE e SET n = 1 WHERE a = 'z'", "E1292"),
        ("UPDATE e SET n = 1 WHERE d = 5", "E1292"),
        ("UPDATE e SET n = 1 WHERE 'z'", "E1292"),
        ("UPDATE e SET n = 1 WHERE NULL AND 'z'", "OK 0"),
        ("UPDATE e SET n = 1 WHERE a BETWEEN 'z' AND 1", "OK 0"),
        ("UPDATE e SET n = (a = 'z')", "OK 0"),
        ("SELECT 1 FROM e WHERE d = 5 OR a = 'z'", ""),
        (
            "SHOW WARNINGS",
            "Warning|1292|Incorrect date value: '5' for column 'd' at row 1;Warning|1292|Truncated incorrect DOUBLE value: 'z'",
        ),
        ("SELECT 1 FROM e WHERE d = 'z'", "E1525"),
        ("SELECT d < '2024-02-30' FROM e", "E1525"),
        ("SELECT 1 FROM e WHERE NOW() = 'z'", "E1525"),
        ("SELECT id, a = 'z' FROM t ORDER BY id", "1|0;2|0;3|NULL"),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect DOUBLE value: 'z'",
        ),
        (
            "SELECT id FROM t WHERE d > 20241301 OR a = 'z' ORDER BY id",
            "",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Incorrect date value: '20241301' for column 'd' at row 1;Warning|1292|Truncated incorrect DOUBLE value: 'z'",
        ),
        ("UPDATE IGNORE t SET n = 0 WHERE a = 'z' OR id = 1", "OK 1"),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect DOUBLE value: 'z'",
        ),
        (
            "SELECT id, d > 20241301, d < 20241301, d <> 1, d > 1, d < -5, d < 1.5, h > 20241301, h < 20240101250000, DATE(h) < 20241301 FROM t ORDER BY id",
            "1|0|1|1|1|0|0|1|1|1;2|0|1|1|1|0|0|1|1|1;3|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL",
        ),
        ("SELECT id FROM t WHERE d < 20241301 ORDER BY id", "1;2"),
        ("SELECT id FROM t WHERE d > 20230230 ORDER BY id", "1;2"),
    ]);
}

#[test]
fn dates_with_zeros_have_a_place_among_dates() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, bi BIGINT, s VARCHAR(20), a INT, f DOUBLE, dc DECIMAL(5,2))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','2024-01-01 10:00:00','10:00:00',1,'1',1,1,1),(2,'2023-12-31','2023-12-31 23:59:59','00:00:01',2,'1x',1,1,1),(3,'2010-01-01','2010-01-01','00:00:00',3,'2',2,2,2),(4,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL),(5,'2024-02-01','2024-02-01','01:00:00',5,'1.0',1,1.5,1.5),(6,'2025-01-01','2025-01-01','01:00:00',6,'01',1,1,1)",
            "OK 6",
        ),
        ("SELECT id FROM t WHERE d = '0000-00-00' ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE d > '0000-00-00' ORDER BY id",
            "1;2;3;5;6",
        ),
        (
            "SELECT id FROM t WHERE d > '2024-00-00' ORDER BY id",
            "1;5;6",
        ),
        (
            "SELECT id FROM t WHERE d > '2024-01-00' ORDER BY id",
            "1;5;6",
        ),
        ("SELECT id FROM t WHERE h > '2024-02-00' ORDER BY id", "5;6"),
        (
            "SELECT id FROM t WHERE d > '0000-01-01' ORDER BY id",
            "1;2;3;5;6",
        ),
        (
            "SELECT id FROM t WHERE d > '10:00:00' ORDER BY id",
            "1;2;3;5;6",
        ),
        (
            "SELECT id FROM t WHERE d BETWEEN '2024-00-00' AND '2025-00-00' ORDER BY id",
            "1;5",
        ),
        (
            "SELECT id FROM t WHERE d IN ('0000-00-00', '2024-01-01') ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE d = '2024-02-30' ORDER BY id",
            "E1525",
        ),
        (
            "SELECT id FROM t WHERE d < '2024-02-31' ORDER BY id",
            "E1525",
        ),
        ("SELECT id FROM t WHERE d > 20240000 ORDER BY id", "1;5;6"),
        ("SELECT id FROM t WHERE d > 20240100 ORDER BY id", "1;5;6"),
        ("SELECT id FROM t WHERE d > 0 ORDER BY id", "1;2;3;5;6"),
        (
            "SELECT id FROM t WHERE DATE(h) > '2024-00-00' ORDER BY id",
            "1;5;6",
        ),
        (
            "SELECT id FROM t WHERE DATE(h) = '0000-00-00' ORDER BY id",
            "",
        ),
        ("SELECT id FROM t WHERE d = b'1'", "E1525"),
        (
            "SELECT id FROM t WHERE (a, id) IN (('1x', 1), ('2', 3)) ORDER BY id",
            "1;3",
        ),
        (
            "SELECT id FROM t WHERE (f, id) IN ((1.5, 5), ('1', 1)) ORDER BY id",
            "1;5",
        ),
        (
            "SELECT id FROM t WHERE (dc, id) IN ((1.5, 5), ('1', 1)) ORDER BY id",
            "1;5",
        ),
        (
            "SELECT id FROM t WHERE (d, id) IN (('2024-01-01', 1), (20240201, 5)) ORDER BY id",
            "1;5",
        ),
        (
            "SELECT id FROM t WHERE (tm, id) IN (('10:00', 1), (100, 5)) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE (1, a) IN ((s, 1), (s, 2)) ORDER BY id",
            "1;2;5;6",
        ),
        ("SELECT id FROM t WHERE s = b'110001' ORDER BY id", "1"),
        ("SELECT id FROM t WHERE s = x'31' ORDER BY id", "1"),
        (
            "SELECT id FROM t WHERE s IN (b'110001', 'q') ORDER BY id",
            "1",
        ),
        ("SELECT id FROM t WHERE s > b'110001' ORDER BY id", "2;3;5"),
        (
            "SELECT id FROM t WHERE s BETWEEN b'110001' AND b'110010' ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id, s = b'110001', CONCAT(s) = b'110001', s + 0 = b'1', b'1' = '1' FROM t ORDER BY id",
            "1|1|1|1|0;2|0|0|1|0;3|0|0|0|0;4|NULL|NULL|NULL|0;5|0|0|1|0;6|0|0|1|0",
        ),
        ("CREATE INDEX kd ON t (d)", "OK 0"),
        (
            "SELECT id FROM t WHERE d > '2024-00-00' ORDER BY id",
            "1;5;6",
        ),
        ("SELECT id FROM t WHERE d > 20240000 ORDER BY id", "1;5;6"),
        ("SELECT id FROM t WHERE d = 20240101100000 ORDER BY id", "1"),
        ("SELECT id FROM t WHERE d = 20240101.5 ORDER BY id", "1"),
        (
            "SELECT id FROM t WHERE d < 20240101100000 ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM t WHERE d < '2024-01-01 10:00:00' ORDER BY id",
            "1;2;3",
        ),
    ]);
}

#[test]
fn bit_literals_are_binary_strings() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(10), bt BIT(12) DEFAULT b'101', KEY (s))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'1',b'1'),(2,'2',b'111100001111'),(3,'10',DEFAULT)",
            "OK 3",
        ),
        (
            "SELECT id, s = b'110001', s > b'110001', b'1' = '1', b'1' + 0, b'100000001', LENGTH(b'100000001'), HEX(b''), b'1' & 3 FROM t ORDER BY id",
            "1|1|0|0|1|x0101|2||1;2|0|1|0|1|x0101|2||1;3|0|1|0|1|x0101|2||1",
        ),
        ("SELECT id FROM t WHERE s = b'110001'", "1"),
        ("SELECT id FROM t WHERE s IN (b'110001', 'q')", "1"),
        ("SELECT id FROM t WHERE bt = b'101'", "3"),
        ("SELECT id FROM t WHERE bt IN (b'1', 5) ORDER BY id", "1;3"),
        ("SELECT id, bt + 0 FROM t ORDER BY id", "1|1;2|3855;3|5"),
        (
            "SELECT CONV(b'101', 10, 2), CAST(b'1111' AS SIGNED), HEX(CONCAT(b'110001', 'a')), -b'11', b'11' DIV 2",
            "101|15|3161|-3|1",
        ),
        ("CREATE TABLE u SELECT b'110001' x, 1 y", "OK 1"),
        (
            "SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_NAME = 'u' AND TABLE_SCHEMA = DATABASE() ORDER BY ORDINAL_POSITION",
            "varbinary(1);int",
        ),
        (
            "SELECT LENGTH(b'11111111111111111111111111111111111111111111111111111111111111111')",
            "9",
        ),
    ]);
}

#[test]
fn a_limit_stops_at_the_last_row() {
    check(&[
        (
            "CREATE TABLE t (id INT, g INT, s VARCHAR(10), PRIMARY KEY (g, id), KEY (s))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,'2'),(2,1,'1x'),(3,2,'2'),(4,0,'2'),(5,3,'z')",
            "OK 5",
        ),
        (
            "UPDATE t SET s = 'a' WHERE s = 2 ORDER BY g LIMIT 2",
            "OK 2",
        ),
        (
            "SELECT * FROM t ORDER BY g, id",
            "4|0|a;1|1|a;2|1|1x;3|2|2;5|3|z",
        ),
        (
            "UPDATE t SET s = 'a' WHERE s = 2 ORDER BY g, id LIMIT 2",
            "E1292",
        ),
        (
            "SELECT * FROM t ORDER BY g, id",
            "4|0|a;1|1|a;2|1|1x;3|2|2;5|3|z",
        ),
        ("UPDATE t SET s = 'b' WHERE s = 2 LIMIT 1", "E1292"),
        (
            "SELECT * FROM t ORDER BY g, id",
            "4|0|a;1|1|a;2|1|1x;3|2|2;5|3|z",
        ),
        ("DELETE FROM t WHERE s < 1 ORDER BY g LIMIT 1", "E1292"),
        (
            "SELECT * FROM t ORDER BY g, id",
            "4|0|a;1|1|a;2|1|1x;3|2|2;5|3|z",
        ),
        (
            "DELETE FROM t WHERE g >= 0 ORDER BY g DESC, id LIMIT 1",
            "OK 1",
        ),
        ("SELECT * FROM t ORDER BY g, id", "4|0|a;1|1|a;2|1|1x;3|2|2"),
        ("DELETE FROM t WHERE s > 'a' ORDER BY g, id LIMIT 1", "OK 0"),
        ("SELECT * FROM t ORDER BY g, id", "4|0|a;1|1|a;2|1|1x;3|2|2"),
        (
            "CREATE TABLE p (id INT, v INT, PRIMARY KEY (id DESC))",
            "OK 0",
        ),
        ("INSERT INTO p VALUES (1,1),(2,2),(3,3),(4,4)", "OK 4"),
        ("DELETE FROM p ORDER BY id LIMIT 1", "OK 1"),
        ("SELECT * FROM p ORDER BY id", "2|2;3|3;4|4"),
        ("BEGIN", "OK 0"),
        ("INSERT INTO p VALUES (0,0),(9,9)", "OK 2"),
        ("DELETE FROM p ORDER BY id LIMIT 2", "OK 2"),
        ("SELECT * FROM p ORDER BY id", "3|3;4|4;9|9"),
        (
            "UPDATE p SET v = -1 WHERE v > 2 ORDER BY id LIMIT 1",
            "OK 1",
        ),
        ("SELECT * FROM p ORDER BY id", "3|-1;4|4;9|9"),
        ("COMMIT", "OK 0"),
    ]);
}

#[test]
fn computed_dates_are_numbers_and_constant_subqueries_are_constants() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(30), d DATE, h DATETIME, tm TIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-02','2024-01-02','2024-01-02 10:00:00','09:00:00'),(2,'10:00:00','2023-12-31','2023-12-31 23:59:59','00:00:01'),(3,'2024-01-02 03:04:05',NULL,NULL,NULL)",
            "OK 3",
        ),
        (
            "SELECT DATE_ADD('2024-01-02', INTERVAL 1 DAY) >= 20240103, DATE_ADD('2024-01-02', INTERVAL 1 DAY) = 20240103, DATE_ADD('2024-01-02', INTERVAL 1 DAY) + 0, DATE_ADD('2024-01-02', INTERVAL 1 DAY) < 20240104",
            "1|1|20240103|1",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT DATE_ADD('2024-01-02', INTERVAL 1 HOUR) + 0, DATE_ADD('2024-01-02', INTERVAL 1 HOUR) = 20240102010000, DATE_ADD('2024-01-02', INTERVAL 1 HOUR) > 20240102",
            "20240102010000|1|1",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT ADDTIME('10:00:00', '1:00:00') + 0, ADDTIME('10:00:00', '1:00:00') = 110000, ADDTIME('10:00:00', '1:00:00') > 100000, SUBTIME('2024-01-02 10:00:00', '1:00:00') + 0, ADDTIME('10:00:00.5', '1') + 0",
            "110000|1|1|20240102090000|100001.5",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT STR_TO_DATE('2024-01-02', '%Y-%m-%d') + 0, STR_TO_DATE(CONCAT('2024-01-02', ''), '%Y-%m-%d') = 20240102",
            "20240102|1",
        ),
        (
            "SELECT DATE_ADD('2024-01-02', INTERVAL 1 DAY) * 1, -DATE_ADD('2024-01-02', INTERVAL 1 DAY), DATE_ADD('2024-01-02', INTERVAL 1 DAY) DIV 1, DATE_ADD('2024-01-02', INTERVAL 1 DAY) % 100, DATE_ADD('2024-01-02', INTERVAL 1 DAY) | 0, ROUND(DATE_ADD('2024-01-02', INTERVAL 1 DAY), -2), ABS(DATE_ADD('2024-01-02', INTERVAL 1 DAY)), DATE_ADD('2024-01-02', INTERVAL 1 DAY) IS TRUE, IF(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 1, 0), DATE_ADD('2024-01-02', INTERVAL 1 DAY) AND 1",
            "20240103|-20240103|20240103|3|20240103|20240100|20240103|1|1|1",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT id, DATE_ADD(s, INTERVAL 1 DAY) + 0, DATE_ADD(s, INTERVAL 1 DAY) > 20240101, ADDTIME(s, '1:0:0') + 0, ADDTIME(s, '1:0:0') > 20240101 FROM t ORDER BY id",
            "1|20240103|1|12024|0;2|NULL|NULL|110000|0;3|20240103030405|1|20240102040405|1",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect time value: '2024-01-02';Warning|1292|Truncated incorrect time value: '2024-01-02';Warning|1292|Incorrect datetime value: '10:00:00';Warning|1292|Incorrect datetime value: '10:00:00'",
        ),
        (
            "SELECT id FROM t WHERE DATE_ADD(s, INTERVAL 1 DAY) = 20240103 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE DATE_ADD(s, INTERVAL 1 DAY) BETWEEN 20240101 AND 20240103 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE DATE_ADD(s, INTERVAL 1 DAY) IN (20240103, 5) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE ADDTIME(s, '1:00:00') = 110000 ORDER BY id",
            "2",
        ),
        (
            "SELECT DATE_ADD('2024-01-02', INTERVAL 1 DAY) = DATE('2024-01-03'), DATE_ADD('2024-01-02', INTERVAL 1 DAY) = '2024-01-03', DATE_ADD('2024-01-02', INTERVAL 1 DAY) = '2024-1-3', DATE_ADD('2024-01-02', INTERVAL 1 DAY) > '2024-1-3', DATE_ADD('2024-01-02', INTERVAL 1 DAY) = '20240103'",
            "1|1|0|0|0",
        ),
        (
            "SELECT GREATEST(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 5), LEAST(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 5), COALESCE(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 5) + 0, SUM(DATE_ADD('2024-01-02', INTERVAL 1 DAY)), AVG(DATE_ADD('2024-01-02', INTERVAL 1 DAY)), MAX(DATE_ADD('2024-01-02', INTERVAL 1 DAY)) + 0",
            "5|2024-01-03|2024|20240103|20240103|2024",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT IFNULL(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 1) + 0, (SELECT DATE_ADD('2024-01-02', INTERVAL 1 DAY)) + 0, x + 0, x = 20240103 FROM (SELECT DATE_ADD('2024-01-02', INTERVAL 1 DAY) x) q",
            "2024|20240103|2024|0",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect DOUBLE value: '2024-01-03';Warning|1292|Truncated incorrect DOUBLE value: '2024-01-03'",
        ),
        (
            "SELECT CAST(DATE_ADD('2024-01-02', INTERVAL 1 DAY) AS SIGNED), CAST(DATE_ADD('2024-01-02', INTERVAL 1 DAY) AS DECIMAL(20,2)), CAST(DATE_ADD('2024-01-02', INTERVAL 1 DAY) AS DOUBLE), CONCAT(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 'x'), LENGTH(DATE_ADD('2024-01-02', INTERVAL 1 HOUR))",
            "2024|20240103.00|20240103|2024-01-03x|19",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect INTEGER value: '2024-01-03'",
        ),
        (
            "SELECT 20240103 = DATE_ADD('2024-01-02', INTERVAL 1 DAY), 20240103 IN (DATE_ADD('2024-01-02', INTERVAL 1 DAY)), 20240103 IN (DATE_ADD('2024-01-02', INTERVAL 1 DAY), 6), CASE DATE_ADD('2024-01-02', INTERVAL 1 DAY) WHEN 20240103 THEN 'y' ELSE 'n' END, NULLIF(DATE_ADD('2024-01-02', INTERVAL 1 DAY), 20240103), 20240103.0 = DATE_ADD('2024-01-02', INTERVAL 1 DAY), 20240103e0 = DATE_ADD('2024-01-02', INTERVAL 1 DAY)",
            "1|1|1|y|NULL|1|1",
        ),
        ("SHOW WARNINGS", ""),
        (
            "SELECT id FROM t WHERE tm = (SELECT '9:00') ORDER BY id",
            "1",
        ),
        (
            "SELECT id, tm = (SELECT '9:00'), tm > (SELECT '9:00'), tm IN (SELECT '9:00'), tm = (SELECT CONCAT('9:', '00')), tm = CONCAT('9:','00'), tm <=> (SELECT '9:00'), d = (SELECT '2024-1-2'), h > (SELECT '2024-1-2'), tm = (SELECT 90000), (SELECT '9:00') = tm, tm BETWEEN (SELECT '8:0:0') AND (SELECT '9:00') FROM t ORDER BY id",
            "1|1|0|1|1|1|1|1|1|1|1|1;2|0|0|0|0|0|0|0|0|0|0|0;3|NULL|NULL|NULL|NULL|NULL|0|NULL|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id FROM t WHERE tm > (SELECT '9:00') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm = (SELECT MAX('9:00')) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm = (SELECT x.s FROM t x WHERE x.id = 2) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm = (SELECT '9:00' FROM t x WHERE x.id = t.id) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm < ALL (SELECT '9:00') ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t WHERE tm <= ANY (SELECT '9:00') ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) = (SELECT '10:0:0') ORDER BY id",
            "",
        ),
        ("SELECT id FROM t WHERE TIME(h) = '10:0:0' ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE tm = (SELECT x.s FROM t x WHERE x.id = 2) OR tm IN (SELECT s FROM t) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm = ANY (SELECT s FROM t) OR tm IN (SELECT '9:00') ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE d IN (20240102100000, 20240105) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE d IN (20240102100000, NULL) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE d IN (20240102100000, '01') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE COALESCE(s, 'q') DIV 1 = 2024 ORDER BY id",
            "1;3",
        ),
        (
            "UPDATE t SET h = NULL WHERE COALESCE(s, 'q') DIV 1 = 2024 AND DATE_ADD(s, INTERVAL 1 DAY) > 20240101",
            "OK 1",
        ),
        (
            "UPDATE t SET h = NULL WHERE id < 3 AND (DATE_ADD('2024-01-02', INTERVAL id DAY) | 0) = 20240103",
            "OK 0",
        ),
        (
            "SELECT DATE_ADD('2024-01-02 10:00:00.123456', INTERVAL 1 DAY) * 1.5, SUM(DATE_ADD('2024-01-02 10:00:00.12', INTERVAL 1 DAY)), -DATE_ADD('2024-01-02', INTERVAL 1 DAY), DATE_ADD('2024-01-02', INTERVAL 1 DAY) % 7, DATE_ADD('2024-01-02', INTERVAL 1 DAY) / 7, CAST(DATE_ADD('2024-01-02 10:00:00.12', INTERVAL 1 DAY) AS DECIMAL(20,3))",
            "30360154650000.188|20240103100000.12|-20240103|2|2891443.285714286|20240103100000.120",
        ),
    ]);
}

#[test]
fn clauses_without_from_and_aggregates_as_keys() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,10,'x'),(2,1,20,'y'),(3,2,30,'z')",
            "OK 3",
        ),
        ("SELECT id FROM t ORDER BY SUM(b)", "E3029"),
        ("SELECT id FROM t ORDER BY a, SUM(b)", "E3029"),
        ("SELECT id FROM t GROUP BY id ORDER BY SUM(b) DESC", "3;2;1"),
        ("SELECT MAX(id) FROM t ORDER BY SUM(b)", "3"),
        ("SELECT MAX(id) FROM t ORDER BY (SELECT SUM(t.b))", "3"),
        ("SELECT id FROM t ORDER BY (SELECT SUM(t.b))", "E3029"),
        (
            "SELECT 1 FROM t ORDER BY a, (SELECT SUM(t.b) FROM t x LIMIT 1)",
            "E3029",
        ),
        (
            "SELECT 1 FROM t HAVING COUNT(*) > 1 ORDER BY (SELECT SUM(t.b))",
            "1",
        ),
        (
            "SELECT id FROM t ORDER BY (SELECT SUM(x.b) FROM t x), id",
            "1;2;3",
        ),
        (
            "SELECT id FROM t ORDER BY (SELECT SUM(x.b + t.a) FROM t x) DESC, id",
            "3;1;2",
        ),
        (
            "SELECT id FROM t ORDER BY ROW_NUMBER() OVER (ORDER BY b DESC)",
            "3;2;1",
        ),
        ("SELECT (SELECT SUM(t.b)) g FROM t ORDER BY g", "60"),
        (
            "SELECT (SELECT SUM(t.b)) g, a + 1 z FROM t GROUP BY z, g",
            "E1056",
        ),
        (
            "SELECT EXISTS (SELECT 1 HAVING SUM(t.b) > 1) g FROM t GROUP BY g",
            "E1056",
        ),
        (
            "SELECT 1 + (SELECT COUNT(t.b)) g FROM t GROUP BY g",
            "E1056",
        ),
        ("SELECT (SELECT SUM(t.b)) FROM t GROUP BY 1", "E1056"),
        (
            "SELECT (SELECT SUM(x.b) FROM t x WHERE x.a = t.a) g, COUNT(*) FROM t GROUP BY g ORDER BY g",
            "30|3",
        ),
        (
            "SELECT a, EXISTS (SELECT 1 HAVING SUM(t.b) > 30) g FROM t GROUP BY a ORDER BY a",
            "1|0;2|0",
        ),
        ("SELECT 1 x HAVING x > 0", "1"),
        ("SELECT 1 x HAVING x > 1", ""),
        ("SELECT 1 x GROUP BY x", "1"),
        (
            "SELECT 2 x, COUNT(*) c GROUP BY x HAVING x = 2 ORDER BY x LIMIT 1",
            "2|1",
        ),
        ("SELECT COUNT(*) HAVING COUNT(*) > 1", ""),
        ("SELECT COUNT(*) HAVING COUNT(*) > 0", "1"),
        ("SELECT 1 x WHERE 0 GROUP BY x HAVING x", ""),
        (
            "SELECT 1 x WHERE 1 GROUP BY x HAVING x WINDOW w AS () ORDER BY 1",
            "1",
        ),
        ("SELECT 1 x FROM DUAL HAVING x", "1"),
        ("SELECT 1 x GROUP BY x WITH ROLLUP", "1;NULL"),
        ("SELECT * HAVING 1", "E1096"),
        (
            "SELECT id FROM t WHERE EXISTS (SELECT 1 HAVING t.a > 1)",
            "3",
        ),
        (
            "SELECT id FROM t WHERE a = (SELECT 1 x HAVING x = t.a) ORDER BY id",
            "1;2",
        ),
        ("SELECT (SELECT 5 x HAVING x > 4) + 1", "6"),
    ]);
}

#[test]
fn create_table_as_select_gives_the_types_of_mysql() {
    check(&[
        (
            "CREATE TABLE ty (b1 BIT(1), b8 BIT(8), b64 BIT(64), e ENUM('a','bb'), st SET('x','yy'), y YEAR, id INT, d DATE, s VARCHAR(5))",
            "OK 0",
        ),
        (
            "INSERT INTO ty VALUES (b'1', b'101', b'11', 'bb', 'x,yy', 2024, 1, '2024-01-01', 'q')",
            "OK 1",
        ),
        (
            "CREATE TABLE c1 AS SELECT b1, b8 + 0 p, b1 | 0 o, IFNULL(b8, 1) i, IFNULL(b8, b1) i2, COALESCE(b64) c, IF(id, b8, b1) f, MAX(b8) mx, MIN(b64) mn, SUM(b8) su, AVG(b8) av, CASE WHEN id THEN b8 END cs, NULLIF(b8, 0) n, GREATEST(b8, b1) g, -b8 ne, ABS(b8) ab, b8 * 1.5 mu, b8 / 2 di, b8 DIV 2 dv, b8 % 2 md, BIT_OR(b8) bo FROM ty GROUP BY b1, b8, b64, id",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c1' ORDER BY ORDINAL_POSITION",
            "b1|bit(1)|YES;p|int unsigned|YES;o|bigint unsigned|YES;i|decimal(8,0)|NO;i2|bit(8)|YES;c|bigint unsigned|YES;f|int unsigned|YES;mx|bit(8)|YES;mn|bit(64)|YES;su|decimal(30,0)|YES;av|decimal(12,4)|YES;cs|int unsigned|YES;n|int unsigned|YES;g|int unsigned|YES;ne|int|YES;ab|int unsigned|YES;mu|decimal(10,1)|YES;di|decimal(12,4)|YES;dv|int unsigned|YES;md|int unsigned|YES;bo|bigint unsigned|NO",
        ),
        (
            "CREATE TABLE c2 AS SELECT e, IFNULL(e, 'zzz') i, IFNULL(e, e) i2, COALESCE(e) c, IF(id, e, st) f, IF(id, e, e) f2, MAX(e) mx, MIN(st) mn, CASE WHEN id THEN e END cs, NULLIF(e, 'a') n, GREATEST(e, st) g, CONCAT(e) co, e + 0 p, UPPER(e) u, COALESCE(st, e) c2, LEAST(e, 'a') l, SUM(e) su, GROUP_CONCAT(e) gc, CAST(e AS CHAR) ca, LEFT(st, 1) le, ELT(1, e) el FROM ty GROUP BY e, st, id",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c2' ORDER BY ORDINAL_POSITION",
            "e|enum('a','bb')|YES;i|varchar(3)|NO;i2|varchar(2)|YES;c|varchar(2)|YES;f|varchar(4)|YES;f2|varchar(2)|YES;mx|enum('a','bb')|YES;mn|set('x','yy')|YES;cs|varchar(2)|YES;n|varchar(2)|YES;g|varchar(4)|YES;co|varchar(2)|YES;p|double|YES;u|varchar(2)|YES;c2|varchar(4)|YES;l|varchar(2)|YES;su|double|YES;gc|text|YES;ca|varchar(2)|YES;le|varchar(1)|YES;el|varchar(2)|YES",
        ),
        (
            "CREATE TABLE c3 AS SELECT b8 x FROM ty UNION SELECT 1",
            "OK 2",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c3' ORDER BY ORDINAL_POSITION",
            "x|decimal(8,0)|YES",
        ),
        (
            "CREATE TABLE c4 AS SELECT e x FROM ty UNION SELECT 'long text'",
            "OK 2",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c4' ORDER BY ORDINAL_POSITION",
            "x|varchar(9)|YES",
        ),
        (
            "CREATE TABLE c5 AS SELECT e x, st z, b8 b, y FROM ty UNION SELECT e, st, b8, y FROM ty",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c5' ORDER BY ORDINAL_POSITION",
            "x|varchar(2)|YES;z|varchar(4)|YES;b|bit(8)|YES;y|year|YES",
        ),
        (
            "CREATE TABLE c6 AS SELECT (SELECT e FROM ty) x, (SELECT b8 FROM ty) z, (SELECT MAX(e) FROM ty) mx, (SELECT MAX(b8) FROM ty) mb, e v, FIRST_VALUE(e) OVER () fv, LAG(b8) OVER () lb, MAX(e) OVER () mw, MAX(b8) OVER () mbw FROM ty",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c6' ORDER BY ORDINAL_POSITION",
            "x|varchar(2)|YES;z|int unsigned|YES;mx|varchar(2)|YES;mb|int unsigned|YES;v|enum('a','bb')|YES;fv|varchar(2)|YES;lb|int unsigned|YES;mw|varchar(2)|YES;mbw|int unsigned|YES",
        ),
        (
            "CREATE TABLE c7 AS SELECT b8 x, e z, y, st FROM (SELECT * FROM ty) q",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'c7' ORDER BY ORDINAL_POSITION",
            "x|bit(8)|YES;z|enum('a','bb')|YES;y|year|YES;st|set('x','yy')|YES",
        ),
        ("DROP TABLE ty", "OK 0"),
        (
            "CREATE TABLE ty (s VARCHAR(5), c CHAR(3), e ENUM('a','bb'), st SET('x','yy'), id INT, u INT UNSIGNED, d DATE, dt DATETIME(3), tm TIME, y YEAR, dc DECIMAL(8,2), f DOUBLE, fl FLOAT, vb VARBINARY(7), tx TEXT, js JSON, b BIT(8), bi BIGINT, si SMALLINT, ti TINYINT)",
            "OK 0",
        ),
        (
            "CREATE TABLE a1 AS SELECT IFNULL(s, 'zzz') a, CONCAT(s, 'xy') b, 'abc' c, LEFT(s, 2) d, UPPER(s) e, IF(id, 'a', 'bcd') f, CASE WHEN id THEN s ELSE 'abcdefg' END g, COALESCE(s, c) h, CONCAT(id, s) i, CONCAT(d) j, CONCAT(dt) k, CONCAT(dc) l, CONCAT(f) m, CONCAT(tm) n, CONCAT(y) o, CONCAT(u) p, NULLIF(s, 'q') q, TRIM(s) r, SUBSTRING(s, 2) t, SUBSTRING(s, 2, 1) u, REPEAT(s, 3) w, LPAD(s, 9, 'x') x, SPACE(4) y FROM ty",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a1' ORDER BY ORDINAL_POSITION",
            "a|varchar(5)|NO;b|varchar(7)|YES;c|varchar(3)|NO;d|varchar(2)|YES;e|varchar(5)|YES;f|varchar(3)|NO;g|varchar(7)|YES;h|varchar(5)|YES;i|varchar(16)|YES;j|varchar(10)|YES;k|varchar(23)|YES;l|varchar(10)|YES;m|varchar(22)|YES;n|varchar(10)|YES;o|varchar(4)|YES;p|varchar(10)|YES;q|varchar(5)|YES;r|varchar(5)|YES;t|varchar(4)|YES;u|varchar(1)|YES;w|varchar(15)|YES;x|varchar(9)|YES;y|varchar(4)|YES",
        ),
        (
            "CREATE TABLE a2 AS SELECT IFNULL(id, 'z') a, IFNULL(d, 'z') b, IFNULL(dt, s) c, IFNULL(dc, 'z') d, IFNULL(f, 'z') e, IFNULL(tm, 'z') f, IFNULL(y, 'z') g, IFNULL(e, d) i, IFNULL(u, 'z') j, IFNULL(bi, 'z') k, IFNULL(si, 'z') l, IFNULL(ti, 'z') m, IFNULL(fl, 'z') n, IFNULL(vb, 'z') o, IFNULL(e, id) r, GREATEST(s, 'zzzzzzz') t, LEAST(e, 'abc') u, GREATEST(id, 'zzz') v, MAX(s) x, MIN(c) y, GROUP_CONCAT(s) z FROM ty GROUP BY id, d, dt, dc, f, tm, y, b, e, u, bi, si, ti, fl, vb, tx, js, s",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a2' ORDER BY ORDINAL_POSITION",
            "a|varchar(11)|NO;b|varchar(10)|NO;c|varchar(23)|YES;d|varchar(10)|NO;e|varchar(22)|NO;f|varchar(10)|NO;g|varchar(4)|NO;i|varchar(10)|YES;j|varchar(10)|NO;k|varchar(20)|NO;l|varchar(6)|NO;m|varchar(4)|NO;n|varchar(12)|NO;o|varbinary(7)|NO;r|varchar(11)|YES;t|varchar(7)|YES;u|varchar(3)|YES;v|varchar(11)|YES;x|varchar(5)|YES;y|char(3)|YES;z|text|YES",
        ),
        (
            "CREATE TABLE a3 AS SELECT s x FROM ty UNION SELECT 'abcdefghi' UNION SELECT e FROM ty",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a3' ORDER BY ORDINAL_POSITION",
            "x|varchar(9)|YES",
        ),
        (
            "CREATE TABLE a4 AS SELECT id x, d y, dc z, e w FROM ty UNION SELECT 'a', 'b', 'c', id FROM ty",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a4' ORDER BY ORDINAL_POSITION",
            "x|varchar(11)|YES;y|varchar(10)|YES;z|varchar(10)|YES;w|varchar(11)|YES",
        ),
        (
            "CREATE TABLE a5 AS SELECT CAST(id AS CHAR) a, CAST(s AS CHAR(2)) b, CAST(d AS CHAR) c, CONVERT(e, CHAR) d, DATE_FORMAT(d, '%Y') e, ELT(id, 'a', 'bcd') g, MONTHNAME(d) h, DAYNAME(d) i, REVERSE(e) j, INSERT(s, 1, 2, 'abcd') k, SUBSTRING_INDEX(s, 'a', 1) l, QUOTE(s) m, FORMAT(dc, 2) n, CHAR(65) o, BIN(id) p, CONV(id, 10, 2) q, SOUNDEX(s) r, RPAD(e, 4, 'x') t, LOWER(st) u, IF(id, d, 'x') v, IF(id, e, 1) w, DATE_ADD(s, INTERVAL 1 DAY) x, ADDTIME(s, '1') y, TIME_FORMAT(tm, '%H') z FROM ty",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a5' ORDER BY ORDINAL_POSITION",
            "a|varchar(11)|YES;b|varchar(2)|YES;c|varchar(10)|YES;d|varchar(2)|YES;e|varchar(4)|YES;g|varchar(3)|YES;h|varchar(9)|YES;i|varchar(9)|YES;j|varchar(2)|YES;k|varchar(9)|YES;l|varchar(5)|YES;m|varchar(12)|YES;n|varchar(45)|YES;o|varbinary(4)|YES;p|varchar(65)|YES;q|varchar(65)|YES;r|varchar(5)|YES;t|varchar(4)|YES;u|varchar(4)|YES;v|varchar(10)|YES;w|varchar(2)|YES;x|varchar(29)|YES;y|varchar(29)|YES;z|varchar(7)|YES",
        ),
        (
            "CREATE TABLE a6 AS SELECT q.* FROM (SELECT IFNULL(s, 'zzzzzzzz') a, e b, CONCAT(e, s) c, MAX(e) d, b e, IFNULL(b, 1) f FROM ty GROUP BY s, e, b) q",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a6' ORDER BY ORDINAL_POSITION",
            "a|varchar(8)|NO;b|enum('a','bb')|YES;c|varchar(7)|YES;d|enum('a','bb')|YES;e|bit(8)|YES;f|decimal(8,0)|NO",
        ),
        (
            "CREATE TABLE a7 AS SELECT id + 1 a, u + 1 b, si + 1 c, ti * 2 d, bi + 1 e, dc + 1 f, -id g, y + 1 h, id % 5 i, id DIV 2 j, ABS(id) k, LENGTH(s) l, COUNT(*) m, SUM(id) n, AVG(id) o, id = 1 p, IFNULL(id, 1) q, IFNULL(si, ti) r, 5 t, 123456789012 u, 1.5 v, 1e0 w, IFNULL(ti, 1) x, YEAR(d) y, SIGN(id) z FROM ty GROUP BY id, u, si, ti, bi, dc, y, s, d",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a7' ORDER BY ORDINAL_POSITION",
            "a|bigint|YES;b|int unsigned|YES;c|int|YES;d|int|YES;e|bigint|YES;f|decimal(9,2)|YES;g|int|YES;h|int unsigned|YES;i|int|YES;j|int|YES;k|int|YES;l|int|YES;m|bigint|NO;n|decimal(32,0)|YES;o|decimal(14,4)|YES;p|int|YES;q|bigint|NO;r|smallint|YES;t|int|NO;u|bigint|NO;v|decimal(2,1)|NO;w|double|NO;x|bigint|NO;y|year|YES;z|bigint|YES",
        ),
        (
            "INSERT INTO ty (s, id, u, si) VALUES ('abcde', 2147483647, 4294967295, 32767)",
            "OK 1",
        ),
        (
            "CREATE TABLE b1 AS SELECT id + 1 a, si * si c, CONCAT(s, s) e, IFNULL(id, 1) f, SUM(u) g, id * 1.5 h, NULL i FROM ty GROUP BY id, u, si, s",
            "OK 1",
        ),
        (
            "SELECT * FROM b1",
            "2147483648|1073676289|abcdeabcde|2147483647|4294967295|3221225470.5|NULL",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'b1' ORDER BY ORDINAL_POSITION",
            "a|bigint|YES;c|int|YES;e|varchar(10)|YES;f|bigint|NO;g|decimal(32,0)|YES;h|decimal(12,1)|YES;i|varbinary(0)|YES",
        ),
    ]);
}

#[test]
fn updates_and_deletes_of_several_tables_go_through_views() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,10,'x'),(2,1,20,'y'),(3,2,30,'z'),(4,2,40,'x'),(5,3,50,'y'),(6,3,60,'q')",
            "OK 6",
        ),
        (
            "CREATE TABLE k (id INT PRIMARY KEY, t INT, a INT, hid INT)",
            "OK 0",
        ),
        (
            "INSERT INTO k VALUES (1,1,5,1),(2,2,5,1),(3,3,5,1),(6,6,6,1)",
            "OK 4",
        ),
        (
            "CREATE VIEW v AS SELECT id AS vid, a, b * 2 AS twice, b FROM t WHERE id < 6",
            "OK 0",
        ),
        ("DELETE m FROM v m WHERE m.vid = 1", "OK 1"),
        (
            "SELECT * FROM t",
            "2|1|20|y;3|2|30|z;4|2|40|x;5|3|50|y;6|3|60|q",
        ),
        ("DELETE v FROM v WHERE v.vid = 2", "OK 1"),
        ("SELECT * FROM t", "3|2|30|z;4|2|40|x;5|3|50|y;6|3|60|q"),
        (
            "DELETE FROM m USING v m JOIN k ON k.t = m.vid WHERE k.id = 3",
            "OK 1",
        ),
        ("SELECT * FROM t", "4|2|40|x;5|3|50|y;6|3|60|q"),
        (
            "DELETE m, k FROM k LEFT JOIN v m ON k.t = m.vid WHERE k.id = 6",
            "OK 1",
        ),
        ("SELECT * FROM t", "4|2|40|x;5|3|50|y;6|3|60|q"),
        ("SELECT * FROM k", "1|1|5|1;2|2|5|1;3|3|5|1"),
        ("DELETE FROM v m WHERE m.twice = 80", "OK 1"),
        ("SELECT * FROM t", "5|3|50|y;6|3|60|q"),
        ("DELETE FROM t", "OK 2"),
        (
            "INSERT INTO t VALUES (1,1,10,'x'),(2,1,20,'y'),(3,2,30,'z'),(4,2,40,'x'),(5,3,50,'y'),(6,3,60,'q')",
            "OK 6",
        ),
        ("INSERT INTO k VALUES (3,3,5,1),(6,6,6,1)", "E1062"),
        (
            "CREATE VIEW vj AS SELECT t.id, k.t FROM t JOIN k ON k.id = t.id",
            "OK 0",
        ),
        ("DELETE m FROM vg m", "E1146"),
        (
            "CREATE VIEW vg AS SELECT a, COUNT(*) c FROM t GROUP BY a",
            "OK 0",
        ),
        ("DELETE m FROM vg m", "E1288"),
        ("DELETE vg FROM vg", "E1288"),
        ("DELETE nope FROM v m", "E1109"),
        ("DELETE v FROM v m", "E1109"),
        ("DELETE m FROM v m, k WHERE vid = k.id AND k.id = 1", "OK 1"),
        ("SELECT id FROM t", "2;3;4;5;6"),
        (
            "UPDATE v m JOIN k ON k.id = m.vid SET m.b = 6, k.a = m.a",
            "OK 4",
        ),
        (
            "SELECT * FROM t",
            "2|1|6|y;3|2|6|z;4|2|40|x;5|3|50|y;6|3|60|q",
        ),
        ("SELECT * FROM k", "1|1|5|1;2|2|1|1;3|3|2|1"),
        (
            "UPDATE v m JOIN k ON k.id = m.vid SET b = b + 1, hid = m.a",
            "OK 3",
        ),
        (
            "SELECT * FROM t",
            "2|1|7|y;3|2|7|z;4|2|40|x;5|3|50|y;6|3|60|q",
        ),
        ("SELECT * FROM k", "1|1|5|1;2|2|1|1;3|3|2|2"),
        ("UPDATE v m JOIN k ON k.id = m.vid SET a = 7", "E1052"),
        ("UPDATE v m JOIN k ON k.id = m.vid SET twice = 7", "E1348"),
        ("UPDATE v m JOIN k ON k.id = m.vid SET s = 7", "E1054"),
        (
            "UPDATE v m JOIN k ON k.id = m.vid SET m.a = 7 WHERE m.s = 'x'",
            "E1054",
        ),
        ("UPDATE v m JOIN k ON k.id = m.vid SET m.id = 7", "E1054"),
        ("UPDATE v m JOIN k USING (a) SET m.b = 1", "OK 3"),
        (
            "UPDATE v m JOIN k ON k.a = m.vid SET m.b = 77 WHERE EXISTS (SELECT 1 FROM k x WHERE x.id = m.vid - 1 OR x.a = twice)",
            "OK 1",
        ),
        (
            "SELECT * FROM t",
            "2|1|77|y;3|2|1|z;4|2|1|x;5|3|50|y;6|3|60|q",
        ),
        ("CREATE VIEW vk AS SELECT id AS vid, a FROM k", "OK 0"),
        ("UPDATE v NATURAL JOIN vk SET v.b = 99", "OK 2"),
        (
            "SELECT * FROM t",
            "2|1|99|y;3|2|99|z;4|2|1|x;5|3|50|y;6|3|60|q",
        ),
        (
            "UPDATE k LEFT JOIN v m ON k.id = m.vid SET m.b = 5, k.t = COALESCE(m.vid, -1)",
            "OK 3",
        ),
        (
            "SELECT * FROM t",
            "2|1|5|y;3|2|5|z;4|2|1|x;5|3|50|y;6|3|60|q",
        ),
        ("SELECT * FROM k", "1|-1|5|1;2|2|1|1;3|3|2|2"),
        (
            "UPDATE v m RIGHT JOIN k ON k.id = m.vid SET m.b = 15, k.t = COALESCE(m.vid, -2)",
            "OK 3",
        ),
        (
            "SELECT * FROM t",
            "2|1|15|y;3|2|15|z;4|2|1|x;5|3|50|y;6|3|60|q",
        ),
        ("SELECT * FROM k", "1|-2|5|1;2|2|1|1;3|3|2|2"),
        (
            "CREATE VIEW vc AS SELECT id, a, b FROM t WHERE a < 5 WITH CHECK OPTION",
            "OK 0",
        ),
        ("UPDATE vc m JOIN k ON k.id = m.id SET m.a = 9", "E1369"),
        ("UPDATE vc m JOIN k ON k.id = m.id SET m.a = 4", "OK 2"),
        (
            "SELECT * FROM t",
            "2|4|15|y;3|4|15|z;4|2|1|x;5|3|50|y;6|3|60|q",
        ),
        (
            "DELETE m FROM v m WHERE m.vid = (SELECT MAX(id) FROM k WHERE k.id = m.vid AND id < 3)",
            "OK 1",
        ),
        ("SELECT * FROM t", "3|4|15|z;4|2|1|x;5|3|50|y;6|3|60|q"),
        (
            "CREATE VIEW vv AS SELECT vid AS w, b FROM v WHERE b > 14",
            "OK 0",
        ),
        ("DELETE m FROM vv m JOIN k ON k.id = m.w", "OK 1"),
        ("SELECT * FROM t", "4|2|1|x;5|3|50|y;6|3|60|q"),
        (
            "UPDATE vv, k SET vv.b = 3 WHERE vv.w = 5 AND k.id = 1",
            "OK 1",
        ),
        ("SELECT * FROM t", "4|2|1|x;5|3|3|y;6|3|60|q"),
        (
            "CREATE TABLE log (id INT AUTO_INCREMENT PRIMARY KEY, x VARCHAR(20))",
            "OK 0",
        ),
        (
            "CREATE TRIGGER tu BEFORE UPDATE ON t FOR EACH ROW SET NEW.s = CONCAT('u', NEW.b)",
            "OK 0",
        ),
        (
            "CREATE TRIGGER td AFTER DELETE ON t FOR EACH ROW INSERT INTO log (x) VALUES (OLD.id)",
            "OK 0",
        ),
        ("DELETE FROM k", "OK 3"),
        (
            "INSERT INTO k VALUES (1,1,5,1),(2,2,5,1),(3,3,5,1),(6,6,6,1)",
            "OK 4",
        ),
        ("UPDATE v m JOIN k ON k.id = m.vid SET m.b = 44", "OK 0"),
        ("SELECT * FROM t", "4|2|1|x;5|3|3|y;6|3|60|q"),
        ("UPDATE vc m JOIN k ON k.id = m.id SET m.a = 9", "E1369"),
        ("UPDATE vc m JOIN k ON k.id = m.id SET m.a = 3", "OK 1"),
        ("SELECT * FROM t", "4|2|1|x;5|3|3|y;6|3|60|u60"),
        ("DELETE m FROM v m JOIN k ON k.id = m.vid", "OK 0"),
        ("SELECT * FROM t", "4|2|1|x;5|3|3|y;6|3|60|u60"),
        ("SELECT x FROM log", ""),
    ]);
}

#[test]
fn windows_work_on_the_rows_of_a_rollup() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,10,'x'),(2,1,20,'y'),(3,2,30,'z')",
            "OK 3",
        ),
        (
            "SELECT GROUPING(1.5) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING(NULL) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING('a') FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        ("SELECT GROUPING(b) FROM t GROUP BY a WITH ROLLUP", "E3602"),
        (
            "SELECT GROUPING(a, b) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING(b, 1) FROM t GROUP BY a WITH ROLLUP",
            "E1210",
        ),
        (
            "SELECT GROUPING(1 + 1) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING(1 + 1) FROM t GROUP BY 1 + 1 WITH ROLLUP",
            "0;1",
        ),
        (
            "SELECT GROUPING(a + 1) FROM t GROUP BY a + 1 WITH ROLLUP",
            "0;0;1",
        ),
        (
            "SELECT GROUPING(a + 1) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING(nope) FROM t GROUP BY a WITH ROLLUP",
            "E1054",
        ),
        ("SELECT GROUPING() FROM t GROUP BY a WITH ROLLUP", "E1064"),
        ("SELECT GROUPING(a) FROM t", "E1111"),
        ("SELECT GROUPING(1) FROM t GROUP BY a", "E1210"),
        (
            "SELECT GROUPING(TRUE) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        ("SELECT GROUPING(-1) FROM t GROUP BY a WITH ROLLUP", "E3602"),
        ("SELECT GROUPING(@x) FROM t GROUP BY a WITH ROLLUP", "E3602"),
        (
            "SELECT GROUPING(NOW()) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT GROUPING(SUM(b)) FROM t GROUP BY a WITH ROLLUP",
            "E3602",
        ),
        (
            "SELECT a FROM t WHERE GROUPING(a) = 0 GROUP BY a WITH ROLLUP",
            "E1111",
        ),
        (
            "SELECT a x, COUNT(*) FROM t GROUP BY x WITH ROLLUP HAVING GROUPING(x) = 1",
            "NULL|3",
        ),
        (
            "SELECT a x, COUNT(*) FROM t GROUP BY x WITH ROLLUP HAVING GROUPING(a) = 1",
            "NULL|3",
        ),
        (
            "SELECT a x, COUNT(*) FROM t GROUP BY x WITH ROLLUP ORDER BY GROUPING(x)",
            "1|2;2|1;NULL|3",
        ),
        (
            "SELECT a x, COUNT(*) FROM t GROUP BY x WITH ROLLUP ORDER BY GROUPING(a) DESC, x",
            "NULL|3;1|2;2|1",
        ),
        (
            "SELECT a, SUM(COUNT(*)) OVER () s FROM t GROUP BY a WITH ROLLUP HAVING s > 1",
            "E3594",
        ),
        (
            "SELECT a, SUM(COUNT(*)) OVER () s FROM t GROUP BY a HAVING s > 1",
            "E3594",
        ),
        (
            "SELECT a, SUM(COUNT(*)) OVER () s FROM t GROUP BY a, s",
            "1|3;1|3;2|3",
        ),
        (
            "SELECT a, LAG(COUNT(*), 1, 'q') OVER (ORDER BY a) s, NTILE(2) OVER (ORDER BY a) n FROM t GROUP BY a WITH ROLLUP",
            "NULL|q|1;1|3|1;2|2|2",
        ),
        (
            "SELECT a + 1, SUM(a + 1) OVER () FROM t GROUP BY a WITH ROLLUP",
            "2|5;3|5;NULL|5",
        ),
        (
            "SELECT a, SUM(SUM(b)) OVER (ORDER BY a ROWS UNBOUNDED PRECEDING) c, SUM(b) / SUM(SUM(b)) OVER () r FROM t GROUP BY a WITH ROLLUP ORDER BY c DESC",
            "2|120|0.2500;1|90|0.2500;NULL|60|0.5000",
        ),
        (
            "SELECT * FROM (SELECT a, SUM(COUNT(*)) OVER () s FROM t GROUP BY a WITH ROLLUP) q ORDER BY a",
            "NULL|6;1|6;2|6",
        ),
        (
            "SELECT id, (SELECT SUM(COUNT(*)) OVER () s FROM t x WHERE x.a = t.a GROUP BY x.a WITH ROLLUP LIMIT 1) z FROM t",
            "1|4;2|4;3|2",
        ),
        (
            "WITH c AS (SELECT a, b FROM t) SELECT a, SUM(COUNT(*)) OVER () s FROM c GROUP BY a WITH ROLLUP",
            "1|6;2|6;NULL|6",
        ),
        (
            "SELECT s, MAX(s) OVER (), COUNT(*) FROM t GROUP BY s WITH ROLLUP",
            "x|z|1;y|z|1;z|z|1;NULL|z|3",
        ),
        (
            "SELECT DISTINCT a, b, COUNT(*) c FROM t GROUP BY a, b WITH ROLLUP ORDER BY ROW_NUMBER() OVER (ORDER BY SUM(b), a), 1",
            "1|10|1;1|20|1;1|NULL|2;2|30|1;2|NULL|1;NULL|NULL|3",
        ),
        (
            "SELECT a, b, COUNT(*) c FROM t GROUP BY a, b WITH ROLLUP ORDER BY ROW_NUMBER() OVER (ORDER BY SUM(b), a), 1",
            "1|10|1;1|20|1;1|NULL|2;2|30|1;2|NULL|1;NULL|NULL|3",
        ),
        (
            "CREATE TABLE q AS SELECT a, SUM(COUNT(*)) OVER () s, GROUPING(a) g FROM t GROUP BY a WITH ROLLUP",
            "OK 3",
        ),
        ("SELECT * FROM q", "1|6|0;2|6|0;NULL|6|1"),
        ("SELECT COUNT(*) OVER () n FROM t HAVING n > 1", "E3594"),
        (
            "SELECT a, COUNT(*) FROM t GROUP BY a WITH ROLLUP ORDER BY 4",
            "E1054",
        ),
        (
            "SELECT * FROM (SELECT a, COUNT(*) FROM t GROUP BY a WITH ROLLUP ORDER BY 0) z",
            "E1054",
        ),
        (
            "SELECT a, RANK() OVER (ORDER BY SUM(b) DESC) r FROM t GROUP BY a WITH ROLLUP ORDER BY 3",
            "E1054",
        ),
        (
            "SELECT a, RANK() OVER (ORDER BY SUM(b) DESC) r FROM t GROUP BY a WITH ROLLUP ORDER BY 2 DESC, a",
            "1|2;2|2;NULL|1",
        ),
        (
            "SELECT a, COUNT(*) c, SUM(COUNT(*)) OVER () s FROM t GROUP BY a WITH ROLLUP HAVING c > 1 ORDER BY s, c DESC LIMIT 2",
            "NULL|3|5;1|2|5",
        ),
        (
            "SELECT a, b, GROUPING(a, b) g, RANK() OVER (PARTITION BY GROUPING(a, b) ORDER BY SUM(b) DESC) r FROM t GROUP BY a, b WITH ROLLUP ORDER BY g, r",
            "2|30|0|1;1|20|0|2;1|10|0|3;1|NULL|1|1;2|NULL|1|1;NULL|NULL|3|1",
        ),
        ("DROP TABLE q", "OK 0"),
        ("DROP TABLE t", "OK 0"),
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,10,'x'),(2,1,20,'y'),(3,2,30,'z'),(4,5,30,'z')",
            "OK 4",
        ),
        (
            "SELECT a DIV 2 a, COUNT(*) FROM t GROUP BY a WITH ROLLUP",
            "0|2;1|1;2|1;NULL|4",
        ),
        (
            "SELECT a DIV 2 a, COUNT(*) FROM t GROUP BY a",
            "0|2;1|1;2|1",
        ),
        (
            "SELECT a DIV 2 q, COUNT(*) FROM t GROUP BY q WITH ROLLUP",
            "0|2;1|1;2|1;NULL|4",
        ),
        (
            "SELECT a DIV 2 a, COUNT(*) FROM t GROUP BY a WITH ROLLUP HAVING a > 1",
            "1|1;2|1",
        ),
        (
            "SELECT a DIV 2 a, COUNT(*) FROM t GROUP BY t.a WITH ROLLUP ORDER BY a",
            "NULL|4;0|2;1|1;2|1",
        ),
        (
            "SELECT a, s, COUNT(*) c, SUM(COUNT(*)) OVER (PARTITION BY a) s FROM t GROUP BY a, s WITH ROLLUP",
            "NULL|NULL|4|4;1|x|1|4;1|y|1|4;1|NULL|2|4;2|z|1|2;2|NULL|1|2;5|z|1|2;5|NULL|1|2",
        ),
        ("SELECT x.* FROM t", "E1051"),
        ("SELECT x.t.* FROM t", "E1051"),
        ("SELECT x.* FROM t GROUP BY a WITH ROLLUP", "E1051"),
        ("SELECT id, x.* FROM t", "E1051"),
        ("SELECT x.*", "E1051"),
        ("SELECT *", "E1096"),
        ("SELECT COUNT(x.*) FROM t", "E1064"),
        ("INSERT INTO t SELECT x.* FROM t", "E1051"),
        ("CREATE VIEW v AS SELECT x.* FROM t", "E1051"),
        ("SELECT (SELECT x.* FROM t LIMIT 1)", "E1051"),
        ("SELECT t.* FROM t x", "E1051"),
    ]);
}
