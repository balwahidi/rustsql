//! Dates next to strings, times and numbers. All expected results come from MySQL 8.4.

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
fn dates_compare_with_strings_of_rows_without_the_time() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), h DATETIME, KEY(d), KEY(hs))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00','2024-01-01 10:00:00'), (2, '2024-01-01', '2024-01-01','2024-01-01'), (3, '1999-12-31', '1999-12-31 23:59:59','1999-12-31 23:59:59'), (4, '2024-01-02', '2024-01-01 10:00:00','2024-01-01 10:00:00')",
            "OK 4",
        ),
        ("SELECT id FROM t WHERE d = '2024-01-01 10:00:00'", ""),
        (
            "SELECT id FROM t WHERE d < '2024-01-01 10:00:00' ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id, d = '2024-01-01 10:00:00', d < '2024-01-01 10:00:00', d IN ('2024-01-01 10:00:00'), d IN ('2024-01-01 10:00:00', '2024-01-05'), d BETWEEN '2024-01-01 10:00:00' AND '2024-01-05', d <=> '2024-01-01 10:00:00', d = CONCAT('2024-01-01 10:00:00', ''), d > (SELECT '2024-01-01 10:00:00'), d = (SELECT '2024-01-01 10:00:00') FROM t",
            "3|0|1|0|0|0|0|0|0|0;1|0|1|0|0|0|0|0|0|0;2|0|1|0|0|0|0|0|0|0;4|0|0|0|0|1|0|0|1|0",
        ),
        ("SELECT id FROM t WHERE d = hs", "1;2;3"),
        ("SELECT id FROM t WHERE hs = d", "1;2;3"),
        ("SELECT id FROM t WHERE d >= hs", "1;2;3;4"),
        ("SELECT id FROM t WHERE hs IN (d)", "1;2;3"),
        ("SELECT id FROM t WHERE hs IN (d, d)", "2"),
        ("SELECT id FROM t WHERE d IN (hs, '2000-01-01')", "2"),
        ("SELECT id FROM t WHERE d IN (hs)", "1;2;3"),
        ("SELECT id FROM t WHERE d BETWEEN hs AND hs", "2"),
        ("SELECT id FROM t WHERE hs BETWEEN d AND d", "2"),
        (
            "SELECT id, DATE'2024-01-01' = hs, DATE'2024-01-01' = '2024-01-01 10:00:00', DATE'2024-01-01' < hs, CAST(hs AS DATE) = hs, d = (SELECT hs), hs = (SELECT d), NULLIF(hs, d), NULLIF(d, hs), CASE d WHEN hs THEN 1 ELSE 0 END, CASE hs WHEN d THEN 1 ELSE 0 END FROM t",
            "1|0|0|1|1|1|1|2024-01-01 10:00:00|2024-01-01|0|0;2|1|0|0|1|1|1|NULL|NULL|1|1;3|0|0|0|1|1|1|1999-12-31 23:59:59|1999-12-31|0|0;4|0|0|1|1|0|0|2024-01-01 10:00:00|2024-01-02|0|0",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.d = y.hs ORDER BY 1, 2",
            "1|1;1|2;1|4;2|1;2|2;2|4;3|3",
        ),
        (
            "SELECT x.id FROM t x WHERE x.d IN (SELECT y.hs FROM t y) ORDER BY 1",
            "1;2;3",
        ),
        (
            "SELECT x.id FROM t x WHERE x.hs IN (SELECT y.d FROM t y) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT x.id FROM t x WHERE EXISTS (SELECT 1 FROM t y WHERE x.d = y.hs) ORDER BY 1",
            "1;2;3",
        ),
        (
            "SELECT x.id FROM t x WHERE x.d = ANY (SELECT y.hs FROM t y) ORDER BY 1",
            "1;2;3",
        ),
        (
            "SELECT x.id FROM t x WHERE x.d < ALL (SELECT y.hs FROM t y WHERE id < 3) ORDER BY 1",
            "3",
        ),
        (
            "SELECT x.id FROM t x WHERE x.d = (SELECT MAX(y.hs) FROM t y) ORDER BY 1",
            "",
        ),
        (
            "SELECT x.id FROM t x WHERE x.d < (SELECT MAX(y.hs) FROM t y) ORDER BY 1",
            "1;2;3",
        ),
        ("SELECT (d, id) = (hs, id) FROM t", "1;1;1;0"),
        (
            "SELECT id, d = CAST(hs AS CHAR), d = CAST(hs AS DATETIME), DATE(h) = hs, LAST_DAY(d) > hs, MAKEDATE(2024,1) = hs, CURDATE() > hs FROM t",
            "1|1|0|1|1|0|1;2|1|1|1|1|1|1;3|1|0|1|0|0|1;4|0|0|1|1|0|1",
        ),
        ("SET @v = '2024-01-01 10:00:00'", "OK 0"),
        (
            "SELECT id, d = @v, d < @v FROM t ORDER BY id",
            "1|0|1;2|0|1;3|0|1;4|0|0",
        ),
        ("UPDATE t SET id = id + 10 WHERE d = hs", "OK 1"),
        ("DELETE FROM t WHERE hs > d", "OK 2"),
        ("SELECT id FROM t ORDER BY id", "4;12"),
    ]);
}

#[test]
fn semijoins_compare_dates_without_the_time() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), h DATETIME, en ENUM('2024-01-01 10:00:00','b'), vb VARBINARY(30), n INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00','2024-01-01 10:00:00',1,'2024-01-01 10:00:00',20240101), (2, '2024-01-01', '2024-01-01','2024-01-01', 1,'2024-01-01', 5), (3, '1999-12-31', '1999-12-31 23:59:59','1999-12-31 23:59:59', 2,'1999-12-31 23:59:59', 19991231), (4, '2024-01-02', '2024-01-01 10:00:00','2024-01-01 10:00:00', 1, 'x', 0)",
            "OK 4",
        ),
        (
            "SELECT id FROM t x WHERE d NOT IN (SELECT hs FROM t WHERE id IN (1, 3)) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t x WHERE hs NOT IN (SELECT d FROM t WHERE id IN (1, 3)) ORDER BY 1",
            "1;3;4",
        ),
        (
            "SELECT id FROM t x WHERE d >= ALL (SELECT hs FROM t WHERE id < 3) ORDER BY 1",
            "4",
        ),
        (
            "SELECT id FROM t x WHERE d < ANY (SELECT hs FROM t WHERE id < 3) ORDER BY 1",
            "1;2;3",
        ),
        (
            "SELECT id FROM t x WHERE hs > ANY (SELECT d FROM t WHERE id < 3) ORDER BY 1",
            "1;4",
        ),
        (
            "SELECT id FROM t x WHERE hs <= ALL (SELECT d FROM t WHERE id < 3) ORDER BY 1",
            "2;3",
        ),
        (
            "SELECT id FROM t x WHERE d IN (SELECT '2024-01-01 10:00:00' FROM t) ORDER BY 1",
            "",
        ),
        (
            "SELECT id FROM t x WHERE d IN (SELECT '2024-01-01 10:00:00') ORDER BY 1",
            "",
        ),
        (
            "SELECT id FROM t x WHERE d IN (SELECT '2024-01-01 10:00:00' UNION SELECT '1999-12-31 23:59:59') ORDER BY 1",
            "",
        ),
        (
            "SELECT id FROM t x WHERE d IN (SELECT hs FROM t UNION SELECT '1999-12-31 23:59:59') ORDER BY 1",
            "1;2",
        ),
        (
            "SELECT id FROM t x WHERE d IN (SELECT hs FROM t WHERE id = x.id) ORDER BY 1",
            "1;2;3",
        ),
        (
            "SELECT id FROM t x WHERE d NOT IN (SELECT hs FROM t WHERE id = x.id) ORDER BY 1",
            "1;3;4",
        ),
        (
            "SELECT id FROM t x WHERE '2024-01-01 10:00:00' IN (SELECT d FROM t WHERE id = x.id) ORDER BY 1",
            "",
        ),
        (
            "SELECT '2024-01-01 10:00:00' IN (SELECT d FROM t), '2024-01-01 10:00:00' NOT IN (SELECT d FROM t), DATE'2024-01-01' IN (SELECT hs FROM t WHERE id = 1), DATE'2024-01-01' NOT IN (SELECT hs FROM t WHERE id = 1), DATE'2024-01-01' >= ALL (SELECT hs FROM t WHERE id = 1), '2024-01-01 10:00:00' <= ALL (SELECT d FROM t WHERE id = 1), DATE'2024-01-01' < ANY (SELECT hs FROM t WHERE id = 1)",
            "0|1|0|1|0|0|1",
        ),
        (
            "SELECT id, d IN (SELECT DISTINCT hs FROM t), d IN (SELECT hs FROM t GROUP BY hs), d IN (SELECT MAX(hs) FROM t), d IN (SELECT MIN(hs) FROM t WHERE id = x.id), d = (SELECT MAX(hs) FROM t WHERE id = x.id), d = (SELECT hs FROM t WHERE id = x.id), d >= (SELECT hs FROM t WHERE id = 1), hs <= (SELECT d FROM t WHERE id = 1), hs = (SELECT d FROM t WHERE id = x.id) FROM t x",
            "1|1|1|0|0|0|0|0|0|0;2|1|1|0|1|1|1|0|1|1;3|0|0|0|0|0|0|0|1|0;4|0|0|0|0|0|0|1|0|0",
        ),
        (
            "SELECT id, d = CONCAT(hs, ''), d = CONCAT('2024-01-01 10:00', ':00'), d = IF(id > 0, '2024-01-01 10:00:00', 'x'), d = IF(id > 0, hs, 'x'), d = COALESCE(NULL, '2024-01-01 10:00:00'), d + INTERVAL 0 DAY = hs, DATE_ADD(d, INTERVAL 0 DAY) = hs, LAST_DAY(d) = hs, d = DATE_ADD(hs, INTERVAL 0 DAY), CAST(h AS DATE) = '2024-01-01 10:00:00', DATE(h) = '2024-01-01 10:00:00', DATE(h) >= '2024-01-01 10:00:00', d = MAX(hs) OVER (), MAX(d) OVER () > hs FROM t",
            "1|1|0|1|1|0|1|1|0|1|0|0|0|1|1;2|1|0|1|1|0|1|1|0|1|0|0|0|1|1;3|1|0|0|1|0|1|1|1|1|0|0|0|0|1;4|0|0|0|0|0|0|0|0|0|0|0|0|0|1",
        ),
        (
            "SELECT MAX(d) = MAX(hs), MAX(d) > MIN(hs), MAX(d) = '2024-01-02 10:00:00', MAX(d) < MAX(hs) FROM t",
            "0|1|0|0",
        ),
        (
            "SELECT id, MAX(d) = MAX(hs), MAX(d) = hs, d = MAX(hs) FROM t GROUP BY id ORDER BY id",
            "1|1|1|1;2|1|1|1;3|1|1|1;4|0|0|0",
        ),
        (
            "SELECT id FROM t GROUP BY id HAVING MAX(d) = MAX(hs) ORDER BY id",
            "1;2;3",
        ),
        ("SELECT id FROM t WHERE DATE(h) = hs ORDER BY id", "1;2;3;4"),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON DATE(x.h) = y.hs ORDER BY 1, 2",
            "1|1;1|2;1|4;2|1;2|2;2|4;3|3;4|1;4|2;4|4",
        ),
        (
            "SELECT x.id, y.id FROM t x LEFT JOIN t y ON x.d = y.hs AND y.id > 1 ORDER BY 1, 2",
            "1|2;1|4;2|2;2|4;3|3;4|NULL",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y USING (d) WHERE x.d = y.hs ORDER BY 1, 2",
            "1|1;1|2;2|1;2|2;3|3",
        ),
    ]);
}

#[test]
fn changes_compare_dates_with_the_time() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), r INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00', 0), (2, '2024-01-01', '2024-01-01', 0), (3, '1999-12-31', '1999-12-31 23:59:59', 0), (4, '2024-01-02', '2024-01-01 10:00:00', 0)",
            "OK 4",
        ),
        ("CREATE TABLE u LIKE t", "OK 0"),
        ("UPDATE t SET r = r + 1 WHERE d = hs", "OK 1"),
        ("SELECT id, r FROM t", "1|0;2|1;3|0;4|0"),
        ("UPDATE t SET r = (d = hs)", "OK 0"),
        ("SELECT id, r FROM t", "1|0;2|1;3|0;4|0"),
        (
            "UPDATE t SET r = 10 WHERE id IN (SELECT id FROM (SELECT id FROM t WHERE d = hs) q)",
            "OK 3",
        ),
        ("SELECT id, r FROM t", "1|10;2|10;3|10;4|0"),
        ("UPDATE t SET r = 0", "OK 3"),
        (
            "UPDATE t, (SELECT 1 a) q SET r = r + 1 WHERE d = hs",
            "OK 3",
        ),
        ("SELECT id, r FROM t", "1|1;2|1;3|1;4|0"),
        ("UPDATE t, (SELECT 1 a) q SET r = 5 + (d = hs)", "OK 4"),
        ("SELECT id, r FROM t", "1|5;2|6;3|5;4|5"),
        ("UPDATE t SET r = IF(d = hs, 7, 8)", "OK 4"),
        ("SELECT id, r FROM t", "1|8;2|7;3|8;4|8"),
        (
            "INSERT INTO u SELECT id, d, hs, d = hs FROM t WHERE d = hs",
            "OK 3",
        ),
        ("SELECT id, r FROM u", "1|1;2|1;3|1"),
        (
            "INSERT INTO u SELECT id, d, hs, 3 FROM t ON DUPLICATE KEY UPDATE r = 20 + (u.d = u.hs)",
            "OK 7",
        ),
        ("SELECT id, r FROM u", "1|20;2|21;3|20;4|3"),
        ("DELETE FROM u WHERE d = hs", "OK 1"),
        ("SELECT id, r FROM u", "1|20;3|20;4|3"),
        ("DELETE u FROM u JOIN t USING (id) WHERE u.d = t.hs", "OK 2"),
        ("SELECT id, r FROM u", "4|3"),
        (
            "CREATE TABLE g (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), e INT AS (d = hs), f INT AS (d = hs) STORED, CHECK (d = hs OR id < 9))",
            "OK 0",
        ),
        ("INSERT INTO g (id, d, hs) SELECT id, d, hs FROM t", "OK 4"),
        ("SELECT id, e, f FROM g", "1|0|0;2|1|1;3|0|0;4|0|0"),
        (
            "INSERT INTO g (id, d, hs) VALUES (9, '2024-01-01', '2024-01-01 10:00:00')",
            "E3819",
        ),
        ("SELECT id FROM g WHERE e = 1", "2"),
        (
            "CREATE VIEW v AS SELECT id, d = hs e FROM t WHERE d = hs",
            "OK 0",
        ),
        ("SELECT * FROM v", "1|1;2|1;3|1"),
        ("SELECT id FROM t WHERE d = hs FOR UPDATE", "1;2;3"),
        (
            "CREATE TABLE c AS SELECT id, d = hs e FROM t WHERE d = hs",
            "OK 3",
        ),
        ("SELECT * FROM c", "1|1;2|1;3|1"),
        ("SELECT id FROM t WHERE NOT (d <> hs)", "1;2;3"),
        (
            "SELECT id FROM t WHERE (d = hs) IS TRUE OR id = 4",
            "1;2;3;4",
        ),
        (
            "SELECT id, SUM(d = hs) FROM t GROUP BY id",
            "1|1;2|1;3|1;4|0",
        ),
        (
            "SELECT id FROM t WHERE d = hs UNION SELECT id FROM t WHERE d < hs",
            "1;2;3",
        ),
        ("SELECT id FROM t ORDER BY d = hs, id", "4;1;2;3"),
        (
            "SELECT d = hs, COUNT(*) FROM t GROUP BY d = hs ORDER BY 1",
            "0|1;1|3",
        ),
        (
            "SELECT id, d = hs FROM t GROUP BY id, d = hs ORDER BY id",
            "1|1;2|1;3|1;4|0",
        ),
        (
            "SELECT id FROM t WHERE d = hs GROUP BY id HAVING id < 5 ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE d NOT IN (SELECT hs FROM u) AND id IN (SELECT id FROM t WHERE d = hs)",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE (d, id) IN (SELECT hs, id FROM t)",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE d = ANY (SELECT hs FROM t) AND d <> ALL (SELECT hs FROM t WHERE id = 1)",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE d IN (SELECT hs FROM t) OR id = 77",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE (d IN (SELECT hs FROM t)) = 1",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE d IN (SELECT hs FROM t GROUP BY hs)",
            "1;2;3",
        ),
        ("SELECT id FROM t WHERE d IN (SELECT MAX(hs) FROM t)", ""),
        (
            "SELECT id FROM t WHERE d IN (SELECT hs FROM t UNION SELECT hs FROM t)",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM t q WHERE q.d = t.hs)",
            "",
        ),
    ]);
}

#[test]
fn changes_with_subqueries_compare_like_joins() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), r INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00', 0), (2, '2024-01-01', '2024-01-01', 0), (3, '1999-12-31', '1999-12-31 23:59:59', 0), (4, '2024-01-02', '2024-01-01 10:00:00', 0)",
            "OK 4",
        ),
        ("CREATE TABLE u LIKE t", "OK 0"),
        ("INSERT INTO u SELECT * FROM t", "OK 4"),
        (
            "UPDATE t SET r = r + 1 WHERE d = hs AND id IN (SELECT id FROM u)",
            "OK 3",
        ),
        ("SELECT id, r FROM t", "1|1;2|1;3|1;4|0"),
        ("UPDATE t SET r = 0", "OK 3"),
        (
            "UPDATE t SET r = r + 1 WHERE d IN (SELECT hs FROM u)",
            "OK 3",
        ),
        ("SELECT id, r FROM t", "1|1;2|1;3|1;4|0"),
        ("UPDATE t SET r = 0", "OK 3"),
        (
            "UPDATE t SET r = r + 1 WHERE d IN (SELECT hs FROM u) ORDER BY id LIMIT 5",
            "OK 2",
        ),
        ("SELECT id, r FROM t", "1|1;2|1;3|0;4|0"),
        ("UPDATE t SET r = 0", "OK 2"),
        (
            "UPDATE t SET r = r + 1 WHERE d = hs AND EXISTS (SELECT 1 FROM u WHERE u.id = t.id)",
            "OK 3",
        ),
        ("SELECT id, r FROM t", "1|1;2|1;3|1;4|0"),
        ("UPDATE t SET r = 0", "OK 3"),
        (
            "UPDATE t SET r = r + 1 WHERE d = hs AND id = (SELECT MAX(id) - 1 FROM u WHERE u.id <> t.id + 9)",
            "OK 0",
        ),
        ("SELECT id, r FROM t", "1|0;2|0;3|0;4|0"),
        ("UPDATE t SET r = 0", "OK 0"),
        (
            "UPDATE t SET r = (d = hs) WHERE id IN (SELECT id FROM u)",
            "OK 1",
        ),
        ("SELECT id, r FROM t", "1|0;2|1;3|0;4|0"),
        (
            "DELETE FROM t WHERE d = hs AND id IN (SELECT id FROM u WHERE id > 1)",
            "OK 2",
        ),
        ("SELECT id, r FROM t", "1|0;4|0"),
        (
            "SELECT id FROM u WHERE d IN (SELECT hs FROM t) FOR UPDATE",
            "1;2",
        ),
        (
            "SELECT id FROM u WHERE d IN (SELECT hs FROM u) FOR UPDATE",
            "1;2;3",
        ),
        (
            "SELECT id FROM u WHERE id = 1 OR d IN (SELECT hs FROM u) FOR UPDATE",
            "1;2",
        ),
        (
            "SELECT u.id FROM u LEFT JOIN t ON u.d IN (SELECT hs FROM u) AND t.id = u.id ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM u WHERE id = x.id ORDER BY id)",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT DISTINCT hs FROM u WHERE id = x.id)",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM u GROUP BY hs HAVING hs > '1')",
            "1;2",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM u GROUP BY hs HAVING COUNT(*) > 0)",
            "1;2",
        ),
        (
            "SELECT id FROM u x WHERE d NOT IN (SELECT hs FROM u)",
            "3;4",
        ),
        (
            "SELECT id FROM u x WHERE NOT (d IN (SELECT hs FROM u))",
            "3;4",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM u) IS TRUE",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE hs IN (SELECT d FROM u)",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM u x WHERE CONCAT(hs, '') IN (SELECT d FROM u)",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM u x WHERE '2024-01-01 10:00:00' IN (SELECT d FROM u)",
            "",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT '2024-01-01 10:00:00' FROM u)",
            "",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT CONCAT(hs, '') FROM u)",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM (SELECT * FROM u) q)",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE d IN (WITH q AS (SELECT * FROM u) SELECT hs FROM q)",
            "1;2;3",
        ),
        (
            "SELECT id FROM u x WHERE d IN (SELECT hs FROM u) HAVING d IN (SELECT hs FROM u)",
            "E1054",
        ),
        (
            "SELECT id, d FROM u x HAVING d IN (SELECT hs FROM u)",
            "1|2024-01-01;2|2024-01-01",
        ),
        (
            "SELECT (SELECT COUNT(*) FROM u WHERE d IN (SELECT hs FROM u)) c",
            "3",
        ),
        (
            "SELECT COUNT(*) FROM u WHERE d IN (SELECT hs FROM u) AND r = 0",
            "3",
        ),
    ]);
}

#[test]
fn joins_by_index_compare_dates_without_the_time() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, hs VARCHAR(30), r INT, KEY(d), KEY(hs))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00', 0), (2, '2024-01-01', '2024-01-01', 0), (3, '1999-12-31', '1999-12-31 23:59:59', 0), (4, '2024-01-02', '2024-01-01 10:00:00', 0)",
            "OK 4",
        ),
        ("CREATE TABLE p (d DATE PRIMARY KEY, n INT)", "OK 0"),
        (
            "INSERT INTO p VALUES ('2024-01-01', 1), ('1999-12-31', 2)",
            "OK 2",
        ),
        ("CREATE TABLE q (hs VARCHAR(30) PRIMARY KEY, n INT)", "OK 0"),
        (
            "INSERT INTO q VALUES ('2024-01-01 10:00:00', 1), ('1999-12-31', 2), ('2024-01-02 00:00:00', 3), ('2024-01-03', 4)",
            "OK 4",
        ),
        (
            "SELECT t.id, p.n FROM t JOIN p ON p.d = t.hs ORDER BY 1, 2",
            "1|1;2|1;3|2;4|1",
        ),
        (
            "SELECT t.id, p.n FROM p JOIN t ON p.d = t.hs ORDER BY 1, 2",
            "1|1;2|1;3|2;4|1",
        ),
        (
            "SELECT t.id, p.n FROM t LEFT JOIN p ON p.d = t.hs ORDER BY 1, 2",
            "1|1;2|1;3|2;4|1",
        ),
        (
            "SELECT t.id, q.n FROM t JOIN q ON t.d = q.hs ORDER BY 1, 2",
            "1|1;2|1;3|2;4|3",
        ),
        (
            "SELECT t.id, q.n FROM t LEFT JOIN q ON t.d = q.hs ORDER BY 1, 2",
            "1|1;2|1;3|2;4|3",
        ),
        (
            "SELECT p.n, q.n FROM p, q WHERE p.d = q.hs ORDER BY 1, 2",
            "1|1;2|2",
        ),
        (
            "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM p WHERE p.d = t.hs) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM q WHERE q.hs = t.d) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM q WHERE q.hs = t.d) ORDER BY 1",
            "",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM q WHERE q.hs = t.d), (SELECT MAX(n) FROM p WHERE p.d >= t.hs), (SELECT n FROM p WHERE p.d = t.hs) FROM t ORDER BY 1",
            "1|1|1|1;2|1|1|1;3|1|2|2;4|1|1|1",
        ),
        (
            "SELECT id FROM t WHERE hs IN (SELECT d FROM p) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t WHERE d IN (SELECT hs FROM q) ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t WHERE d IN (SELECT hs FROM q WHERE n = id) ORDER BY 1",
            "1",
        ),
        (
            "SELECT d FROM p WHERE d IN (SELECT hs FROM t) ORDER BY 1",
            "1999-12-31;2024-01-01",
        ),
        (
            "SELECT d FROM p WHERE d = (SELECT hs FROM t WHERE id = 1)",
            "",
        ),
        ("SELECT d FROM p WHERE d = (SELECT MAX(hs) FROM t)", ""),
        (
            "SELECT hs FROM q WHERE hs = (SELECT d FROM t WHERE id = 1)",
            "",
        ),
        (
            "SELECT hs FROM q WHERE hs > (SELECT d FROM t WHERE id = 1) ORDER BY 1",
            "2024-01-01 10:00:00;2024-01-02 00:00:00;2024-01-03",
        ),
        ("SELECT hs FROM q WHERE hs = DATE'2024-01-01'", ""),
        (
            "SELECT hs FROM q WHERE hs = DATE'2024-01-02'",
            "2024-01-02 00:00:00",
        ),
        (
            "SELECT hs FROM q WHERE hs < DATE'2024-01-02' ORDER BY 1",
            "1999-12-31;2024-01-01 10:00:00",
        ),
        (
            "SELECT hs FROM q WHERE hs BETWEEN DATE'2024-01-01' AND DATE'2024-01-02' ORDER BY 1",
            "2024-01-01 10:00:00;2024-01-02 00:00:00",
        ),
        (
            "SELECT hs FROM q WHERE hs = TIMESTAMP'2024-01-02 00:00:00'",
            "2024-01-02 00:00:00",
        ),
        (
            "SELECT hs FROM q WHERE hs IN (DATE'2024-01-02', DATE'2024-01-03') ORDER BY 1",
            "2024-01-02 00:00:00;2024-01-03",
        ),
        (
            "SELECT t.id, q.hs FROM t JOIN q ON q.hs = t.d AND t.id < 3 ORDER BY 1, 2",
            "1|2024-01-01 10:00:00;2|2024-01-01 10:00:00",
        ),
        (
            "SELECT t.id FROM t JOIN q ON q.hs = t.hs WHERE t.d = q.hs ORDER BY 1",
            "1",
        ),
        ("SELECT t.id FROM t NATURAL JOIN p ORDER BY 1", "1;2;3"),
        (
            "SELECT t.id FROM t JOIN (SELECT hs FROM q LIMIT 9) x ON t.d = x.hs ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT t.id FROM t JOIN (SELECT CAST(hs AS DATE) d FROM q LIMIT 9) x ON x.d = t.hs ORDER BY 1",
            "1;2;3;4",
        ),
        (
            "SELECT p.n, COUNT(*) FROM p JOIN t ON p.d = t.hs GROUP BY p.n ORDER BY 1",
            "1|3;2|1",
        ),
        ("UPDATE p JOIN t ON p.d = t.hs SET p.n = p.n + 10", "OK 2"),
        ("SELECT * FROM p ORDER BY 1", "1999-12-31|12;2024-01-01|11"),
        ("DELETE p FROM p JOIN q ON p.d = q.hs WHERE q.n = 1", "OK 1"),
        ("SELECT * FROM p ORDER BY 1", "1999-12-31|12"),
    ]);
}

#[test]
fn columns_of_derived_tables_compare_like_stored_ones() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, u BIGINT UNSIGNED, c DECIMAL(12,2), f DOUBLE, s VARCHAR(20), vb VARBINARY(20), d DATE, h DATETIME, tm TIME, y YEAR, en ENUM('5','b','z'), st SET('5','b','z'), b BIT(16))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 5, 5, 5, 5, '5', '5', '2024-01-01', '2024-01-01 00:00:00', '00:00:05', 2005, '5', '5', 5), (2, 20240101, 20240101, 20240101, 20240101, '2024-01-01', '2024-01-01', '2024-01-01', '2024-01-01 12:30:00', '12:30:00', 2024, 'z', 'b,z', 2024), (3, 0, 0, 0, 0, 'b', 'b', '1999-12-31', '1999-12-31 23:59:59', '-01:00:00', 1999, 'b', 'b', 0), (4, 123000, 123000, 1.5, 1.5, '12:30:00', '12:30:00', '2024-02-29', '2024-02-29 00:00:00', '12:30:00', 2000, 'z', '', 1), (5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), (6, 2005, 2005, 1970, 1970, '', '', '2005-05-05', '2005-05-05 05:05:05', '05:05:05', 1970, '5', '5', 53)",
            "OK 6",
        ),
        (
            "SELECT id, i = d, i < d, u = h, c = d, f < d, s = d, s < h, vb = d, vb < d, en = d, st < d, y = d, y < d, b = d, tm = d, tm < h FROM (SELECT DISTINCT * FROM t) q",
            "1|0|1|0|0|1|0|1|0|1|0|1|0|1|0|0|0;2|1|0|0|1|0|1|1|1|0|0|1|0|1|0|0|0;3|0|1|0|0|1|0|1|0|1|0|1|0|1|0|0|0;4|0|1|0|0|1|0|1|0|1|0|1|0|1|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|1|0|0|1|0|1|0|1|0|1|0|1|0|0|0",
        ),
        (
            "SELECT id, i = tm, i < tm, u = tm, c = tm, f < tm, s = tm, s < tm, vb = tm, vb < tm, en = tm, st < tm, y = tm, y < tm, b = tm FROM (SELECT DISTINCT * FROM t) q",
            "1|1|0|1|1|0|0|0|0|0|0|0|0|0|1;2|0|0|0|0|0|0|0|0|0|0|0|0|1|0;3|0|0|0|0|0|0|0|0|0|0|0|0|0|0;4|1|0|1|0|1|1|0|1|0|0|1|0|1|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|1|0|0|1|0|1|0|1|0|0|0|1|0",
        ),
        (
            "SELECT id, i = y, s = y, vb = y, c < y, f = y, en = y, st < y, b = y, i = en, i = st, i = b, s = en, s = st, vb = en, vb = b, en = st, en = b, st = b, s = i, vb = i, s = c, s < f, vb < c FROM (SELECT DISTINCT * FROM t) q",
            "1|0|0|0|1|0|0|1|0|0|0|1|1|1|1|1|1|0|0|1|1|1|0|0;2|0|1|1|0|0|0|1|1|0|0|0|0|0|0|1|0|0|0|0|0|0|1|1;3|0|0|0|1|0|0|1|0|0|0|1|1|1|1|1|1|0|0|1|1|1|0|0;4|0|0|0|1|0|0|1|0|0|0|0|0|0|0|0|0|0|0|0|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|0|0|0|1|0|1|0|0|0|0|0|0|0|0|1|0|0|0|0|0|1|1",
        ),
        (
            "SELECT id FROM (SELECT DISTINCT * FROM t) q WHERE i = d OR y = i OR s = i OR tm = i",
            "1;2;3;4",
        ),
        (
            "SELECT q.id, r.id FROM (SELECT DISTINCT * FROM t) q JOIN (SELECT DISTINCT * FROM t) r ON q.i = r.d ORDER BY 1, 2",
            "2|1;2|2",
        ),
        (
            "SELECT q.id, r.id FROM (SELECT DISTINCT * FROM t) q JOIN (SELECT DISTINCT * FROM t) r ON q.s = r.i ORDER BY 1, 2",
            "1|1;3|3;6|3",
        ),
        (
            "SELECT q.id, r.id FROM (SELECT DISTINCT * FROM t) q JOIN (SELECT DISTINCT * FROM t) r ON q.s = r.tm ORDER BY 1, 2",
            "4|2;4|4",
        ),
        (
            "SELECT q.id, r.id FROM (SELECT DISTINCT * FROM t) q JOIN (SELECT DISTINCT * FROM t) r ON q.en = r.i ORDER BY 1, 2",
            "",
        ),
        (
            "SELECT id, d = 20240101, d = '2024-01-01 10:00:00', d < 5, h = 20240101, tm = 123000, tm = '9:00', y = 5, y = '5', y < 2000.5, i = '5a', s = 5, en = 1, en = '5', st = 3, b = 0x35, d BETWEEN 20230101 AND 20240101, y BETWEEN 1 AND 5, tm BETWEEN '1:00' AND 130000 FROM (SELECT DISTINCT * FROM t) q",
            "1|1|0|0|1|0|0|1|1|0|1|1|1|1|0|0|1|1|0;2|1|0|0|0|1|0|0|0|0|0|0|0|0|0|0|1|0|1;3|0|0|0|0|0|0|0|0|1|0|0|0|0|0|0|0|0|0;4|0|0|0|0|1|0|0|0|1|0|0|0|0|0|0|0|0|1;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|0|0|0|0|0|0|0|1|0|0|1|1|0|1|0|0|1",
        ),
        (
            "SELECT id, i BETWEEN d AND h, s BETWEEN i AND u, d BETWEEN s AND h, s BETWEEN en AND st FROM (SELECT DISTINCT * FROM t) q",
            "1|0|1|1|1;2|1|0|1|0;3|0|1|1|1;4|0|0|1|0;5|NULL|NULL|NULL|NULL;6|0|0|1|0",
        ),
    ]);
}

#[test]
fn greatest_and_least_compare_dates() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, s VARCHAR(20), d DATE, h DATETIME, h3 DATETIME(3), tm TIME, y YEAR, c DECIMAL(16,2), f DOUBLE, en ENUM('2024-06-01','b'), vb VARBINARY(20), ts TIMESTAMP)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 5, '5', '2024-01-01', '2024-01-01 00:00:00', '2024-01-01 00:00:00.5', '00:00:05', 2005, 20240301, 20240301, 1, '2023-1-1', '2024-05-05 05:05:05'), (2, 20240101, '2024-1-1', '2024-01-01', '2024-01-01 12:30:00', '2024-01-01 12:30:00', '12:30:00', 2024, 5, 5, 2, 'x', '2024-05-05 05:05:05'), (3, 0, 'b', '1999-12-31', '1999-12-31 23:59:59','1999-12-31 23:59:59.999', '-01:00:00', 1999, 0, 0, 1, '20250101', '2024-05-05 05:05:05'), (6, 20300101, '', '2005-05-05', '2005-05-05 05:05:05', '2005-05-05 05:05:05.123', '05:05:05', 1970, NULL, NULL, NULL, NULL, NULL), (7, 0, '2024-01-01 10:00:00', '2024-01-01', '2005-05-05 05:05:05', '2005-05-05 05:05:05.123', '05:05:05', 1970, NULL, NULL, NULL, NULL, NULL)",
            "OK 5",
        ),
        (
            "SELECT id, GREATEST(i, d), LEAST(i, d), GREATEST(d, i), LEAST(d, i), GREATEST(i, h), LEAST(i, h), GREATEST(d, 20230601), LEAST(d, 20230601), LEAST(d, 5), GREATEST(d, 5) FROM t",
            "1|2024-01-01|2024-01-01|2024-01-01|2024-01-01|2024-01-01 00:00:00|2024-01-01 00:00:00|2024-01-01|2023-06-01|2024-01-01|2024-01-01;2|2024-01-01|2024-01-01|2024-01-01|2024-01-01|2024-01-01 12:30:00|2024-01-01 00:00:00|2024-01-01|2023-06-01|2024-01-01|2024-01-01;3|1999-12-31|0|1999-12-31|0|1999-12-31 23:59:59|0|2023-06-01|1999-12-31|1999-12-31|1999-12-31;6|2030-01-01|2005-05-05|2030-01-01|2005-05-05|2030-01-01 00:00:00|2005-05-05 05:05:05|2023-06-01|2005-05-05|2005-05-05|2005-05-05;7|2024-01-01|0|2024-01-01|0|2005-05-05 05:05:05|0|2024-01-01|2023-06-01|2024-01-01|2024-01-01",
        ),
        (
            "SELECT id, GREATEST(d, s), LEAST(d, s), GREATEST(s, d), LEAST(s, d), GREATEST(h, s), LEAST(h, s), LEAST(d, '2023-6-1'), GREATEST(d, '2023-6-1'), LEAST(h, '2023-6-1'), GREATEST(h, '2025-6-1') FROM t",
            "1|2024-01-01|2024-01-01|2024-01-01|2024-01-01|2024-01-01 00:00:00.000000|2024-01-01 00:00:00|2023-06-01|2024-01-01|2023-06-01 00:00:00|2025-06-01 00:00:00;2|2024-01-01|2024-01-01|2024-01-01|2024-01-01|2024-01-01 12:30:00.000000|2024-01-01 00:00:00.000000|2023-06-01|2024-01-01|2023-06-01 00:00:00|2025-06-01 00:00:00;3|1999-12-31|1999-12-31|1999-12-31|1999-12-31|1999-12-31 23:59:59.000000|1999-12-31 23:59:59|1999-12-31|2023-06-01|1999-12-31 23:59:59|2025-06-01 00:00:00;6|2005-05-05||2005-05-05||2005-05-05 05:05:05.000000||2005-05-05|2023-06-01|2005-05-05 05:05:05|2025-06-01 00:00:00;7|2024-01-01|2024-01-01|2024-01-01|2024-01-01|2024-01-01 10:00:00.000000|2005-05-05 05:05:05.000000|2023-06-01|2024-01-01|2005-05-05 05:05:05|2025-06-01 00:00:00",
        ),
        (
            "SELECT id, GREATEST(d, en), LEAST(d, en), GREATEST(d, vb), LEAST(d, vb), GREATEST(h, en), LEAST(h, vb), GREATEST(d, y), LEAST(d, y), GREATEST(tm, i), LEAST(tm, i), GREATEST(tm, s), LEAST(tm, s), GREATEST(tm, '9:00') FROM t",
            "1|2024-06-01|2024-01-01|x323032342d30312d3031|x323032332d30312d3031|2024-06-01 00:00:00.000000|x323032332d30312d30312030303a30303a30302e303030303030|2024-01-01|2005|5|00:00:05|5|00:00:05|9:00;2|2024-01-01|2024-01-01|x323032342d30312d3031|x323032342d30312d3031|2024-01-01 12:30:00.000000|x323032342d30312d30312031323a33303a3030|2024-01-01|2024|20240101|12:30:00|2024-1-1|12:30:00|9:00;3|2024-06-01|1999-12-31|x323032352d30312d3031|x313939392d31322d3331|2024-06-01 00:00:00.000000|x313939392d31322d33312032333a35393a35392e303030303030|1999-12-31|1999|0|-01:00:00|b|-01:00:00|9:00;6|NULL|NULL|NULL|NULL|NULL|NULL|2005-05-05|1970|20300101|05:05:05|05:05:05||9:00;7|NULL|NULL|NULL|NULL|NULL|NULL|2024-01-01|1970|05:05:05|0|2024-01-01 10:00:00|05:05:05|9:00",
        ),
        (
            "SELECT id, GREATEST(d, i) + 0, LEAST(d, s) + 0, GREATEST(h, i) + 0, LEAST(d, h) + 0, GREATEST(d, 5, 'x'), GREATEST(d, i, h), LEAST(d, i, s), GREATEST(DATE'2024-02-02', d), GREATEST(DATE'2024-02-02', '2024-3-3'), GREATEST('2024-3-3', NULL, d) FROM t",
            "1|20240101|0|20240101000000|20240101000000|2024-01-01|2024-01-01 00:00:00|2024-01-01|2024-02-02|2024-03-03|NULL;2|20240101|20240101|20240101123000|20240101000000|2024-01-01|2024-01-01 12:30:00|2024-01-01|2024-02-02|2024-03-03|NULL;3|19991231|0|19991231235959|19991231000000|1999-12-31|1999-12-31 23:59:59|0|2024-02-02|2024-03-03|NULL;6|20300101|0|20300101000000|20050505000000|2005-05-05|2030-01-01 00:00:00||2024-02-02|2024-03-03|NULL;7|20240101|20240101|20050505050505|20050505050505|2024-01-01|2024-01-01 00:00:00|0|2024-02-02|2024-03-03|NULL",
        ),
        (
            "SELECT id, GREATEST(tm, h) > '2024', LEAST(tm, d) = d, LENGTH(GREATEST(tm, d)), LENGTH(GREATEST(tm, h)), LEAST(tm, h) = h, LEAST(tm, h, i) FROM t",
            "E1525",
        ),
        (
            "CREATE TABLE c1 AS SELECT GREATEST(d, i) a, GREATEST(d, s) b, GREATEST(h, s) c, GREATEST(d, h) e, GREATEST(d, 5) f, LEAST(h3, 'x') g, GREATEST(d, tm) h, GREATEST(tm, h) i, GREATEST(tm, 5) j, GREATEST(d, d) k, GREATEST(h3, s) l, GREATEST(h, i) m FROM t",
            "E1292",
        ),
        ("SHOW CREATE TABLE c1", "E1146"),
    ]);
}

#[test]
fn greatest_and_least_of_dates_as_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(30), d DATE, h DATETIME, h3 DATETIME(3), ts TIMESTAMP, tm TIME, c DECIMAL(16,2), c0 DECIMAL(16,0), en ENUM('2024-06-01','b'), txt TEXT, vb VARBINARY(20), b BLOB)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-05-05 10:11:12.25', '2024-01-01', '2024-01-01 00:00:00', '2024-01-01 00:00:00.5', '2023-01-01 01:01:01', '01:02:03', 20240301, 20240301, 1, '2025-01-01', '2025-01-01', '2025-01-01'), (2, 'b', '2024-01-01', '2024-01-01 12:30:00', '2024-01-01 12:30:00', '2024-05-05 05:05:05', '12:30:00', 5, 5, 2, 'x', 'x', 'x'), (3, '2024-01-01x', '2024-01-01', '2024-01-01 12:30:00', '2024-01-01 12:30:00', '2024-05-05 05:05:05', '12:30:00', 20240101, 20240101, 2, 'x', 'x', 'x')",
            "OK 3",
        ),
        (
            "SELECT id, GREATEST(d, ts, s) a, GREATEST(ts, d, s) b, GREATEST(d, h, s) c, GREATEST(s, d, h3) d, GREATEST(d, ts, 5) e, GREATEST(h, ts, 5) f, GREATEST(d, CAST(ts AS DATETIME), '2020-01-01') g FROM t",
            "1|2024-05-05 10:11:12.250000|2024-05-05 10:11:12.250000|2024-05-05 10:11:12.250000|2024-05-05 10:11:12.250000|2024-01-01 00:00:00|2024-01-01 00:00:00|2024-01-01 00:00:00;2|2024-05-05 05:05:05.000000|2024-05-05 05:05:05.000000|2024-01-01 12:30:00.000000|2024-01-01 12:30:00.000000|2024-05-05 05:05:05|2024-05-05 05:05:05|2024-05-05 05:05:05;3|2024-05-05 05:05:05.000000|2024-05-05 05:05:05.000000|2024-01-01 12:30:00.000000|2024-01-01 12:30:00.000000|2024-05-05 05:05:05|2024-05-05 05:05:05|2024-05-05 05:05:05",
        ),
        (
            "SELECT id, GREATEST(d, txt) a, LEAST(d, txt) b, GREATEST(d, vb) c, GREATEST(d, b) d, GREATEST(h, txt) e, GREATEST(d, 0x35) f, LEAST(d, 0x323032302D30312D3031) g, GREATEST(d, NULL) h, GREATEST(d, s, NULL) i, GREATEST(d, TRUE) j, LEAST(d, FALSE) k FROM t",
            "1|2025-01-01|2024-01-01|x323032352d30312d3031|x323032352d30312d3031|2025-01-01 00:00:00.000000|x323032342d30312d3031|x323032302d30312d3031|NULL|NULL|2024-01-01|0;2|2024-01-01|2024-01-01|x323032342d30312d3031|x323032342d30312d3031|2024-01-01 12:30:00.000000|x323032342d30312d3031|x323032302d30312d3031|NULL|NULL|2024-01-01|0;3|2024-01-01|2024-01-01|x323032342d30312d3031|x323032342d30312d3031|2024-01-01 12:30:00.000000|x323032342d30312d3031|x323032302d30312d3031|NULL|NULL|2024-01-01|0",
        ),
        (
            "SELECT id, LEAST(d, s) + 0 a, LEAST(d, 5) + 0 b, GREATEST(d, 5) + 0 c, GREATEST(h, s) + 0 e, GREATEST(h3, s) * 1 f, GREATEST(d, 5) = 20240101 g, GREATEST(d, 5) > 5 h, IF(GREATEST(d, 5), 1, 0) i, -GREATEST(d, 5) j, SUM(GREATEST(d, 5)) OVER () k, ROUND(GREATEST(d, 5)) l, CAST(GREATEST(d, 5) AS SIGNED) m, CAST(GREATEST(d, 5) AS DECIMAL(20,2)) n, GREATEST(d, 5) DIV 1 o, GREATEST(d, 5) | 0 p, GREATEST(d, h) + 0 q FROM t",
            "1|20240101|0|20240101|20240505101112.25|20240505101112.25|1|1|1|-20240101|6072|20240101|20240101|20240101.00|20240101|20240101|20240101000000;2|0|0|20240101|20240101123000|20240101123000|1|1|1|-20240101|6072|20240101|20240101|20240101.00|20240101|20240101|20240101123000;3|20240101|0|20240101|20240101123000|20240101123000|1|1|1|-20240101|6072|20240101|20240101|20240101.00|20240101|20240101|20240101123000",
        ),
        (
            "SELECT id, GREATEST(d, 5) = d a, GREATEST(d, 5) = h b, GREATEST(h, 5) = d c, GREATEST(h, 5) = h d, GREATEST(d, s) = '2024-01-01' e, GREATEST(d, 5) IN ('2024-01-01', 'x') f, GREATEST(d, 5) BETWEEN '2023' AND '2025' g, GREATEST(d, '2024-1-1') = '2024-01-01' h, d = GREATEST(d, s) i, GREATEST(d, 5) + INTERVAL 1 DAY j, YEAR(GREATEST(d, 5)) k, DATE_FORMAT(GREATEST(h, 5), '%H:%i') l, DATEDIFF(GREATEST(d, 5), d) m FROM t",
            "1|1|1|1|1|0|1|1|1|0|2024-01-02|2024|00:00|0;2|1|0|1|1|1|1|1|1|1|2024-01-02|2024|12:30|0;3|1|0|1|1|1|1|1|1|1|2024-01-02|2024|12:30|0",
        ),
        (
            "SELECT MAX(GREATEST(d, 5)), MIN(LEAST(d, '2023-1-1')), GROUP_CONCAT(GREATEST(d, 5) ORDER BY id) FROM t",
            "2024-01-01|2023-01-01|2024-01-01,2024-01-01,2024-01-01",
        ),
        (
            "SELECT id FROM t WHERE GREATEST(d, '2024-1-1') = d AND GREATEST(d, 20240101) = '2024-01-01' ORDER BY GREATEST(d, 5), id",
            "1;2;3",
        ),
        (
            "SELECT id, GREATEST(d, @x), GREATEST(d, @y) FROM t, (SELECT @x := '2025-1-1', @y := 20260101) q",
            "1|2025-01-01|2026-01-01;2|2025-01-01|2026-01-01;3|2025-01-01|2026-01-01",
        ),
        (
            "SELECT GREATEST('0000-00-00', d), LEAST('0000-00-00', d), LEAST('2023-00-00', d), GREATEST(d, '2024-02-30'), LEAST(d, '2024-02-30') FROM t WHERE id = 1",
            "2024-01-01|0000-00-00|2023-00-00|2024-01-01|2024-01-01",
        ),
        (
            "CREATE TABLE c1 AS SELECT GREATEST(d, '2025-1-1') a, GREATEST(h, '2025-1-1') b, GREATEST(h, s) c, GREATEST(d, vb) e, GREATEST(d, txt) f FROM t",
            "E1292",
        ),
        ("SHOW CREATE TABLE c1", "E1146"),
        ("SELECT * FROM c1", "E1146"),
        ("UPDATE t SET d = GREATEST(d, '2025-6-1')", "OK 3"),
        ("UPDATE t SET d = GREATEST(d, 'x')", "E1292"),
        ("SELECT d FROM t", "2025-06-01;2025-06-01;2025-06-01"),
    ]);
}

#[test]
fn a_date_and_a_time_have_datetime_in_common() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, h3 DATETIME(3), tm TIME, tm2 TIME(2), ts TIMESTAMP NULL, y YEAR)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-01', '2024-01-01 10:00:00', '2024-01-01 10:00:00.125', '05:06:07', '05:06:07.25', '2024-01-01 11:00:00', 2024), (2, NULL, NULL, NULL, '30:00:00', '-01:00:00.50', NULL, 1999), (3, '1999-12-31', '1999-12-31 23:59:59', NULL, NULL, NULL, '1999-12-31 01:00:00', NULL)",
            "OK 3",
        ),
        (
            "SELECT id, COALESCE(d, tm) = d, COALESCE(h, tm) = h, COALESCE(tm, d) = TIMESTAMP(CURDATE(), tm), COALESCE(tm, h) = TIMESTAMP(CURDATE(), tm), COALESCE(tm2, d) = TIMESTAMP(CURDATE(), tm2), IFNULL(ts, tm) = ts, IFNULL(d, tm) > CURDATE() FROM t",
            "1|1|1|1|1|1|1|0;2|NULL|NULL|1|1|1|NULL|1;3|1|1|NULL|NULL|NULL|1|0",
        ),
        (
            "SELECT id, LENGTH(COALESCE(tm, d)) a, LENGTH(COALESCE(d, tm2)) b, LENGTH(COALESCE(tm2, d)) c, LENGTH(IF(id < 9, tm, h3)) e, RIGHT(COALESCE(tm, d), 8) f, RIGHT(IF(id < 9, tm2, d), 11) g, CASE id WHEN 1 THEN d ELSE tm END IS NULL h FROM t",
            "1|19|22|22|23|05:06:07|05:06:07.25|0;2|19|22|22|23|06:00:00|22:59:59.50|0;3|19|22|22|NULL|00:00:00|NULL|1",
        ),
        (
            "SELECT id, COALESCE(d, tm) + 0, IF(1, d, tm) + 0, IFNULL(h, tm) + 0, CONCAT(COALESCE(d, tm)), CAST(COALESCE(d, tm) AS CHAR), CAST(COALESCE(d, tm) AS SIGNED), CAST(IF(1, d, tm) AS DECIMAL(20,2)) FROM t WHERE id <> 2",
            "1|20240101000000|20240101|20240101100000|2024-01-01 00:00:00|2024-01-01 00:00:00|20240101000000|20240101.00;3|19991231000000|19991231|19991231235959|1999-12-31 00:00:00|1999-12-31 00:00:00|19991231000000|19991231.00",
        ),
        (
            "SELECT id, COALESCE(d, y), COALESCE(y, d), COALESCE(tm, y), COALESCE(d, 5), COALESCE(tm, 5), IFNULL(h, y), IF(1, d, y) FROM t",
            "1|2024-01-01|2024|05:06:07|2024-01-01|05:06:07|2024-01-01 10:00:00|2024-01-01;2|1999|1999|30:00:00|5|30:00:00|1999|NULL;3|1999-12-31|1999-12-31|NULL|1999-12-31|5|1999-12-31 23:59:59|1999-12-31",
        ),
        (
            "SELECT MAX(COALESCE(d, tm)) > CURDATE(), MIN(COALESCE(d, tm)), COUNT(DISTINCT COALESCE(d, h, tm)) FROM t",
            "1|1999-12-31 00:00:00|3",
        ),
        ("SELECT id FROM t ORDER BY COALESCE(d, tm), id", "3;1;2"),
        (
            "SELECT id FROM t ORDER BY IF(id < 9, d, tm) DESC, id",
            "1;3;2",
        ),
        (
            "SELECT COALESCE(d, tm) x, COUNT(*) FROM t WHERE id <> 2 GROUP BY x ORDER BY x",
            "1999-12-31 00:00:00|1;2024-01-01 00:00:00|1",
        ),
        (
            "CREATE TABLE c1 AS SELECT id, COALESCE(d, tm) a, IFNULL(tm2, d) b, IF(id = 1, h, tm) c, COALESCE(tm, h3) e, COALESCE(ts, tm) f, COALESCE(d, h3) g FROM t",
            "OK 3",
        ),
        (
            "SHOW CREATE TABLE c1",
            "c1|CREATE TABLE `c1` (
  `id` int NOT NULL,
  `a` datetime DEFAULT NULL,
  `b` datetime(2) DEFAULT NULL,
  `c` datetime DEFAULT NULL,
  `e` datetime(3) DEFAULT NULL,
  `f` datetime DEFAULT NULL,
  `g` datetime(3) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        ),
        (
            "SELECT LENGTH(x), x > '2020-01-01' FROM (SELECT d x FROM t WHERE id = 1 UNION SELECT tm FROM t WHERE id = 1) q ORDER BY 1, 2",
            "19|1;19|1",
        ),
        (
            "SELECT LENGTH(x), x > '2020-01-01' FROM (SELECT tm x FROM t WHERE id = 1 UNION SELECT h3 FROM t WHERE id = 1) q ORDER BY 1, 2",
            "23|1;23|1",
        ),
        (
            "SELECT id, CASE d WHEN tm THEN 1 WHEN h THEN 2 ELSE 3 END, NULLIF(d, tm), COALESCE(d, tm) BETWEEN '2023-01-01' AND '2025-01-01', COALESCE(d, tm) IN ('2024-01-01'), YEAR(COALESCE(d, tm)) = YEAR(d), HOUR(COALESCE(tm, d)), DATE_FORMAT(COALESCE(d, tm), '%H:%i:%s') FROM t",
            "1|3|2024-01-01|1|1|1|5|00:00:00;2|3|NULL|0|0|NULL|6|06:00:00;3|3|1999-12-31|0|0|1|0|00:00:00",
        ),
        (
            "CREATE TABLE d1 (id INT PRIMARY KEY, a DATE, b TIME, c DATETIME, e VARCHAR(30))",
            "OK 0",
        ),
        (
            "INSERT INTO d1 SELECT id, COALESCE(d, tm), COALESCE(tm, d), COALESCE(d, tm), COALESCE(d, tm) FROM t WHERE id <> 2",
            "OK 2",
        ),
        (
            "SELECT * FROM d1 ORDER BY 1",
            "1|2024-01-01|05:06:07|2024-01-01 00:00:00|2024-01-01 00:00:00;3|1999-12-31|00:00:00|1999-12-31 00:00:00|1999-12-31 00:00:00",
        ),
    ]);
}

#[test]
fn a_time_column_compares_with_a_string_that_is_no_time_as_text() {
    check(&[
        // The order of punctuation is that of the collation.
        ("SET NAMES utf8mb4", "OK 0"),
        (
            "CREATE TABLE t (id INT, tm TIME(6), a VARCHAR(30), KEY (id))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '10:00:00', '10:00:00.000000'), (2, '-01:00:00', 'x'), (3, '00:20:24', '10:00:00')",
            "OK 3",
        ),
        // A string that is read as a whole is a time.
        (
            "SELECT id, tm = '2024-01-05 10', tm = '10 :00', tm = '20240105100000', tm = '2024.01.05 10.00.00', tm > '.5', tm = '- 1' FROM t ORDER BY id",
            "1|1|1|1|1|1|0;2|0|0|0|0|0|0;3|0|0|0|0|1|0",
        ),
        // Any other string is compared with the text of the time.
        (
            "SELECT id, tm < '2024-01-01', tm = '2024-01-01', tm > '10::00', tm > '10:00:00 x', tm < '900:00:00' FROM t ORDER BY id",
            "1|1|0|1|1|1;2|1|0|0|0|1;3|1|0|0|0|1",
        ),
        (
            "SELECT id FROM t WHERE tm < '2024-01-01' ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id, (tm, 1) < ('2024-01-01', 2), tm >= (SELECT '2024-01-01') FROM t ORDER BY id",
            "1|1|0;2|1|0;3|1|0",
        ),
        // The text has all fraction digits of the type.
        (
            "SELECT id, tm = a, +tm = a, COALESCE(tm) = a, TIME '10:00:00.00' = a FROM t ORDER BY id",
            "1|1|1|1|0;2|0|0|0|0;3|0|0|0|0",
        ),
        ("SELECT id FROM t WHERE tm = a", "1"),
    ]);
}

#[test]
fn greatest_and_least_take_aliases_of_the_select_list() {
    check(&[
        (
            "CREATE TABLE t (id INT, d DATE, ts DATETIME, i INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-05', '2024-01-05 10:00:00', 3)",
            "OK 1",
        ),
        (
            "SELECT id, ts AS a1, d AS a2 FROM t HAVING GREATEST(a1, a2) <= a1",
            "1|2024-01-05 10:00:00|2024-01-05",
        ),
        (
            "SELECT id, i AS a1 FROM t ORDER BY GREATEST(a1 + 1, 2), LEAST(a1, 2)",
            "1|3",
        ),
        (
            "SELECT id, d AS a1 FROM t ORDER BY IF(1, GREATEST(a1, ts), a1) + 0",
            "1|2024-01-05",
        ),
        (
            "SELECT GREATEST(i, 2) g FROM t GROUP BY g HAVING GREATEST(g, 1) > 0",
            "3",
        ),
        ("SELECT MAX(i) AS m FROM t HAVING GREATEST(m, 1) > 0", "3"),
    ]);
}

#[test]
fn a_nullif_of_a_date_or_time_is_compared_as_a_string() {
    check(&[
        ("SET NAMES utf8mb4", "OK 0"),
        (
            "CREATE TABLE t (id INT, d DATE, dt DATETIME, ts TIMESTAMP, tm TIME, dt3 DATETIME(3), y YEAR)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '2024-01-05', '2024-01-05 10:00:00', '2024-01-05 10:00:00', '10:00:00', '2024-01-05 10:00:00.5', 2024)",
            "OK 1",
        ),
        (
            "SELECT NULLIF(dt, d) <=> 'x', NULLIF(dt, d) > '', NULLIF(ts, 1) = 'x', NULLIF(tm, 1) = '10:00' FROM t",
            "0|1|0|0",
        ),
        (
            "SELECT NULLIF(dt, 1) = '2024-1-5 10:00:00', NULLIF(dt3, 1) = '2024-01-05 10:00:00.500', NULLIF(y, 1) = '24', NULLIF(dt, 1) = 20240105100000, NULLIF(dt, 1) = d FROM t",
            "0|1|0|1|1",
        ),
        ("SELECT id FROM t WHERE NULLIF(dt, 1) > '2024-1-5'", ""),
        ("SELECT id FROM t WHERE NULLIF(dt, 1) <= d", "1"),
        (
            "SELECT MAX(NULLIF(dt, dt3)) m FROM t HAVING m < '10:00'",
            "",
        ),
        (
            "SELECT IFNULL(NULLIF(dt, 1), d) = '2024-1-5 10:00:00', IFNULL(NULLIF(dt, 1), d) + 0, COALESCE(NULLIF(d, 1), d) = 20240105, CAST(NULLIF(dt, 1) AS SIGNED), NULLIF(dt, 1) + 0 FROM t",
            "0|2024|0|2024|20240105100000",
        ),
    ]);
}

#[test]
fn a_number_column_takes_a_date_that_a_function_chose_as_its_text() {
    check(&[
        (
            "CREATE TABLE t (id INT, d DATE, dt DATETIME, tm TIME, n BIGINT, c DECIMAL(20,3), f DOUBLE, y YEAR)",
            "OK 0",
        ),
        (
            "INSERT INTO t (id, d, dt, tm) VALUES (1, '2024-01-05', '2024-01-05 10:00:00', '10:00:00')",
            "OK 1",
        ),
        ("UPDATE t SET c = IFNULL(dt, dt)", "E1366"),
        ("UPDATE t SET n = IFNULL(d, d)", "E1265"),
        ("UPDATE t SET n = CASE WHEN 1 THEN d END", "E1265"),
        ("UPDATE t SET f = +IFNULL(d, d)", "E1265"),
        ("UPDATE t SET f = IF(1, tm, tm)", "E1265"),
        ("UPDATE t SET n = GREATEST(d, d)", "E1265"),
        ("UPDATE t SET y = +d", "E1264"),
        (
            "UPDATE t SET n = +dt, c = +d, f = dt + INTERVAL 0 DAY",
            "OK 1",
        ),
        (
            "SELECT n, c, f FROM t",
            "20240105100000|20240105.000|20240105100000",
        ),
        ("SET sql_mode = ''", "OK 0"),
        ("UPDATE t SET n = IFNULL(dt, dt), f = IF(1, d, d)", "OK 1"),
        ("SELECT n, f FROM t", "2024|2024"),
    ]);
}

/// A date is after a year from the first of January of that year on, and never equal to a column
/// of it. A constant date next to a `YEAR` column is its year.
#[test]
fn a_date_compares_with_a_year_as_with_the_day_before_it() {
    check(&[
        (
            "CREATE TABLE t (id INT, y YEAR, d DATE, dt DATETIME, KEY k(y), KEY kd(d))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,2024,'2024-01-05','2024-01-05 10:00:00'),(2,1969,'1969-01-05','2000-01-01 00:00:00'),(3,2025,'2024-01-05','2024-01-01 00:00:00'),(4,2023,'2025-01-05',NULL)",
            "OK 4",
        ),
        ("SELECT id FROM t WHERE y = DATE '2024-01-05'", "1"),
        ("SELECT id FROM t WHERE y > DATE '2024-01-05'", "3"),
        (
            "SELECT id FROM t WHERE y >= TIMESTAMP '2024-01-05 00:00:00' ORDER BY id",
            "1;3",
        ),
        ("SELECT id FROM t WHERE d < y", "3"),
        (
            "SELECT id FROM t WHERE d > CAST(2024 AS YEAR) ORDER BY id",
            "1;3;4",
        ),
        ("SELECT id FROM t WHERE dt <= y", "3"),
        (
            "SELECT a.id, b.id FROM t a JOIN t b ON a.d > b.y WHERE a.id = 1 ORDER BY 1,2",
            "1|1;1|2;1|4",
        ),
        (
            "SELECT id, IF(1,d,d) > y, d > IF(1,y,y) FROM t ORDER BY id",
            "1|1|1;2|1|1;3|0|0;4|1|1",
        ),
    ]);
}

#[test]
fn a_number_above_the_range_is_no_time() {
    check(&[
        (
            "SELECT CAST(8385959 AS TIME), CAST(8385960 AS TIME), CAST(10000000 AS TIME), CAST(-10000000 AS TIME), CAST(20240105 AS TIME), CAST(1e7 AS TIME)",
            "838:59:59|NULL|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT CAST('10000000' AS TIME), CAST(8385959.5 AS TIME), CAST(20240105100000 AS TIME)",
            "838:59:59|838:59:59|10:00:00",
        ),
    ]);
}

/// `CAST(.. AS FLOAT)` keeps a `FLOAT`, not a `DOUBLE`.
#[test]
fn a_cast_to_float_rounds_the_value() {
    check(&[
        ("CREATE TABLE t (d DATE, dt DATETIME)", "OK 0"),
        (
            "INSERT INTO t VALUES ('2024-01-05','2024-01-05 10:00:00')",
            "OK 1",
        ),
        (
            "SELECT CAST(d AS FLOAT) = 20240105, CAST(d AS FLOAT) = d, CAST(d AS FLOAT) + 0, CAST(dt AS FLOAT) = dt FROM t",
            "0|0|20240104|0",
        ),
        (
            "SELECT CAST(16777217 AS FLOAT) = 16777216, CAST(1.1 AS FLOAT) = 1.1, CAST(16777217 AS REAL) = 16777217",
            "1|0|1",
        ),
        ("SELECT CAST('1e39' AS FLOAT)", "E1690"),
    ]);
}

/// A statement that writes rows in strict mode refuses a number that is compared with a date
/// column and is no date.
#[test]
fn a_change_refuses_a_number_that_is_no_date() {
    check(&[
        (
            "CREATE TABLE t (id INT, dt DATETIME, ts TIMESTAMP NULL)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-05 10:00:00','2024-01-05 10:00:00')",
            "OK 1",
        ),
        ("UPDATE t SET id = 1 WHERE dt = 20240105.5", "E1292"),
        ("UPDATE t SET id = 1 WHERE 100000.5 < dt", "E1292"),
        ("DELETE FROM t WHERE ts < 100000", "E1292"),
        ("DELETE FROM t WHERE ts < 1e5", "E1292"),
        (
            "DELETE FROM t WHERE dt < 100000 OR dt = 20240105100000.5 OR ts = 0",
            "OK 0",
        ),
        ("SELECT COUNT(*) FROM t WHERE dt > 20240105.5", "1"),
        ("SET sql_mode = ''", "OK 0"),
        ("DELETE FROM t WHERE dt = 20240105.5", "OK 0"),
    ]);
}

/// What is no date, compared with a date that an expression gives, is an error also without rows.
#[test]
fn a_string_that_is_no_date_beside_a_date_expression_is_an_error_without_rows() {
    check(&[
        ("CREATE TABLE e (id INT, d DATE, dt DATETIME)", "OK 0"),
        ("SELECT id FROM e WHERE +d >= ''", "E1525"),
        ("SELECT id FROM e WHERE +DATE '2024-01-05' >= ''", "E1525"),
        ("SELECT id FROM e GROUP BY id HAVING MAX(d) >= ''", "E1525"),
        (
            "SELECT id FROM e WHERE (CAST(d AS DATETIME), +d) <=> (NULL, '')",
            "E1525",
        ),
        (
            "SELECT id FROM e WHERE (NULLIF(dt,1) + INTERVAL 1 DAY) = ''",
            "",
        ),
    ]);
}

#[test]
fn a_date_or_time_column_refuses_a_number_that_is_neither() {
    check(&[
        (
            "CREATE TABLE t (d DATE, dt DATETIME(3), tm TIME(3))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES ('2024-01-05','2024-01-05 10:00:00','10:00:00')",
            "OK 1",
        ),
        ("UPDATE t SET dt = 20240105.5", "E1292"),
        ("UPDATE t SET d = 20240105.5", "E1292"),
        ("UPDATE t SET dt = 2.02401055e7", "E1292"),
        ("UPDATE t SET tm = 20240125340106.5", "E1292"),
        ("UPDATE t SET tm = 20240230100000", "E1292"),
        (
            "SELECT CAST(20240125340106.5 AS TIME), TIME(20240105106000), CAST(20240105100000.5 AS TIME)",
            "NULL|NULL|10:00:01",
        ),
        ("UPDATE t SET d = d WHERE 99999999 > +(+dt)", "E1292"),
        ("UPDATE t SET d = d WHERE (SELECT d) > 99999999", "E1292"),
        ("SET sql_mode = ''", "OK 0"),
        ("UPDATE t SET dt = 20240105.5", "OK 1"),
        ("SELECT dt FROM t", "2024-01-05 00:00:00"),
    ]);
}

/// A `NULLIF` of a date is a string, in which a function of times finds no time.
#[test]
fn a_nullif_of_a_date_gives_no_time() {
    check(&[
        ("CREATE TABLE t (d DATE, dt DATETIME, tm TIME)", "OK 0"),
        (
            "INSERT INTO t VALUES ('2024-01-05','2024-01-05 10:00:00','10:00:00')",
            "OK 1",
        ),
        (
            "SELECT TIME(NULLIF(d,dt)), CAST(NULLIF(d,dt) AS TIME), HOUR(NULLIF(d,1)), ADDTIME(NULLIF(d,1),1), TIME(IFNULL(d,d)), HOUR(NULLIF(dt,1)), YEAR(NULLIF(d,1)) FROM t",
            "NULL|NULL|NULL|NULL|00:00:00|10|2024",
        ),
        ("UPDATE t SET tm = TIME(NULLIF(d,dt))", "E1292"),
        ("UPDATE t SET tm = NULLIF(d,dt)", "E1292"),
    ]);
}

/// Next to a `TIME` column a constant date is its time of day.
#[test]
fn a_time_column_reads_a_constant_date_as_its_time() {
    check(&[
        (
            "CREATE TABLE t (id INT, tm TIME, tm3 TIME(3), KEY k(tm))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'10:00:00','10:00:00.5'),(2,'00:00:00','23:59:59.5'),(3,'-10:00:00','00:00:00')",
            "OK 3",
        ),
        ("SELECT id FROM t WHERE tm = DATE '1970-01-02'", "2"),
        (
            "SELECT id FROM t WHERE tm <= TIMESTAMP '2023-12-31 23:59:59' ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE +tm = TIMESTAMP '2023-12-31 10:00:00'",
            "1",
        ),
        (
            "SELECT id FROM t WHERE tm3 = CAST('2023-12-31 10:00:00.4999' AS DATETIME(4))",
            "1",
        ),
        (
            "SELECT id, tm = TIMESTAMP '2024-01-05 10:00:00', IFNULL(tm,tm) = TIMESTAMP '2024-01-05 10:00:00' FROM t ORDER BY id",
            "1|1|0;2|0|0;3|0|0",
        ),
    ]);
}

/// Next to a number that is not compared with a date column itself, a date or time is the number
/// that its digits spell.
#[test]
fn a_date_or_time_beside_a_number_column_is_a_number() {
    check(&[
        (
            "CREATE TABLE t (id INT, db DOUBLE, bi BIGINT, tm TIME, KEY k(db))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (7,20240106000000,20240106000000,'10:00:00')",
            "OK 1",
        ),
        (
            "SELECT DATE '2024-01-06' >= db, TIME '12:30:00' > db, TIME '12:30:00' > bi, tm > db, tm < bi, +tm > db, CAST('12:30:00' AS TIME) > db FROM t",
            "0|0|0|0|1|0|0",
        ),
        ("SELECT id FROM t WHERE db < TIME '12:30:00'", ""),
        ("SELECT id FROM t WHERE TIME '12:30:00' <= bi", "7"),
        ("SELECT id FROM t WHERE tm < db", "7"),
        ("SELECT id FROM t WHERE db >= CURDATE()", "7"),
    ]);
}

#[test]
fn greatest_and_least_of_dates_stay_dates_inside_a_choice() {
    check(&[
        (
            "CREATE TABLE t (d DATE, dt DATETIME, dt3 DATETIME(3), bi BIGINT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES ('2024-01-06','2023-12-31 23:59:59','2024-01-06 00:00:00',2024)",
            "OK 1",
        ),
        (
            "SELECT COALESCE(GREATEST(d, d), d) + 0, IFNULL(GREATEST(dt3, dt), d) + 0, IF(1, GREATEST(d, d), d) + 0 FROM t",
            "20240106|20240106000000.000|20240106",
        ),
        (
            "SELECT COALESCE(GREATEST(dt3, dt3), d) = bi, COALESCE(GREATEST(dt3, dt3), d) = 20240106000000 FROM t",
            "0|1",
        ),
    ]);
}

#[test]
fn year_of_a_date_compares_with_a_date_as_a_year() {
    check(&[
        ("CREATE TABLE t (id INT, d DATE, dt DATETIME)", "OK 0"),
        (
            "INSERT INTO t VALUES (1,'1970-01-02','2024-01-05 00:00:00')",
            "OK 1",
        ),
        (
            "SELECT YEAR(dt) < d, +YEAR(dt) < d, MAX(YEAR(dt)) < d, YEAR(dt) < DATE '1970-01-02', (SELECT YEAR(dt)) < d FROM t GROUP BY dt, d",
            "0|0|0|0|0",
        ),
        ("SELECT id FROM t WHERE YEAR(dt) < d", ""),
        ("SELECT id FROM t WHERE d < YEAR(dt)", "1"),
    ]);
}
