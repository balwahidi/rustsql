//! The values that expressions of several types give. All expected results come from MySQL 8.4.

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
fn if_and_case_give_the_number_of_the_chosen_branch() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, u INT UNSIGNED, c DECIMAL(8,2), f DOUBLE, s VARCHAR(20), d DATE, h DATETIME, tm TIME, y YEAR, en ENUM('z','5','b'), st SET('5','a','b'), vb VARBINARY(20), bt BIT(12))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES
     (1, 5, 5, 5.00, 5.5, '5', '2024-01-01', '2024-01-01 00:00:00', '00:00:05', 2005, '5', '5', '5', 5),
     (2, 20240101, 20240101, 1.50, 1.5, '2024-01-01', '2024-01-01', '2024-01-01 12:30:00', '12:30:00', 2024, 'z', 'a', '2024-01-01', 2024),
     (3, 0, 0, 0.50, 0, 'b', '1999-12-31', '1999-12-31 23:59:59', '-01:00:00', 1999, 'b', 'b', 'b', 0),
     (4, 123000, 4294967295, 0.00, -2.5, '12:30:00', '2024-02-29', '2024-02-29 00:00:00', '00:00:00', 2000, 'z', '', '', 1),
     (5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
     (6, 0, 1, 1.00, 1, '', '2005-05-05', '2005-05-05 05:05:05', '05:05:05', 1970, '5', '5,a', '12abc', 53)",
            "OK 6",
        ),
        (
            "SELECT id, s, s < d, CONCAT(s) < d, IF(id < 9, s, s) < d, IF(id < 4, i, s) < d, IF(id < 4, i, d) < d, IF(id<4, s, i) < d, IFNULL(s, i) < d, COALESCE(i, s) < d, CONCAT(i) < d, (SELECT s) < d FROM t",
            "1|5|1|1|NULL|NULL|NULL|NULL|1|1|1|1;2|2024-01-01|0|0|0|0|0|0|0|0|0|0;3|b|1|1|NULL|1|1|NULL|1|1|1|1;4|12:30:00|1|1|NULL|NULL|0|NULL|1|1|1|1;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6||1|1|NULL|NULL|0|1|1|1|1|1",
        ),
        (
            "SELECT id, s, s = d, CONCAT(s) = d, IF(id < 9, s, s) = d, IF(id < 4, i, s) = d, IF(id < 4, i, d) = d, IF(id<4, s, i) = d, IFNULL(s, i) = d, COALESCE(i, s) = d, CONCAT(i) = d, (SELECT s) = d FROM t",
            "1|5|0|0|NULL|NULL|NULL|NULL|0|0|0|0;2|2024-01-01|1|1|1|1|1|1|1|1|1|1;3|b|0|0|NULL|0|0|NULL|0|0|0|0;4|12:30:00|0|0|NULL|NULL|1|NULL|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6||0|0|NULL|NULL|1|0|0|0|0|0",
        ),
        (
            "SELECT id, s, s = h, CONCAT(s) = h, IF(id < 9, s, s) = h, IF(id < 4, i, s) = h, IF(id < 4, i, d) = h, IF(id<4, s, i) = h, IFNULL(s, i) = h, COALESCE(i, s) = h, CONCAT(i) = h, (SELECT s) = h FROM t",
            "1|5|0|0|NULL|NULL|NULL|NULL|0|0|0|0;2|2024-01-01|0|0|0|0|0|0|0|0|0|0;3|b|0|0|NULL|0|0|NULL|0|0|0|0;4|12:30:00|0|0|NULL|NULL|1|NULL|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6||0|0|NULL|NULL|0|0|0|0|0|0",
        ),
        (
            "SELECT id, s, s < tm, CONCAT(s) < tm, IF(id < 9, s, s) < tm, IF(id < 4, i, s) < tm, IF(id < 4, i, d) < tm, IF(id<4, s, i) < tm, IFNULL(s, i) < tm, COALESCE(i, s) < tm, CONCAT(i) < tm, (SELECT s) < tm FROM t",
            "1|5|0|0|0|0|0|0|0|0|0|0;2|2024-01-01|0|0|0|0|0|0|0|0|0|0;3|b|0|0|0|0|0|0|0|0|0|0;4|12:30:00|0|0|0|0|0|0|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6||1|1|1|1|0|1|1|1|1|1",
        ),
        (
            "SELECT id, IF(id < 9, d, i) < i, IF(id < 9, d, h) + 0, IF(id < 9, d, h) < 20240105, IF(id<9, d, tm) + 0, IF(id<9, tm, d) + 0, IF(id<9, tm, d) < 5, IF(id < 9, h, tm) + 0, COALESCE(d, h) + 0, COALESCE(d,h) < 20240105, COALESCE(d, i) + 0 FROM t",
            "1|0|20240101|1|20240101|5|0|20240101000000|20240101000000|1|2024;2|0|20240101|1|20240101|123000|0|20240101123000|20240101000000|1|2024;3|0|19991231|1|19991231|-10000|1|19991231235959|19991231000000|1|1999;4|0|20240229|0|20240229|0|1|20240229000000|20240229000000|0|2024;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|20050505|1|20050505|50505|0|20050505050505|20050505000000|1|2005",
        ),
        (
            "SELECT id, IF(id < 9, d, i) / 2, IF(id < 9, d, h) / 2, IF(id < 9, i, h) / 2, IF(id < 9, i, s) / 2, IF(id < 9, c, s) + c, IF(id < 9, en, i) / 2, IF(id < 9, y, d) + 0, IF(id < 9, bt, i) + 0, IF(id < 9, bt, d) + 0, IF(id < 9, bt, s) + 0, IF(id < 9, bt, bt) + 0 FROM t",
            "1|10120050.5|10120050.5000|2.5|2.5|10|1|2005|5|5|5|5;2|10120050.5|10120050.5000|10120050.5|10120050.5|3|0.5|2024|2024|2024|2024|2024;3|9995615.5|9995615.5000|0|0|1|1.5|1999|0|0|0|0;4|10120114.5|10120114.5000|61500|61500|0|0.5|2000|1|1|1|1;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|10025252.5|10025252.5000|0|0|2|1|1970|53|53|53|53",
        ),
        (
            "SELECT id, IF(id < 9, d, i) < y, IF(id < 9, en, i) < y, IF(id<9, en, st) = 2, IF(id<9, en, st) < bt, IF(id<9, bt, s) < 7, IF(id<9, bt, s) < i, IF(id<9, bt, d) = 5 FROM t",
            "1|0|1|1|1|1|0|1;2|0|1|0|1|0|1|0;3|0|1|0|0|1|0|0;4|0|1|0|0|1|1|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|1|1|1|0|0|0",
        ),
        (
            "SELECT id, IF(id < 9, en, i) < s, IF(id < 9, en, i) < en, IF(id < 9, en, en) < en, IF(id < 9, en, en) = 2, IF(id<9, en, en) + 0, IF(id<9, tm, i) < tm, IF(id<9, tm, i) < h, IF(id<9, tm, tm) + 0, IF(id<9, i, tm) < y FROM t",
            "1|0|0|0|1|2|0|0|5|1;2|0|0|0|0|1|0|0|123000|0;3|0|0|0|0|3|0|0|-10000|1;4|0|0|0|0|1|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|0|0|0|1|2|0|0|50505|1",
        ),
        (
            "SELECT id, IF(id < 9, vb, i) + 0, IF(id < 9, 0x35, i) + 0, IF(id < 9, 0x35, '1') + 0, COALESCE(0x35, i) + 0, IFNULL(0x35, 1) + 0, IF(id < 9, 0x35, 1) < 6, COALESCE(0x35, 1) < 6, COALESCE(NULL, 0x35) + 0, 0x35 + 0, COALESCE(0x35, 1) FROM t",
            "1|5|53|53|5|5|0|1|5|53|x35;2|2024|53|53|5|5|0|1|5|53|x35;3|0|53|53|5|5|0|1|5|53|x35;4|0|53|53|5|5|0|1|5|53|x35;5|NULL|53|53|5|5|0|1|5|53|x35;6|12|53|53|5|5|0|1|5|53|x35",
        ),
        (
            "SELECT id, SUM(IF(id < 9, d, i)), AVG(IF(id < 9, en, i)), MAX(IF(id < 9, en, i)), SUM(IF(id < 9, d, h)), BIT_OR(IF(id < 9, en, s)), SUM(IF(id < 9, h, i)) FROM t GROUP BY id",
            "1|20240101|2|5|20240101|2|20240101000000;2|20240101|1|z|20240101|1|20240101123000;3|19991231|3|b|19991231|3|19991231235959;4|20240229|1|z|20240229|1|20240229000000;5|NULL|NULL|NULL|NULL|0|NULL;6|20050505|2|5|20050505|2|20050505050505",
        ),
        (
            "SELECT id, IF(id < 9, d, i) BETWEEN 5 AND 20250101, IF(id < 9, en, i) IN (1, 2), IF(id < 9, en, i) IN (1, 'z'), IF(id < 9, d, i) IN (20240101, 5), 2 BETWEEN IF(id < 9, en, i) AND 5, CASE IF(id < 9, en, i) WHEN 2 THEN 'two' ELSE 'no' END FROM t",
            "1|1|1|0|1|1|two;2|1|1|1|1|1|no;3|1|0|0|0|0|no;4|1|1|1|0|1|no;5|NULL|NULL|NULL|NULL|NULL|no;6|1|1|0|0|1|two",
        ),
        (
            "SELECT id, CAST(IF(id < 9, d, i) AS SIGNED), CAST(IF(id < 9, d, i) AS DECIMAL(20,2)), CAST(IF(id < 9, d, i) AS DOUBLE), CAST(IF(id < 9, en, i) AS SIGNED), CAST(IF(id < 9, en, i) AS DECIMAL(5,2)), CAST(IF(id<9, d, h) AS SIGNED), CAST(IF(id<9, tm, i) AS SIGNED), CAST(IF(id<9, tm, i) AS TIME), CAST(IF(id<9, d, i) AS DATE) FROM t",
            "1|2024|20240101.00|20240101|5|2.00|20240101|0|00:00:05|2024-01-01;2|2024|20240101.00|20240101|0|1.00|20240101|12|12:30:00|2024-01-01;3|1999|19991231.00|19991231|0|3.00|19991231|-1|-01:00:00|1999-12-31;4|2024|20240229.00|20240229|0|1.00|20240229|0|00:00:00|2024-02-29;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|2005|20050505.00|20050505|5|2.00|20050505|5|05:05:05|2005-05-05",
        ),
        (
            "SELECT id, -IF(id < 9, d, i), ROUND(IF(id < 9, d, i)), ABS(IF(id < 9, en, i)), FLOOR(IF(id < 9, tm, i)), MOD(IF(id < 9, d, i), 7), SQRT(IF(id < 9, en, i)), POW(IF(id < 9, en, i), 2), TRUNCATE(IF(id < 9, d, i), -2), SIGN(IF(id<9, tm, i)), CEIL(IF(id<9, en, i)), LOG2(IF(id<9, en, i)), GREATEST(IF(id < 9, en, i), 2), CONV(IF(id<9,en,i), 10, 2) FROM t",
            "1|-20240101|20240101|2|5|0|1.4142135623730951|4|20240100|1|2|1|5|101;2|-20240101|20240101|1|123000|0|1|1|20240100|1|1|0|z|0;3|-19991231|19991231|3|-10000|1|1.7320508075688772|9|19991200|-1|3|1.584962500721156|b|0;4|-20240229|20240229|1|0|2|1|1|20240200|0|1|0|z|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|-20050505|20050505|2|50505|6|1.4142135623730951|4|20050500|1|2|1|5|101",
        ),
        (
            "SELECT id, IF(id < 9, en, i) | 0, IF(id < 9, d, i) & 255, ~IF(id < 9, en, i), IF(id < 9, d, i) XOR 1, NOT IF(id < 9, en, i), IF(id < 9, en, i) IS TRUE, IF(id < 9, tm, i) AND 1, IF(IF(id < 9, en, i), 'y', 'n'), CASE WHEN IF(id < 9, en, i) THEN 'y' ELSE 'n' END FROM t",
            "1|2|229|18446744073709551613|0|0|1|1|y|y;2|1|229|18446744073709551614|0|0|1|1|y|y;3|3|191|18446744073709551612|0|0|1|1|y|y;4|1|101|18446744073709551614|0|0|1|0|y|y;5|NULL|NULL|NULL|NULL|NULL|0|NULL|n|n;6|2|73|18446744073709551613|0|0|1|1|y|y",
        ),
        (
            "SELECT id, IF(id < 9, IF(id < 9, en, s), i) + 0, IFNULL(IF(id < 9, en, i), 1) + 0, COALESCE(IF(id < 9, en, i), 1) + 0, IF(id < 9, IFNULL(en, 1), i) + 0, IF(id < 9, COALESCE(en, 's'), i) + 0, NULLIF(IF(id < 9, en, i), 7) + 0, MAX(IF(id<9, en, i)) + 0 FROM t GROUP BY id",
            "1|2|5|5|5|5|2|5;2|1|0|0|0|0|1|0;3|3|0|0|0|0|3|0;4|1|0|0|0|0|1|0;5|NULL|1|1|1|0|NULL|NULL;6|2|5|5|5|5|2|5",
        ),
        (
            "SELECT id, IFNULL(en, 's') + 0, COALESCE(en, 's') + 0, COALESCE(en, en) + 0, COALESCE(en) + 0, IFNULL(d, i) + 0, COALESCE(tm, i) + 0, NULLIF(en, 7) + 0, NULLIF(d, 7) + 0, NULLIF(tm, 7) + 0, NULLIF(en, 7) = 1, NULLIF(en, 'q') + 0, NULLIF(bt, 7) + 0, LEAST(en, 's') + 0 FROM t",
            "1|5|5|5|5|2024|0|2|20240101|5|0|2|5|5;2|0|0|0|0|2024|12|1|20240101|123000|1|1|2024|0;3|0|0|0|0|1999|-1|3|19991231|-10000|0|3|0|0;4|0|0|0|0|2024|0|1|20240229|0|1|1|1|0;5|0|0|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL;6|5|5|5|5|2005|5|2|20050505|50505|0|2|53|5",
        ),
        (
            "CREATE TABLE en (id INT PRIMARY KEY, e ENUM('x','yy'), s SET('p','q'), v VARCHAR(9), d DATE, t TIME)",
            "OK 0",
        ),
        (
            "INSERT INTO en VALUES (1,'yy','p,q','7a','2024-01-02','01:02:03'),(2,NULL,NULL,NULL,NULL,NULL)",
            "OK 2",
        ),
        (
            "SELECT CASE WHEN 1 THEN e END+0 FROM en",
            "2;NULL",
        ),
        (
            "SELECT IF(1,e,0)+0 FROM en",
            "2;NULL",
        ),
        (
            "SELECT IF(id=1,e,v)+0 FROM en",
            "2;NULL",
        ),
        (
            "SELECT IFNULL(e,v)+0 FROM en",
            "0;NULL",
        ),
        (
            "SELECT COALESCE(e,v)+0 FROM en",
            "0;NULL",
        ),
        (
            "SELECT COALESCE(s,'x')+0 FROM en",
            "0;0",
        ),
        (
            "SELECT NULLIF(e,'x')+0 FROM en",
            "2;NULL",
        ),
        (
            "SELECT CASE WHEN 1 THEN d ELSE v END+0 FROM en",
            "20240102;NULL",
        ),
        (
            "SELECT IF(1,t,v)+0 FROM en",
            "10203;NULL",
        ),
        (
            "SELECT COALESCE(d,v)+0 FROM en",
            "2024;NULL",
        ),
        (
            "SELECT SUM(CASE WHEN 1 THEN e END), SUM(IF(1,e,'')), MAX(CASE WHEN 1 THEN e END)+0 FROM en",
            "2|2|0",
        ),
        (
            "SELECT ABS(CASE WHEN 1 THEN e END), CAST(CASE WHEN 1 THEN e END AS SIGNED), CASE WHEN 1 THEN e END=2 FROM en",
            "2|0|1;NULL|NULL|NULL",
        ),
        (
            "SELECT id, IF(id < 9, s, 'x') + 0, SUM(IF(id < 9, s, 'x')), CASE WHEN id < 9 THEN s ELSE 5 END = 3 FROM en GROUP BY id",
            "1|3|3|1;2|NULL|NULL|NULL",
        ),
        (
            "SELECT id, IF(id < 2, e, 5) + 0, CASE id WHEN 1 THEN t WHEN 2 THEN d ELSE v END + 0, COUNT(DISTINCT IF(id < 2, e, 5)) FROM en GROUP BY id",
            "1|2|10203|1;2|5|NULL|1",
        ),
        (
            "SELECT id FROM en WHERE IF(id < 9, e, 'x') = 2",
            "1",
        ),
        (
            "SELECT id FROM en WHERE CASE WHEN id < 9 THEN d ELSE v END > 20240101",
            "1",
        ),
        (
            "SELECT id FROM en WHERE CASE WHEN id < 9 THEN d ELSE v END BETWEEN 20240101 AND 20240103",
            "1",
        ),
        (
            "UPDATE en SET v = IF(id < 9, e, 'x') + 0 WHERE IF(id < 9, e, 'x') = 2",
            "OK 1",
        ),
        (
            "SELECT id, v FROM en",
            "1|2;2|NULL",
        ),
    ]);
}

#[test]
fn derived_tables_keep_the_digits_that_a_quotient_shows() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, dc DECIMAL(8,2), a INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1.50,3),(2,17.00,7),(3,0.00,9)",
            "OK 3",
        ),
        (
            "SELECT x * 3 FROM (SELECT 1/3 x FROM t LIMIT 1) q",
            "0.9999",
        ),
        (
            "SELECT x * 3 FROM (SELECT 1/3 x FROM t) q",
            "1.0000;1.0000;1.0000",
        ),
        (
            "SELECT x * 3 FROM (SELECT DISTINCT 1/3 x FROM t) q",
            "0.9999",
        ),
        (
            "SELECT x * 3 FROM (SELECT AVG(a) / 3 x FROM t) q",
            "6.33333333",
        ),
        (
            "SELECT x * 3 FROM (SELECT AVG(a) / 7 x FROM t GROUP BY id) q",
            "1.28571429;3.00000000;3.85714287",
        ),
        (
            "SELECT x * 3 FROM (SELECT 1/3 x UNION SELECT 2/3) q",
            "0.9999;2.0001",
        ),
        (
            "SELECT x * 3 FROM (SELECT 1/3 x UNION ALL SELECT 2/3) q",
            "0.9999;2.0001",
        ),
        ("SELECT x * 3 FROM (SELECT 1/3 x) q", "0.9999"),
        (
            "SELECT x * 3 FROM (SELECT dc/3 x FROM t ORDER BY id) q",
            "1.500000;17.000000;0.000000",
        ),
        (
            "SELECT x * 3 FROM (SELECT dc/3 x FROM t ORDER BY id LIMIT 2) q",
            "1.500000;17.000001",
        ),
        (
            "WITH q AS (SELECT dc/7 x FROM t) SELECT x * 3 FROM q",
            "0.642857;7.285714;0.000000",
        ),
        (
            "WITH q AS (SELECT dc/7 x FROM t) SELECT q.x * 3 FROM q JOIN q p ON q.x = p.x",
            "0.642857;7.285714;0.000000",
        ),
        (
            "WITH q AS (SELECT dc/7 x FROM t LIMIT 5) SELECT q.x * 3 FROM q",
            "0.642858;7.285713;0.000000",
        ),
        (
            "WITH RECURSIVE q AS (SELECT 1/7 x, 1 n UNION ALL SELECT x / 3, n + 1 FROM q WHERE n < 4) SELECT x, x * 3 FROM q",
            "0.1429|0.4287;0.0476|0.1428;0.0159|0.0477;0.0053|0.0159",
        ),
        ("CREATE VIEW v AS SELECT dc/7 x FROM t", "OK 0"),
        ("SELECT x * 3 FROM v", "0.642857;7.285714;0.000000"),
        ("CREATE VIEW w AS SELECT DISTINCT dc/7 x FROM t", "OK 0"),
        ("SELECT x * 3 FROM w", "0.642858;7.285713;0.000000"),
        (
            "SELECT x * 3 FROM (SELECT dc/7 x, ROW_NUMBER() OVER () n FROM t) q",
            "0.642858;7.285713;0.000000",
        ),
        ("SELECT (SELECT dc/7 FROM t LIMIT 1) * 3", "0.642857"),
        ("SELECT (SELECT AVG(a)/7 FROM t) * 3", "2.71428571"),
        (
            "SELECT SUM(x) FROM (SELECT dc/7 x FROM t LIMIT 5) q",
            "2.642857",
        ),
        (
            "SELECT id FROM t WHERE dc/7 = (SELECT dc/7 FROM t WHERE id = 1)",
            "1",
        ),
        (
            "SELECT id FROM t WHERE dc/7 IN (SELECT dc/7 FROM t)",
            "1;2;3",
        ),
        (
            "SELECT x FROM (SELECT dc/7 x FROM t LIMIT 5) q WHERE x = 0.214286",
            "0.214286",
        ),
        (
            "SELECT t.id FROM t JOIN (SELECT dc/7 x FROM t LIMIT 5) q ON t.dc/7 = q.x",
            "3",
        ),
        ("SELECT 1/7 * 7 FROM t GROUP BY 1/7 LIMIT 1", "1.0000"),
        (
            "SELECT dc/7 x FROM t GROUP BY x HAVING x * 7 > 1.4999",
            "0.214286;2.428571",
        ),
        (
            "SELECT AVG(a)/7*7, SUM(dc)/7*7, SUM(dc/7)*7 FROM t",
            "6.33333333|18.500000|18.500000",
        ),
        ("SELECT x * 3 FROM (SELECT AVG(a) x FROM t) q", "18.9999"),
        (
            "SELECT x * 7 FROM (SELECT AVG(a) x FROM t GROUP BY id DIV 2) q",
            "21.0000;56.0000",
        ),
    ]);
}
