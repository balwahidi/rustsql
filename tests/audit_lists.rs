//! `IN`, `BETWEEN`, `CASE` and subqueries over operands of different types. All expected results
//! come from MySQL 8.4.10.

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
fn merged_date_choices_compare_calendar_digits_but_text_stays_text() {
    check(&[
        ("CREATE TABLE t(d DATE, dt DATETIME, y YEAR)", "OK 0"),
        (
            "INSERT INTO t VALUES ('1970-01-02','2024-02-29 12:30:00',2024)",
            "OK 1",
        ),
        ("SELECT d < '00:00:00', d < '10:00:00' FROM t", "0|1"),
        (
            "SELECT IF(0,NULLIF(dt,d),CAST(dt AS TIME))=CASE WHEN 0 THEN dt ELSE TIME '12:30:00' END FROM t",
            "1",
        ),
        (
            "SELECT NULLIF(IF(1,CAST(dt AS CHAR),'x'),2024),NULLIF(IF(1,dt,y),2024) FROM t",
            "NULL|2024-02-29 12:30:00",
        ),
        (
            "WITH q AS (SELECT IF(0,NULLIF(dt,d),d) a,CAST('1970-01-02' AS DOUBLE) b FROM t) SELECT a,a<=>b FROM q",
            "1970-01-02|0",
        ),
        (
            "SELECT a,a<=>b FROM (SELECT IF(0,NULLIF(dt,d),d) a,CAST('1970-01-02' AS DOUBLE) b FROM t LIMIT 1) q",
            "1970-01-02|1",
        ),
        (
            "WITH q AS (SELECT IF(0,NULLIF(CAST(dt AS CHAR),d),CAST(d AS CHAR)) a,CAST('1970-01-02' AS DOUBLE) b FROM t) SELECT a,a<=>b FROM q",
            "1970-01-02|1",
        ),
    ]);
}

#[test]
fn nullif_in_lists_and_choices_preserves_the_selected_branch() {
    check(&[
        ("CREATE TABLE t(d DATE, dt DATETIME(3), tm TIME)", "OK 0"),
        (
            "INSERT INTO t VALUES ('1970-01-02','2024-01-05','12:30:00')",
            "OK 1",
        ),
        (
            "SELECT NULLIF(dt,tm) IN (20240105100000,'','2024-01-05 00:00:00'), NULLIF(dt,tm) IN ('','2024-01-05 00:00:00.000') FROM t",
            "0|1",
        ),
        ("SELECT IF(1,d,+NULLIF(dt,tm)) FROM t", "1970-01-02"),
        (
            "SELECT NULLIF(CASE WHEN 0 THEN dt ELSE NULLIF(d,tm) END,YEAR(d)) FROM t",
            "1970-01-02",
        ),
    ]);
}

#[test]
fn nullif_keeps_calendar_digits_in_numeric_choices_and_date_arithmetic() {
    check(&[
        ("CREATE TABLE t(d DATE, dt DATETIME)", "OK 0"),
        ("INSERT INTO t VALUES ('1970-01-02','2024-01-05')", "OK 1"),
        ("SELECT IF(0, dt, NULLIF(dt, d)) >= 100000 FROM t", "1"),
        (
            "SELECT (NULLIF(d, dt) + INTERVAL 1 DAY) <= YEAR(dt) FROM t",
            "0",
        ),
        ("SELECT (d + INTERVAL 1 DAY) <= YEAR(dt) FROM t", "1"),
    ]);
}

#[test]
fn row_order_and_membership_keep_the_date_beside_time() {
    for key in ["", ", KEY(tm)"] {
        check(&[
            ("SET timestamp = 1709294400", "OK 0"),
            (
                &format!("CREATE TABLE t(id INT PRIMARY KEY, tm TIME{key})"),
                "OK 0",
            ),
            (
                "INSERT INTO t VALUES (1,'00:00:00'),(2,'-01:00:00'),(3,NULL)",
                "OK 3",
            ),
            ("SELECT id FROM t WHERE (tm,1) = (DATE '2023-12-31',1)", "1"),
            (
                "SELECT id FROM t WHERE (DATE(DATE '2024-02-28') + INTERVAL 1 DAY,2) < (tm,1) ORDER BY id",
                "1;2",
            ),
            (
                "SELECT id FROM t WHERE (DATE(DATE '2024-02-28') + INTERVAL 1 DAY) < tm",
                "",
            ),
            (
                "SELECT id FROM t WHERE (tm,1) IN ((TIMESTAMP '2024-01-05 00:00:00',1))",
                "",
            ),
            (
                "SELECT id FROM t WHERE (DATE '2023-12-31',2) < (tm,1) ORDER BY id",
                "1;2",
            ),
            ("DELETE FROM t WHERE (tm,1) < (DATE '2023-12-31',2)", "OK 0"),
            (
                "SELECT id FROM t WHERE (tm,1) > (DATE '2023-12-31',2) ORDER BY id",
                "1;2",
            ),
        ]);
    }
}

#[test]
fn nullif_compares_a_time_branch_as_the_date_of_a_datetime_choice() {
    check(&[
        ("SET timestamp = 1709294400", "OK 0"),
        (
            "CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME, tm TIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-05','10:00:00'),(2,'2024-04-05','10:00:00')",
            "OK 2",
        ),
        (
            "SELECT id FROM t WHERE NULLIF(dt,0) >= IF(id<0,dt,tm) ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t WHERE CASE WHEN id<0 THEN DATE(dt) ELSE tm END <= NULLIF(dt,0) ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t WHERE NULLIF(dt,0) >= IF(id<0,tm,tm) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT x.id,y.id FROM t x LEFT JOIN t y ON NULLIF(x.dt,0) >= CASE WHEN x.id<0 THEN DATE(x.dt) ELSE x.tm END ORDER BY x.id,y.id",
            "1|NULL;2|1;2|2",
        ),
    ]);
}

#[test]
fn strict_writes_check_nullif_date_constants_before_reading_rows() {
    check(&[
        (
            "CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,NULL,NULL),(2,'2024-01-05','2024-01-06')",
            "OK 2",
        ),
        (
            "DELETE FROM t WHERE NULLIF(dt,20249999) IS NOT NULL",
            "E1292",
        ),
        (
            "DELETE FROM t WHERE NULLIF(20240105.5,dt) IS NOT NULL",
            "E1292",
        ),
        ("UPDATE t SET d=IF(id<0,NULLIF(d,'x'),NULL)", "E1292"),
        (
            "UPDATE t SET dt=CASE WHEN id<0 THEN NULLIF(dt,20240105.5) ELSE NULL END",
            "E1292",
        ),
        ("DELETE FROM t WHERE NULLIF(dt,0) IS NULL AND id=2", "OK 0"),
        (
            "SELECT id,d,dt FROM t ORDER BY id",
            "1|NULL|NULL;2|2024-01-05|2024-01-06 00:00:00",
        ),
    ]);
}

#[test]
fn a_string_choice_must_be_a_valid_date_before_a_strict_write() {
    check(&[
        (
            "CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME, tm TIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-05','2024-01-06','10:35:50'),(2,'2024-01-06','2024-01-07','11:35:50')",
            "OK 2",
        ),
        (
            "DELETE FROM t WHERE id=1 OR d <> IF(id>0,YEAR(dt),tm)",
            "E1292",
        ),
        (
            "DELETE FROM t WHERE CASE WHEN id>0 THEN tm ELSE YEAR(dt) END <> d",
            "E1292",
        ),
        (
            "UPDATE t SET d=NULL WHERE NOT ((d,tm)=(CASE WHEN id<0 THEN tm ELSE YEAR(dt) END,CAST(dt AS DECIMAL(20,3))))",
            "E1292",
        ),
        (
            "SELECT id,d FROM t ORDER BY id",
            "1|2024-01-05;2|2024-01-06",
        ),
    ]);
}

#[test]
fn a_temporal_alias_inside_nullif_is_not_a_constant_in_having() {
    check(&[
        ("CREATE TABLE t (ts TIMESTAMP NULL, tm TIME(3))", "OK 0"),
        ("INSERT INTO t VALUES ('2024-01-05','12:30:00.250')", "OK 1"),
        (
            "SELECT '' AS a FROM t HAVING (IFNULL(a,a),a) IN ((DATE '2024-01-05',DATE '1970-01-02'))",
            "E1525",
        ),
        (
            "SELECT ts + INTERVAL 1 DAY AS a1, tm AS a2 FROM t HAVING NULLIF(a2,a1) <=> a1",
            "",
        ),
    ]);
}

#[test]
fn a_list_of_numbers_is_read_by_a_date_column_only_as_a_whole() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, i BIGINT, c DECIMAL(16,2), KEY(d), KEY(h), KEY(tm))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-05','2024-01-05 00:00:00','00:00:05',20240105,20240105), (2,'2005-05-05','2024-01-01 12:30:00','12:30:00',5,5)",
            "OK 2",
        ),
        (
            "SELECT id, d IN (20240105,7), d IN (20240105,NULL), d IN (20240105,20050505), d IN (20240105,i), d IN (i,7), d IN (20240105,8.5), c IN (d,7), 20240105 IN (h,7), 20240105 IN (d,7), i IN (d,7) FROM t ORDER BY id",
            "1|0|NULL|1|1|1|0|1|0|1|1;2|0|NULL|1|0|0|0|0|0|0|0",
        ),
        (
            "SELECT id, +d IN (20240105,20050505), DATE(d) IN (20240105,20050505), h IN (20240105000000,20240101123000), h IN (20240105,7), tm IN (5,123000), tm IN (5,99), tm IN (5.0,NULL), 5 IN (tm,7), d IN (h,20240105) FROM t ORDER BY id",
            "1|1|1|1|0|1|0|NULL|1|1;2|1|1|1|0|1|0|NULL|0|0",
        ),
        ("SELECT id FROM t WHERE d IN (20240105,7) ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE d IN (20240105,20050505) ORDER BY id",
            "1;2",
        ),
        ("SELECT id FROM t WHERE tm IN (5,99) ORDER BY id", ""),
    ]);
}

#[test]
fn strings_and_dates_in_a_list_compare_as_dates() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, s VARCHAR(30), KEY(d), KEY(s))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','2024-01-01 00:00:00','00:00:05','2024-01-01'), (2,'2005-05-05','2024-01-01 12:30:00','12:30:00','2005-5-5'), (3,'1999-12-31',NULL,'-01:00:00','zz'), (4,'2001-02-03',NULL,NULL,'12:30:00')",
            "OK 4",
        ),
        (
            "SELECT id, s IN (d, h), s IN (d, 'a'), s IN (NULL, d), '2024-1-1' IN (s, d), s IN (DATE'2024-01-01', 'q'), 'zz' IN (d, 'x') FROM t ORDER BY id",
            "1|1|1|1|1|1|1;2|1|1|1|0|0|1;3|NULL|1|NULL|0|1|1;4|NULL|1|NULL|0|1|1",
        ),
        (
            "SELECT id FROM t WHERE s IN (DATE'2024-01-01', 'q') ORDER BY id",
            "1;3;4",
        ),
        (
            "SELECT id FROM t WHERE d IN ('2024-01-01', 'zz') ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE d NOT IN ('2024-01-01', 'zz') ORDER BY id",
            "2;3;4",
        ),
        (
            "SELECT id FROM t WHERE d IN ('2024-01-01', '1999-12-31') ORDER BY id",
            "1;3",
        ),
        // next to a number, a string compares with a date as with its text
        (
            "SELECT id, s IN (d, 5), '2024-1-1' IN (d, 5), '00:00:05' IN (tm, '1'), '0:0:5' IN (tm, '1'), '0:0:5' IN (TIME'00:00:05', 'x'), tm IN (s, '5') FROM t ORDER BY id",
            "1|1|0|1|0|0|1;2|0|0|0|0|0|0;3|0|0|0|0|0|0;4|0|0|NULL|NULL|0|NULL",
        ),
        (
            "SELECT id FROM t WHERE s IN (DATE'2024-01-01', 5) ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn case_compares_a_string_with_a_date_as_text() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, tm TIME, s VARCHAR(30))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','00:00:05','2024-01-01'), (2,'2005-05-05','12:30:00','2005-5-5')",
            "OK 2",
        ),
        (
            "SELECT id, CASE s WHEN d THEN 1 WHEN tm THEN 2 ELSE 0 END, CASE '2024-1-1' WHEN d THEN 1 ELSE 0 END, CASE d WHEN '2024-1-1' THEN 1 ELSE 0 END, CASE '00:00:05' WHEN tm THEN 1 ELSE 0 END, CASE '0:0:5' WHEN tm THEN 1 ELSE 0 END FROM t ORDER BY id",
            "1|1|0|1|1|0;2|0|0|0|0|0",
        ),
        (
            "SELECT id FROM t WHERE CASE s WHEN d THEN 1 ELSE 0 END = 1 ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn between_with_times_and_equal_bounds() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, KEY(d), KEY(tm))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','2024-01-01 00:00:00','00:00:05'), (2,'2005-05-05','2024-01-01 12:30:00','12:30:00'), (3,'1999-12-31','1999-12-31 23:59:59','-01:00:00')",
            "OK 3",
        ),
        (
            "SELECT id FROM (SELECT id, tm FROM t) q WHERE tm BETWEEN DATE '2024-01-05' AND TIMESTAMP '2023-12-31 23:59:59'",
            "",
        ),
        (
            "SELECT id FROM (SELECT id, TIME '00:00:00' AS a FROM t) q WHERE a NOT BETWEEN TIMESTAMP '2024-01-06 00:00:00' AND TIMESTAMP '2024-01-05 00:00:00' ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM t WHERE tm BETWEEN d AND 10 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE tm BETWEEN -20000 AND h ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM t WHERE tm BETWEEN 0x35 AND 0x3130 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE tm BETWEEN '00:00:00' AND 0x35 ORDER BY id",
            "1",
        ),
        (
            "SELECT id, tm IN (0x35, 0x35), tm IN ('5', 0x35), tm IN (1.5, 0x35) FROM t ORDER BY id",
            "1|1|1|1;2|0|0|0;3|0|0|0",
        ),
        ("SELECT id FROM t WHERE tm IN (0x35, 0x35) ORDER BY id", "1"),
        (
            "SELECT id FROM t WHERE d BETWEEN 'b' AND 'b' AND id > 100",
            "E1525",
        ),
        (
            "SELECT d BETWEEN 0x35 AND 0x35 FROM t WHERE id > 100",
            "E1525",
        ),
        (
            "SELECT d BETWEEN 'b' AND 'c', d NOT BETWEEN 'b' AND 'b' FROM t WHERE id > 100",
            "",
        ),
        (
            "SELECT id FROM t WHERE DATE(h) BETWEEN 'b' AND 'b'",
            "E1525",
        ),
        ("SELECT id FROM t WHERE d IN (0x35)", "E1525"),
        ("SELECT id FROM t WHERE 0x35 IN (d)", "E1525"),
    ]);
}

#[test]
fn a_year_reads_constants_as_years() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, y YEAR, KEY(y))",
            "OK 0",
        ),
        ("INSERT INTO t VALUES (1,2005), (2,1999), (3,NULL)", "OK 3"),
        (
            "SELECT id, y IN (NULL, '5'), y IN ('5', 0x35), y = (SELECT 5) FROM t ORDER BY id",
            "1|1|1|1;2|NULL|0|0;3|NULL|NULL|NULL",
        ),
        (
            "SELECT 5 IN (SELECT y FROM t), 5 = ANY (SELECT y FROM t), '5' IN (SELECT y FROM t), '5' NOT IN (SELECT y FROM t WHERE id <> 3), 5 = (SELECT y FROM t WHERE id = 1), '5' >= (SELECT y FROM t WHERE id = 1)",
            "1|1|1|0|0|0",
        ),
        ("SELECT id FROM t WHERE y IN (NULL, '5') ORDER BY id", "1"),
    ]);
}

#[test]
fn values_of_a_subquery_compare_as_columns() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, i BIGINT, y YEAR, s VARCHAR(30), KEY(d))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','2024-01-01 00:00:00','00:00:05',20240101,2024,'00:00:05'), (2,'2005-05-05','2024-01-01 12:30:00','12:30:00',5,2005,'5abc'), (3,'1999-12-31',NULL,NULL,53,1999,'b')",
            "OK 3",
        ),
        (
            "SELECT id, i IN (SELECT d FROM t), i IN (SELECT h FROM t), d IN (SELECT i FROM t), s IN (SELECT tm FROM t), s >= ALL (SELECT tm FROM t WHERE id < 3), d IN (SELECT y FROM t), d >= ALL (SELECT y FROM t), y IN (SELECT d FROM t) FROM t ORDER BY id",
            "1|1|NULL|1|1|0|0|1|0;2|0|NULL|0|NULL|1|0|0|0;3|0|NULL|0|NULL|1|0|0|0",
        ),
        (
            "SELECT id, i IN (SELECT 0x35 FROM t), i = ANY (SELECT 0x35 FROM t), i = (SELECT 0x35 FROM t WHERE id = 1), 20240101 IN (SELECT d FROM t) FROM t ORDER BY id",
            "1|0|0|0|1;2|0|0|1|1;3|1|1|0|1",
        ),
        (
            "SELECT id FROM t WHERE i IN (SELECT 0x35 FROM t) ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM t WHERE i IN (SELECT d FROM t) ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn a_time_or_year_of_a_subquery_is_read_as_a_date() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME, tm TIME, y YEAR, KEY(d))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-01','2024-01-01 00:00:00','00:00:05',2024), (2,'2005-05-05','2024-01-01 12:30:00','12:30:00',2005), (3,'1999-12-31',NULL,'-01:00:00',1999)",
            "OK 3",
        ),
        (
            "SELECT id, d = (SELECT MAX(tm) FROM t), d < (SELECT tm FROM t WHERE id = 1), d >= (SELECT tm FROM t WHERE id = 2), d < (SELECT y FROM t WHERE id = 1), h > (SELECT tm FROM t WHERE id = 1) FROM t ORDER BY id",
            "1|NULL|0|NULL|0|1;2|NULL|0|NULL|1|1;3|NULL|1|NULL|1|NULL",
        ),
        (
            "SELECT id FROM t WHERE d < (SELECT tm FROM t w WHERE id = 1) ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM t WHERE d >= (SELECT tm FROM t w WHERE id = 1) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE d > (SELECT y FROM t w WHERE id = 1) ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn what_is_no_date_next_to_a_subquery_is_refused() {
    check(&[
        ("CREATE TABLE t (id INT PRIMARY KEY, d DATE)", "OK 0"),
        (
            "INSERT INTO t VALUES (1,'2024-01-01'), (2,'2005-05-05')",
            "OK 2",
        ),
        (
            "SELECT id FROM t WHERE d IN (SELECT 'b' FROM t WHERE id > 100)",
            "E1525",
        ),
        (
            "SELECT id FROM t WHERE 'b' IN (SELECT d FROM t WHERE id > 100)",
            "E1525",
        ),
        (
            "SELECT id FROM t WHERE d NOT IN (SELECT 0x35 FROM t)",
            "E1525",
        ),
        ("SELECT d >= ALL (SELECT 'b' FROM t) FROM t", "E1525"),
        (
            "SELECT id FROM t WHERE d >= ALL (SELECT 'b' FROM t) ORDER BY id",
            "1;2",
        ),
        ("SELECT 0x35 = (SELECT MAX(d) FROM t)", "E1525"),
        (
            "SELECT id FROM t WHERE 0x35 = (SELECT MAX(d) FROM t)",
            "E1525",
        ),
        (
            "SELECT id FROM t WHERE 'b' < (SELECT d FROM t WHERE id = 1)",
            "E1525",
        ),
        ("SELECT 5 IN (SELECT d FROM t)", "0"),
        (
            "SELECT id FROM t WHERE d IN (SELECT '2024-01-01' FROM t) ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn a_time_in_a_list_is_its_text_next_to_a_string_that_is_more_than_a_time() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, tm TIME, tm3 TIME(3), s VARCHAR(30), c DECIMAL(10,1))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'10:00:00','10:00:00','10:00',7), (2,'10:00:00','10:00:00.5','2024-01-05 10:00:00',100000), (3,'10:00:00','10:00:00','10:00:00.000',NULL)",
            "OK 3",
        ),
        (
            "SELECT id, tm IN ('10:00', 7), tm IN ('10:00', '7'), tm IN (s, 7), tm IN (s, 'q'), tm IN ('10:00', NULL), tm IN ('10:00', TIME'01:00:00'), tm IN ('10:00', c), tm IN (0x35, '10:00'), tm IN (NULL, 0x35) FROM t ORDER BY id",
            "1|1|1|1|1|NULL|0|1|1|NULL;2|1|1|0|0|NULL|0|1|1|NULL;3|1|1|1|1|NULL|0|1|1|NULL",
        ),
        (
            "SELECT id, CASE tm WHEN s THEN 1 ELSE 0 END, CASE tm WHEN '10:00' THEN 1 ELSE 0 END, CASE tm WHEN '2024-01-05 10:00:00' THEN 1 ELSE 0 END, CASE TIME'10:00:00' WHEN s THEN 1 ELSE 0 END, CASE s WHEN tm3 THEN 1 ELSE 0 END, CASE '10:00:00' WHEN tm3 THEN 1 ELSE 0 END, s IN (tm3, 'q') FROM t ORDER BY id",
            "1|1|1|0|1|0|0|0;2|0|1|0|0|0|0|0;3|1|1|0|1|1|0|1",
        ),
        ("SELECT id FROM t WHERE s IN (tm3, 'q') ORDER BY id", "3"),
    ]);
}

#[test]
fn numbers_with_a_zero_month_or_day_are_dates_in_a_list() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, KEY(d))",
            "OK 0",
        ),
        ("INSERT INTO t VALUES (1,'2024-01-05')", "OK 1"),
        (
            "SELECT d IN (20240105, 100000), d IN (20240105, 100000.5), d IN (20240105, 101), d IN (20240105, 7), d IN (20240105, 1000101), d IN (20240105, 99999999), d IN (20240105, -10000), d IN (20240105, 20240105e0), d IN (20240105, 2024) FROM t",
            "1|1|1|0|1|0|0|1|0",
        ),
        (
            "SELECT id FROM t WHERE d IN (20240105, 100000) ORDER BY id",
            "1",
        ),
    ]);
}

#[test]
fn a_null_end_of_between_leaves_the_other_end_as_the_column_reads_it() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, dt DATETIME, i INT, s VARCHAR(30), KEY(dt))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2024-01-05 10:00:00',7,NULL)",
            "OK 1",
        ),
        (
            "SELECT dt BETWEEN s AND 100000, dt BETWEEN NULL AND 100000, dt BETWEEN NULL AND 20250101, dt BETWEEN 100000 AND NULL, dt BETWEEN NULL AND i, dt BETWEEN s AND i FROM t",
            "NULL|NULL|NULL|0|0|0",
        ),
        (
            "SELECT id FROM t WHERE NOT (dt BETWEEN NULL AND 100000) ORDER BY id",
            "",
        ),
    ]);
}

#[test]
fn a_timestamp_reads_the_ends_of_a_between_as_a_datetime_does() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, ts TIMESTAMP NULL, KEY(ts))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'2023-01-05 10:00:00'), (2,'2025-01-05 10:00:00')",
            "OK 2",
        ),
        (
            "SELECT id, ts BETWEEN 1 AND 20231231, ts BETWEEN 1 AND '2023-12-31', ts BETWEEN 100000 AND 20231231, ts BETWEEN 101 AND 20231231, ts BETWEEN 1 AND 100000, ts BETWEEN 100000.5 AND 20230101, ts BETWEEN 20240101 AND 99999999999999, ts BETWEEN 20240101 AND 20260101 FROM t ORDER BY id",
            "1|1|1|1|1|0|1|0|0;2|1|1|1|0|0|1|0|1",
        ),
        (
            "SELECT id FROM t WHERE ts BETWEEN 1 AND 20231231 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE ts BETWEEN 100000 AND 20231231 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE ts BETWEEN 20240101 AND 99999999999999 ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE ts NOT BETWEEN 1 AND '2023-12-31' ORDER BY id",
            "",
        ),
    ]);
}

#[test]
fn nullif_date_bounds_in_text_ranges_stay_text_even_when_null() {
    check(&[
        (
            "CREATE TABLE t(id INT PRIMARY KEY,s VARCHAR(32),dt DATETIME,other DATETIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES(1,'x','2024-01-05','2024-01-05'),(2,'2024','2024-01-05',NULL),(3,'20240105','2024-01-05',NULL)",
            "OK 3",
        ),
        (
            "DELETE FROM t WHERE s BETWEEN '0' AND NULLIF(dt,other)",
            "OK 1",
        ),
        ("SELECT id FROM t ORDER BY id", "1;3"),
        (
            "DELETE FROM t WHERE s BETWEEN NULLIF(dt,other) AND 'z'",
            "OK 1",
        ),
        ("SELECT id FROM t", "1"),
    ]);
}

#[test]
fn a_date_column_reads_a_chosen_time_as_text() {
    check(&[
        (
            "SET sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE'",
            "OK 0",
        ),
        (
            "CREATE TABLE t(id INT PRIMARY KEY,tm TIME,d DATE,dt DATETIME,ts TIMESTAMP)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES(1,'12:01:02',NULL,NULL,NULL),(2,'10:00:00',NULL,NULL,NULL)",
            "OK 2",
        ),
        ("UPDATE t SET dt=CASE WHEN id>0 THEN tm END", "E1292"),
        ("SELECT id,dt FROM t ORDER BY id", "1|NULL;2|NULL"),
        (
            "UPDATE t SET dt=IF(id=1,tm,NULL),d=COALESCE(tm,tm),ts=IFNULL(tm,tm) WHERE id=1",
            "OK 1",
        ),
        (
            "SELECT d,dt,ts FROM t WHERE id=1",
            "2012-01-02|2012-01-02 00:00:00|2012-01-02 00:00:00",
        ),
    ]);
}

#[test]
fn a_timestamp_reads_a_time_bound_on_the_same_day_in_strict_writes() {
    check(&[
        ("SET timestamp=1704672000", "OK 0"),
        (
            "CREATE TABLE t(id INT PRIMARY KEY, ts TIMESTAMP, n BIGINT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES(1,'2023-12-31 23:59:59',20240105000000)",
            "OK 1",
        ),
        ("SELECT ts BETWEEN TIME '00:00:00' AND n FROM t", "0"),
        (
            "DELETE FROM t WHERE ts BETWEEN TIME '00:00:00' AND n",
            "OK 0",
        ),
        ("SELECT id FROM t", "1"),
    ]);
}

#[test]
fn a_numeric_column_in_a_temporal_list_deletes_only_exact_digits() {
    for index in ["", "KEY k(n),"] {
        check(&[
            (
                &format!("CREATE TABLE t(id INT PRIMARY KEY, {index} n BIGINT)"),
                "OK 0",
            ),
            (
                "INSERT INTO t VALUES(1,20240105),(2,20240105000000),(3,2024)",
                "OK 3",
            ),
            (
                "DELETE FROM t WHERE n IN ('2024',TIMESTAMP '2024-01-05 00:00:00')",
                "OK 2",
            ),
            ("SELECT id FROM t", "1"),
            ("INSERT INTO t VALUES(2,20240105000000)", "OK 1"),
            ("DELETE FROM t WHERE n IN (NULL,DATE '2024-01-05')", "OK 1"),
            ("SELECT id FROM t", "2"),
        ]);
    }
}
