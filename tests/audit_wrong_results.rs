//! Queries that once gave wrong rows. All expected results come from MySQL 8.4.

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
fn a_binary_string_is_the_number_that_its_characters_spell() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n INT, vb VARBINARY(12), y YEAR, KEY (vb))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 5, '5', 2005), (2, 0, 'a', 1999), (3, 1, '', 2000), (4, 12, '12abc', NULL)",
            "OK 4",
        ),
        ("SELECT id FROM t WHERE vb ORDER BY id", "1;4"),
        ("SELECT id FROM t WHERE NOT vb ORDER BY id", "2;3"),
        (
            "SELECT vb + 0, vb * 2, vb / 2, -vb, vb DIV 2, vb % 4, vb | 0, IF(vb, 1, 0), vb IS TRUE FROM t ORDER BY id",
            "5|10|2.5|-5|2|1|5|1|1;0|0|0|0|0|0|0|0|0;0|0|0|0|0|0|0|0|0;12|24|6|-12|6|0|12|1|1",
        ),
        (
            "SELECT CAST(vb AS SIGNED), CAST(vb AS DOUBLE), CAST(vb AS DECIMAL(5,1)) FROM t WHERE id = 1",
            "5|5|5.0",
        ),
        ("SELECT id FROM t WHERE vb = n ORDER BY id", "1;2;4"),
        (
            "SELECT id FROM t WHERE n IN (SELECT vb FROM t) ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM t WHERE vb IN (SELECT n FROM t WHERE n > 1) ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM t WHERE vb > ALL (SELECT n FROM t WHERE n < 3) ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM t WHERE vb < (SELECT MAX(n) FROM t WHERE n < 6) ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM t WHERE y > (SELECT MAX(vb) FROM t WHERE id < 2) ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT x + 0, x = 5 FROM (SELECT UNHEX('35') AS x) d",
            "5|1",
        ),
    ]);
}

#[test]
fn a_hexadecimal_literal_is_the_number_of_its_bytes() {
    check(&[
        (
            "SELECT 0x35 + 0, -0x35, 0x35 | 0, IF(0x30, 1, 0), CAST(0x35 AS SIGNED), 0x35 = 53, 53 IN (0x35, 1), COALESCE(0x35, 1) + 0",
            "53|-53|53|1|53|1|1|5",
        ),
        (
            "SELECT x + 0, x = 53, x = 5 FROM (SELECT 0x35 AS x) d",
            "5|0|1",
        ),
        ("SELECT (SELECT 0x35) + 0, (SELECT 0x35) = 53", "53|1"),
        (
            "SELECT 0x313233343536373839 + 0, CAST(0x313233343536373839 AS SIGNED), IF(0x313233343536373839, 1, 0)",
            "0|0|0",
        ),
        (
            "SELECT 5 IN (UNHEX('35')), 5 IN (UNHEX('35'), 7), UNHEX('35') BETWEEN 5 AND 5, 53 IN (0x35), 0x35 BETWEEN 53 AND 53, 53 BETWEEN 0x35 AND 0x35",
            "1|1|1|1|1|1",
        ),
        (
            "SELECT 0x35 IN (SELECT 53), 53 IN (SELECT 0x35), 5 IN (SELECT 0x35), 53 = ANY (SELECT 0x35), 0x35 = ANY (SELECT 53), 0x35 = (SELECT 53)",
            "1|1|0|1|1|1",
        ),
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n INT, dc DECIMAL(10,2), db DOUBLE, y YEAR, bt BIT(16), vb VARBINARY(12), s VARCHAR(10), en ENUM('5','a'))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 0x35, 0x35, 0x35, 0x07D0, 0x35, 0x35, 0x35, 0x35)",
            "OK 1",
        ),
        ("SELECT * FROM t", "1|53|53.00|53|2000|x0035|x35|5|5"),
        (
            "INSERT INTO t (id, n, dc, db, y, vb) SELECT 2, vb, vb, vb, NULL, vb FROM t WHERE id = 1",
            "OK 1",
        ),
        ("SELECT id, n, dc, db FROM t WHERE id = 2", "2|5|5.00|5"),
        ("UPDATE t SET n = vb, dc = vb, db = vb WHERE id = 1", "OK 1"),
        ("SELECT id, n, dc, db FROM t WHERE id = 1", "1|5|5.00|5"),
        (
            "UPDATE t SET n = 0x36, dc = 0x36, db = x'36' WHERE id = 1",
            "OK 1",
        ),
        ("SELECT id, n, dc, db FROM t WHERE id = 1", "1|54|54.00|54"),
        (
            "UPDATE t x JOIN t y ON y.id = 2 SET x.n = y.vb WHERE x.id = 1",
            "OK 1",
        ),
        ("SELECT n FROM t WHERE id = 1", "5"),
        ("UPDATE t SET n = IF(1, 0x36, 0) WHERE id = 1", "OK 1"),
        ("SELECT n FROM t WHERE id = 1", "6"),
        (
            "INSERT INTO t (id, n) VALUES (1, 1) ON DUPLICATE KEY UPDATE n = CONCAT(vb, '7')",
            "OK 2",
        ),
        ("SELECT n FROM t WHERE id = 1", "57"),
        ("SELECT id FROM t WHERE n = UNHEX('35')", "2"),
    ]);
}

#[test]
fn functions_read_binary_strings_and_literals_as_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, vb VARBINARY(12), s VARCHAR(12))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '5', '5'), (2, '2.5x', '2.5x'), (3, '', '')",
            "OK 3",
        ),
        (
            "SELECT CHAR(0x41, 0x42), CHAR(vb), CHAR(0xff USING utf8mb4) FROM t",
            "x4142|x05|NULL;x4142|x02|NULL;x4142|x00|NULL",
        ),
        (
            "SELECT SQRT(0x31), MOD(0x35, 7), POW(0x02, 0x03), SIGN(0x35), TRUNCATE(0x35, 0), ABS(0x35), ROUND(0x35)",
            "7|4|8|1|53|53|53",
        ),
        (
            "SELECT SQRT(vb), MOD(vb, 3), POW(vb, 2), SIGN(vb), TRUNCATE(vb, 1), TRUNCATE(s, 1), ABS(vb), ROUND(vb) FROM t",
            "2.23606797749979|2|25|1|5|5|5|5;1.5811388300841898|2.5|6.25|1|2.5|2.5|2.5|2;0|0|0|0|0|0|0|0",
        ),
        (
            "SELECT SUBSTRING('abcdef', 0x02), LEFT('abcdef', 0x03), REPEAT('a', 0x02), LPAD('a', 0x04, 'x'), SPACE(0x02), SUBSTRING('abcdef', 0x02, 0x03), LOCATE('a', 'aba', 0x02)",
            "bcdef|abc|aa|xxxa|  |bcd|3",
        ),
        (
            "SELECT SUBSTRING('abcdefg', vb), LEFT('abcdef', vb), RIGHT('abcdef', s), REPEAT('a', vb), LPAD('a', vb, 'x') FROM t",
            "efg|abcde|bcdef|aaaaa|xxxxa;bcdefg|ab|ef|aa|xa;||||",
        ),
        (
            "SELECT CONV(0x35, 16, 10), CONV(vb, 16, 10), OCT(vb) FROM t WHERE id < 3",
            "53|5|5;53|2|2",
        ),
        (
            "SELECT FROM_UNIXTIME(0x35) = FROM_UNIXTIME(53), SEC_TO_TIME(0x35), MAKEDATE(2024, 0x05), MAKETIME(0x05, 0x05, 0x05), PERIOD_ADD(202401, 0x05)",
            "1|00:00:53|2024-01-05|05:05:05|202406",
        ),
        (
            "SELECT '2024-01-01' + INTERVAL 0x05 DAY, '2024-01-01' + INTERVAL vb DAY FROM t WHERE id = 1",
            "2024-01-06|2024-01-06",
        ),
        (
            "SELECT ELT(0x01, 'a', 'b'), ELT(vb, 'a', 'b', 'c', 'd', 'e'), FIELD(0x35, 53, 5), FIELD(vb, 5), INTERVAL(0x35, 1, 60) FROM t WHERE id = 1",
            "a|e|1|1|1",
        ),
        (
            "SELECT FORMAT(0x35, 2), FORMAT(vb, 2), INET_NTOA(0x0A010203), BIT_COUNT(0x35), WEEK('2024-06-01', 0x01) FROM t WHERE id = 1",
            "53.00|5.00|10.1.2.3|4|22",
        ),
    ]);
}

#[test]
fn only_midnight_is_a_false_time() {
    check(&[
        ("CREATE TABLE t (id INT PRIMARY KEY, tm TIME(2))", "OK 0"),
        (
            "INSERT INTO t VALUES (1, '00:00:00'), (2, '12:30:00'), (3, '00:00:00.40'), (4, '-01:00:00'), (5, NULL)",
            "OK 5",
        ),
        ("SELECT id FROM t WHERE tm ORDER BY id", "2;3;4"),
        ("SELECT id FROM t WHERE NOT tm ORDER BY id", "1"),
        ("SELECT id FROM t WHERE tm AND id > 0 ORDER BY id", "2;3;4"),
        (
            "SELECT tm IS TRUE, IF(tm, 1, 0), tm AND 1, tm OR 0, CASE WHEN tm THEN 1 ELSE 0 END, CAST(tm AS DOUBLE), CAST(tm AS SIGNED) FROM t ORDER BY id",
            "0|0|0|0|0|0|0;1|1|1|1|1|123000|123000;1|1|1|1|1|0.4|0;1|1|1|1|1|-10000|-10000;0|0|NULL|NULL|0|NULL|NULL",
        ),
    ]);
}

#[test]
fn enum_and_set_columns_compare_by_label() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a ENUM('x','y','z'), b ENUM('z','y','x'), c SET('p','q'), d SET('q','p'), KEY (a), KEY (b))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 'x', 'x', 'p', 'p'), (2, 'y', 'y', 'q', 'q'), (3, 'z', 'x', 'p,q', 'p'), (4, 'x', 'z', '', 'p,q')",
            "OK 4",
        ),
        ("SELECT id FROM t WHERE a = b ORDER BY id", "1;2"),
        ("SELECT id FROM t WHERE a > b ORDER BY id", "3"),
        ("SELECT id FROM t WHERE c = d ORDER BY id", "1;2"),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.a = y.b ORDER BY 1, 2",
            "1|1;1|3;2|2;3|4;4|1;4|3",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.c = y.d ORDER BY 1, 2",
            "1|1;1|3;2|2",
        ),
        (
            "SELECT x.id, y.id FROM t x LEFT JOIN t y ON x.a = y.b AND y.id < 3 ORDER BY 1, 2",
            "1|1;2|2;3|NULL;4|1",
        ),
        (
            "SELECT id FROM t WHERE a = (SELECT b FROM t WHERE id = 1) ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM t WHERE a IN (SELECT b FROM t WHERE id < 3) ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM t x WHERE EXISTS (SELECT 1 FROM t y WHERE y.b = x.a AND y.id > 2) ORDER BY id",
            "1;3;4",
        ),
        (
            "SELECT id, NULLIF(a, b), CASE a WHEN b THEN 1 ELSE 0 END, a IN (b, 'q'), a BETWEEN b AND b FROM t ORDER BY id",
            "1|NULL|1|1|1;2|NULL|1|1|1;3|z|0|0|0;4|x|0|0|0",
        ),
        (
            "SELECT ROW(a, 1) = ROW(b, 1), (a, id) IN (SELECT b, id FROM t) FROM t ORDER BY id",
            "1|1;1|1;0|0;0|0",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.a < y.a ORDER BY 1, 2",
            "1|2;1|3;2|3;4|2;4|3",
        ),
        ("SELECT id FROM t WHERE b < 'y' ORDER BY id", "1;3"),
        ("SELECT b FROM t ORDER BY b, id", "z;y;x;x"),
        (
            "SELECT a, COUNT(*) FROM (SELECT a FROM t UNION ALL SELECT b FROM t) u GROUP BY a ORDER BY a",
            "x|4;y|2;z|2",
        ),
        (
            "SELECT a FROM t EXCEPT SELECT b FROM t WHERE id = 1 ORDER BY 1",
            "y;z",
        ),
        (
            "SELECT a FROM t INTERSECT SELECT b FROM t ORDER BY 1",
            "x;y;z",
        ),
        ("SELECT b FROM t UNION SELECT b FROM t ORDER BY b", "x;y;z"),
        ("SELECT b FROM t UNION SELECT NULL ORDER BY b", "NULL;z;y;x"),
        ("SELECT COALESCE(b, a) x FROM t ORDER BY x, id", "x;x;y;z"),
        (
            "CREATE TABLE r AS SELECT a FROM t UNION ALL SELECT b FROM t",
            "OK 8",
        ),
        (
            "SELECT a, COUNT(*) FROM r GROUP BY a ORDER BY a",
            "x|4;y|2;z|2",
        ),
        (
            "CREATE TABLE r2 AS SELECT b FROM t UNION SELECT NULL",
            "OK 4",
        ),
        ("SELECT b FROM r2 WHERE b = 'x'", "x"),
    ]);
}

#[test]
fn unary_plus_keeps_the_type() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(10), n INT, u BIGINT UNSIGNED, d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '7a', 7, 18446744073709551615, '2024-01-01'), (2, '', NULL, 0, NULL)",
            "OK 2",
        ),
        (
            "SELECT id, +s, +n, +u, +d FROM t ORDER BY id",
            "1|7a|7|18446744073709551615|2024-01-01;2||NULL|0|NULL",
        ),
        (
            "CREATE TABLE r AS SELECT +s a, +n b, +u c, +d d FROM t",
            "OK 2",
        ),
        (
            "SELECT * FROM r ORDER BY c",
            "|NULL|0|NULL;7a|7|18446744073709551615|2024-01-01",
        ),
        ("SELECT id FROM t WHERE +s = '7a'", "1"),
    ]);
}

#[test]
fn bit_operators_work_on_the_bytes_of_binary_strings() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a VARBINARY(8), b BINARY(2), s VARCHAR(8))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, x'0F35', x'FF0F', '12'), (2, x'01', x'0000', '7'), (3, NULL, NULL, NULL), (4, '', 'ab', '')",
            "OK 4",
        ),
        (
            "SELECT id, a & b FROM t WHERE id IN (1, 3)",
            "1|x0f05;3|NULL",
        ),
        (
            "SELECT id, a | b, a ^ b, ~a, a << 1, a >> 9, a << 100, ~b, b >> 1, ~s, s | 1 FROM t WHERE id = 1",
            "1|xff3f|xf03a|xf0ca|x1e6a|x0007|x0000|x00f0|x7f87|18446744073709551603|13",
        ),
        ("SELECT a & b FROM t WHERE id = 2", "E3513"),
        (
            "SELECT id, a & a, ~a, a << 3, HEX(a << 3) FROM t ORDER BY id",
            "1|x0f35|xf0ca|x79a8|79A8;2|x01|xfe|x08|08;3|NULL|NULL|NULL|NULL;4|x|x|x|",
        ),
        (
            "SELECT a & 0x0F0F, 0x0F0F | a FROM t WHERE id = 1",
            "x0f05|x0f3f",
        ),
        ("SELECT a & 0x0F FROM t WHERE id = 1", "E3513"),
        (
            "SELECT 0x0F & 0x35, 0x0F | UNHEX('35'), ~0x0F, 0x0F << 1, 1 << 0x02, _binary'a' | _binary'b'",
            "5|x3f|18446744073709551600|30|4|x63",
        ),
        (
            "SELECT INET6_NTOA(INET6_ATON('10.1.2.3') & INET6_ATON('255.255.0.0'))",
            "10.1.0.0",
        ),
        ("SELECT id FROM t WHERE a & b = x'0F05'", "E3513"),
        ("SELECT id FROM t WHERE HEX(a & a) = '0F35'", "1"),
        ("SELECT BIT_COUNT(a & b) FROM t WHERE id = 1", "6"),
    ]);
}

#[test]
fn bits_next_to_numbers_are_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, b1 BIT(1), bt BIT(12), n INT, c DECIMAL(5,2), f DOUBLE, y YEAR, u BIGINT UNSIGNED)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 5, 1, 1.5, 2.5, 2024, 7), (2, 0, 0, 0, 0, 0, 2000, 0), (3, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
            "OK 3",
        ),
        (
            "SELECT COALESCE(b1, 0), IFNULL(b1, 0), COALESCE(bt, c), COALESCE(bt, f), COALESCE(bt, y), COALESCE(bt, u) FROM t ORDER BY id",
            "1|1|5.00|5|5|5;0|0|0.00|0|0|0;0|0|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT CONCAT(COALESCE(b1, 0), '!'), COALESCE(b1, 0) + 1, IF(COALESCE(b1, 0), 'y', 'n') FROM t ORDER BY id",
            "1!|2|y;0!|1|n;0!|1|n",
        ),
        (
            "SELECT bt FROM t UNION ALL SELECT n FROM t",
            "5;0;NULL;1;0;NULL",
        ),
        (
            "SELECT bt FROM t UNION ALL SELECT c FROM t",
            "5.00;0.00;NULL;1.50;0.00;NULL",
        ),
        (
            "SELECT bt FROM t UNION ALL SELECT f FROM t",
            "5;0;NULL;2.5;0;NULL",
        ),
        (
            "SELECT COALESCE(b1, 0) k, COUNT(*) FROM t GROUP BY k ORDER BY k",
            "0|2;1|1",
        ),
        (
            "SELECT bt FROM t UNION ALL SELECT b1 FROM t",
            "x0005;x0000;NULL;x0001;x0000;NULL",
        ),
        (
            "SELECT COALESCE(bt, n), COALESCE(n, bt), COALESCE(b1, u) FROM t ORDER BY id",
            "5|1|1;0|0|0;NULL|NULL|NULL",
        ),
        ("SELECT id FROM t WHERE COALESCE(bt, n) = 5", "1"),
    ]);
}

#[test]
fn between_compares_its_operands_in_one_way() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n INT, s VARCHAR(10), d DATE, h DATETIME, tm TIME, en ENUM('5','x'), c DECIMAL(6,2), KEY (n), KEY (s), KEY (d))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 5, '10', '2024-01-01', '2024-01-01 00:00:00', '10:00:00', '5', 7.5), (2, 20, '9abc', '2023-06-01', '2023-06-01 12:00:00', '09:00:00', 'x', 20), (3, 7, '2023-12-31', '2023-12-31', NULL, NULL, 'x', NULL), (4, NULL, NULL, NULL, '2023-01-01 00:00:00', '23:00:00', NULL, 1)",
            "OK 4",
        ),
        (
            "SELECT id, n BETWEEN s AND 100, s BETWEEN n AND 100, s BETWEEN n AND '9', '10' BETWEEN n AND s, '7' BETWEEN 5 AND '10', 7 BETWEEN '5' AND '10' FROM t ORDER BY id",
            "1|0|1|0|1|1|1;2|1|0|0|0|1|1;3|0|0|0|1|1|1;4|NULL|NULL|NULL|NULL|1|1",
        ),
        (
            "SELECT id, s BETWEEN 1 AND '5', s BETWEEN '1' AND 5, s NOT BETWEEN 1 AND '5' FROM t ORDER BY id",
            "1|0|0|1;2|0|0|1;3|0|0|1;4|NULL|NULL|NULL",
        ),
        ("SELECT id FROM t WHERE s BETWEEN 1 AND '5' ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE s BETWEEN '1' AND 50 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE s NOT BETWEEN '1' AND 50 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM t WHERE n BETWEEN '5' AND '10' ORDER BY id",
            "1;3",
        ),
        (
            "SELECT id FROM t WHERE n BETWEEN '5' AND c ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE d BETWEEN '2023-06-01' AND h ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE '2023-7-1' BETWEEN d AND h ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE '2023-7-1' NOT BETWEEN h AND d ORDER BY id",
            "1;2",
        ),
        ("SELECT id FROM t WHERE en BETWEEN 1 AND 1 ORDER BY id", "1"),
        (
            "SELECT id FROM t WHERE en BETWEEN '5' AND '9' ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE tm BETWEEN '9:00:00' AND '10:00:00' ORDER BY id",
            "1;2",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.s BETWEEN y.n AND 11 ORDER BY 1, 2",
            "1|1;1|3;2|1;2|3",
        ),
        (
            "SELECT id, COALESCE(n, s) BETWEEN 5 AND '7', IF(id < 3, n, s) BETWEEN '10' AND '3' FROM t ORDER BY id",
            "1|1|0;2|0|1;3|1|1;4|NULL|NULL",
        ),
        (
            "SELECT id FROM t WHERE s BETWEEN '3' AND 50 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE s NOT BETWEEN '3' AND 50 ORDER BY id",
            "3",
        ),
        (
            "SELECT id, s BETWEEN '3' AND n, s BETWEEN 3 AND '20', '9' BETWEEN n AND '10', '9' BETWEEN '10' AND n FROM t ORDER BY id",
            "1|0|1|1|0;2|1|1|0|0;3|0|0|1|0;4|NULL|NULL|NULL|0",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.s BETWEEN '3' AND y.n ORDER BY 1, 2",
            "1|2;2|2",
        ),
        (
            "SELECT id, s BETWEEN n AND d, n BETWEEN s AND d, s BETWEEN tm AND 20240101 FROM t ORDER BY id",
            "1|1|0|0;2|0|1|0;3|1|0|NULL;4|NULL|NULL|NULL",
        ),
        ("SELECT id FROM t WHERE n BETWEEN s AND d ORDER BY id", "2"),
    ]);
}

#[test]
fn subqueries_follow_user_variables() {
    check(&[
        ("CREATE TABLE t (id INT PRIMARY KEY, a INT)", "OK 0"),
        ("INSERT INTO t VALUES (1, 10), (2, 20), (3, 30)", "OK 3"),
        ("SET @x = 0", "OK 0"),
        (
            "SELECT id, (SELECT @x := @x + id) FROM t ORDER BY id",
            "1|1;2|3;3|6",
        ),
        (
            "SELECT id, (SELECT @x := id), (SELECT @x) FROM t ORDER BY id",
            "1|1|1;2|2|2;3|3|3",
        ),
        (
            "SELECT id, (SELECT @x := x.id FROM t x WHERE x.id = 2) FROM t ORDER BY id",
            "1|2;2|2;3|2",
        ),
        ("SET @x = 20", "OK 0"),
        ("SELECT id FROM t WHERE a >= (SELECT @x) ORDER BY id", "2;3"),
    ]);
}

#[test]
fn nested_set_operations_use_the_types_of_the_whole_chain() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n INT, g DECIMAL(6,2), s VARCHAR(10), f DOUBLE)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 1, '1', 1), (2, 2, 2.5, '2.50', 2.5), (3, 1, 1, 'a', 0), (4, 10, 9, '9.00', 10)",
            "OK 4",
        ),
        (
            "(SELECT n FROM t UNION SELECT g FROM t) UNION ALL SELECT 'x'",
            "1;2;10;1.00;2.50;9.00;x",
        ),
        (
            "SELECT n FROM t INTERSECT SELECT g FROM t UNION SELECT 'x'",
            "x",
        ),
        (
            "SELECT 'x' UNION SELECT n FROM t INTERSECT SELECT g FROM t",
            "x",
        ),
        (
            "SELECT 'x' UNION (SELECT n FROM t INTERSECT SELECT g FROM t)",
            "x",
        ),
        (
            "SELECT 'x' UNION ALL (SELECT n FROM t UNION SELECT g FROM t ORDER BY 1 LIMIT 3)",
            "x;1;1.00;10",
        ),
        (
            "SELECT s FROM t EXCEPT (SELECT n FROM t UNION SELECT g FROM t)",
            "a",
        ),
        (
            "SELECT id FROM t WHERE s IN (SELECT 'x' UNION (SELECT n FROM t INTERSECT SELECT g FROM t)) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE EXISTS (SELECT n FROM t x WHERE x.id = t.id INTERSECT SELECT g FROM t x WHERE x.id = t.id UNION SELECT 'x' FROM t x WHERE x.id > 9) ORDER BY id",
            "",
        ),
    ]);
}

#[test]
fn functions_find_the_columns_of_an_outer_query() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b VARCHAR(10), h DATETIME, tm TIME, c VARCHAR(10) COLLATE utf8mb4_bin)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 'xay', '2024-01-01 00:00:00', '10:00:00', 'A'), (2, 2, 'b', NULL, '00:00:00', 'a'), (3, NULL, '', '2023-05-06 07:08:09', NULL, NULL)",
            "OK 3",
        ),
        (
            "SELECT m.id FROM t m WHERE EXISTS (SELECT 1 FROM t s WHERE GREATEST(s.a, m.a) = 2) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT m.id, d.q FROM t m LEFT JOIN LATERAL (SELECT LEAST(1, m.a) AS q) d ON 1 ORDER BY 1",
            "1|1;2|1;3|NULL",
        ),
        (
            "SELECT m.id, (SELECT GREATEST(1, m.tm)), (SELECT LEAST(m.b, m.c) FROM t s WHERE s.id = m.id) FROM t m ORDER BY id",
            "1|10:00:00|A;2|1|a;3|NULL|NULL",
        ),
        (
            "SELECT m.id, (SELECT UNIX_TIMESTAMP(m.h) > 0), (SELECT MAX(UNIX_TIMESTAMP(m.h) - UNIX_TIMESTAMP(s.h)) FROM t s) FROM t m ORDER BY id",
            "1|1|20710311;2|NULL|NULL;3|1|0",
        ),
        (
            "SELECT m.id, (SELECT REGEXP_REPLACE(m.b, 'a', '-')), (SELECT REGEXP_SUBSTR(m.b, '[ab]') FROM t s WHERE s.id = 1) FROM t m ORDER BY id",
            "1|x-y|a;2|b|b;3||NULL",
        ),
        (
            "SELECT m.id, (SELECT COLLATION(m.c)), (SELECT COLLATION(m.b)), (SELECT CHARSET(m.c)) FROM t m ORDER BY id",
            "1|utf8mb4_bin|utf8mb4_0900_ai_ci|utf8mb4;2|utf8mb4_bin|utf8mb4_0900_ai_ci|utf8mb4;3|utf8mb4_bin|utf8mb4_0900_ai_ci|utf8mb4",
        ),
        (
            "SELECT m.id, GREATEST(1, (SELECT MAX(a) FROM t)), LEAST('x', (SELECT MIN(b) FROM t)) FROM t m ORDER BY id",
            "1|2|;2|2|;3|2|",
        ),
        (
            "SELECT m.id, (SELECT HEX(WEIGHT_STRING(m.c))), (SELECT INTERVAL(m.a, 1, 2)) FROM t m ORDER BY id",
            "1|000041|1;2|000061|2;3|NULL|-1",
        ),
        (
            "SELECT m.id, (SELECT COUNT(*) FROM t s WHERE LEAST(m.b, s.b) = s.b) FROM t m ORDER BY id",
            "1|3;2|2;3|1",
        ),
        (
            "SELECT m.id, (SELECT COUNT(*) FROM t s WHERE GREATEST(m.c, 'a') = 'A') FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "WITH c AS (SELECT 5 AS n) SELECT id, GREATEST(a, (SELECT n FROM c)) FROM t ORDER BY id",
            "1|5;2|5;3|NULL",
        ),
    ]);
}

#[test]
fn rollup_keeps_an_expression_that_is_still_a_key() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b VARCHAR(10), g DECIMAL(6,2))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, '5', 1.00), (2, 2, 'a', 2.50), (3, NULL, '', NULL), (4, 1, NULL, 10.00)",
            "OK 4",
        ),
        (
            "SELECT a, (g * 1) k, g, COUNT(*) FROM t GROUP BY a, (g * 1), g WITH ROLLUP",
            "NULL|NULL|NULL|1;NULL|NULL|NULL|1;NULL|NULL|NULL|1;1|1.00|1.00|1;1|1.00|NULL|1;1|10.00|10.00|1;1|10.00|NULL|1;1|NULL|NULL|2;2|2.50|2.50|1;2|2.50|NULL|1;2|NULL|NULL|1;NULL|NULL|NULL|4",
        ),
        (
            "SELECT -a k, a, COUNT(*) FROM t GROUP BY -a, a WITH ROLLUP",
            "NULL|NULL|1;NULL|NULL|1;-2|2|1;-2|NULL|1;-1|1|2;-1|NULL|2;NULL|NULL|4",
        ),
        (
            "SELECT a + 1 k, a, COUNT(*) FROM t GROUP BY a + 1, a WITH ROLLUP HAVING k IS NOT NULL",
            "2|1|2;2|NULL|2;3|2|1;3|NULL|1",
        ),
        (
            "SELECT IFNULL(b, 'x') k, b, COUNT(*) FROM t GROUP BY IFNULL(b, 'x'), b WITH ROLLUP HAVING GROUPING(b) = 1",
            "|NULL|1;5|NULL|1;a|NULL|1;x|NULL|1;NULL|NULL|4",
        ),
        (
            "SELECT a + 1 k, COUNT(*) FROM t GROUP BY a + 1, a WITH ROLLUP ORDER BY a + 1, COUNT(*)",
            "NULL|1;NULL|1;NULL|4;2|2;2|2;3|1;3|1",
        ),
        (
            "SELECT a, a + 1, COUNT(*) FROM t GROUP BY a, a + 1 WITH ROLLUP",
            "NULL|NULL|1;NULL|NULL|1;1|2|2;1|NULL|2;2|3|1;2|NULL|1;NULL|NULL|4",
        ),
        (
            "SELECT a, a, COUNT(*) FROM t GROUP BY a, a WITH ROLLUP",
            "NULL|NULL|1;NULL|NULL|1;1|1|2;1|1|2;2|2|1;2|2|1;NULL|NULL|4",
        ),
    ]);
}

#[test]
fn casts_wrap_or_stop_at_the_limits() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, u BIGINT UNSIGNED, d DECIMAL(30,2), f DOUBLE, s VARCHAR(30))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 18446744073709551615, 99999999999999999999.00, 1e30, '99999999999999999999'), (2, 9223372036854775808, -99999999999999999999.00, -1e30, '-99999999999999999999'), (3, 5, 9223372036854775808.00, 9.3e18, '18446744073709551615'), (4, 0, 18446744073709551616.00, -5.5, '9223372036854775808'), (5, 1, -5.50, 2e19, '12')",
            "OK 5",
        ),
        (
            "SELECT id, CAST(u AS SIGNED) FROM t",
            "1|-1;2|-9223372036854775808;3|5;4|0;5|1",
        ),
        (
            "SELECT id, CAST(d AS SIGNED) FROM t",
            "1|9223372036854775807;2|-9223372036854775808;3|9223372036854775807;4|9223372036854775807;5|-6",
        ),
        (
            "SELECT id, CAST(f AS SIGNED) FROM t",
            "1|9223372036854775807;2|-9223372036854775808;3|9223372036854775807;4|-6;5|9223372036854775807",
        ),
        (
            "SELECT id, CAST(s AS SIGNED) FROM t",
            "1|-1;2|-9223372036854775808;3|-1;4|-9223372036854775808;5|12",
        ),
        (
            "SELECT id, CAST(u AS UNSIGNED) FROM t",
            "1|18446744073709551615;2|9223372036854775808;3|5;4|0;5|1",
        ),
        (
            "SELECT id, CAST(d AS UNSIGNED) FROM t",
            "1|18446744073709551615;2|9223372036854775808;3|9223372036854775808;4|18446744073709551615;5|18446744073709551610",
        ),
        (
            "SELECT id, CAST(f AS UNSIGNED) FROM t",
            "1|9223372036854775807;2|9223372036854775808;3|9223372036854775807;4|18446744073709551610;5|9223372036854775807",
        ),
        (
            "SELECT id, CAST(s AS UNSIGNED) FROM t",
            "1|18446744073709551615;2|9223372036854775808;3|18446744073709551615;4|9223372036854775808;5|12",
        ),
        (
            "SELECT CAST(0xffffffffffffffff AS SIGNED), CAST(b'1111' AS SIGNED), CAST(CONV('ffffffffffffffff', 16, 10) AS SIGNED), CAST(~0 AS SIGNED)",
            "-1|15|-1|-1",
        ),
        (
            "SELECT CAST(9223372036854775807 + 0.5 AS SIGNED), CAST(-9223372036854775808 AS UNSIGNED), CAST(-1.5 AS UNSIGNED), CAST(-1.5e0 AS UNSIGNED), CAST('-1' AS UNSIGNED), CAST(TIME'-01:00:00' AS UNSIGNED)",
            "9223372036854775807|9223372036854775808|18446744073709551614|18446744073709551614|18446744073709551615|18446744073709541616",
        ),
        (
            "UPDATE t SET s = '1' WHERE id = 1 AND CAST(u AS SIGNED) = -1",
            "OK 1",
        ),
        ("UPDATE t SET s = CAST(d AS SIGNED) WHERE id = 2", "E1292"),
        ("UPDATE t SET s = CAST(f AS SIGNED) WHERE id = 2", "E1292"),
        (
            "SELECT CAST(d AS DECIMAL(5,2)), CAST(f AS DECIMAL(5,2)), CAST(u AS DECIMAL(5,2)) FROM t",
            "999.99|999.99|999.99;-999.99|-999.99|999.99;999.99|999.99|5.00;999.99|-5.50|0.00;-5.50|999.99|1.00",
        ),
        (
            "SELECT CAST('123456' AS DECIMAL(5,2)), CAST('-1e60' AS DECIMAL(5,2)), CAST(1e60 AS DECIMAL(10,0)), CAST(-12.345 AS DECIMAL(3,2))",
            "999.99|-999.99|9999999999|-9.99",
        ),
        (
            "SELECT id FROM t WHERE CAST(u AS SIGNED) < 0 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT CAST(9223372036854775808 AS SIGNED)",
            "-9223372036854775808",
        ),
        ("SHOW WARNINGS", ""),
        ("SELECT CAST('18446744073709551615' AS SIGNED)", "-1"),
        (
            "SHOW WARNINGS",
            "Warning|1105|Cast to signed converted positive out-of-range integer to its negative complement",
        ),
        ("SELECT CAST('-1' AS UNSIGNED)", "18446744073709551615"),
        (
            "SHOW WARNINGS",
            "Warning|1105|Cast to unsigned converted negative integer to its positive complement",
        ),
        ("SELECT CAST('12.5' AS SIGNED)", "12"),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect INTEGER value: '12.5'",
        ),
        ("SELECT CAST(' 7 ' AS SIGNED)", "7"),
        ("SHOW WARNINGS", ""),
        ("SELECT CAST(1e30 AS SIGNED)", "9223372036854775807"),
        (
            "SELECT CAST(99999999999999999999.5 AS SIGNED)",
            "9223372036854775807",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect DECIMAL value: '99999999999999999999.5'",
        ),
        (
            "SELECT CAST('99999999999999999999999999999999999999999999999' AS UNSIGNED)",
            "18446744073709551615",
        ),
        (
            "SHOW WARNINGS",
            "Warning|1292|Truncated incorrect INTEGER value: '99999999999999999999999999999999999999999999999'",
        ),
        (
            "UPDATE t SET f = 1 WHERE id = 5 AND CAST('12.5' AS SIGNED) = 12",
            "E1292",
        ),
        (
            "UPDATE t SET f = 1 WHERE id = 5 AND CAST(u AS SIGNED) = 1",
            "OK 1",
        ),
        (
            "UPDATE t SET s = CAST(d AS DECIMAL(5,2)) WHERE id = 3",
            "E1264",
        ),
        (
            r#"SELECT JSON_VALUE('{"a": 99999999999999999999}', '$.a' RETURNING SIGNED), JSON_VALUE('{"a": 18446744073709551615}', '$.a' RETURNING SIGNED), JSON_VALUE('{"a": -1}', '$.a' RETURNING UNSIGNED), JSON_VALUE('{"a": 12345}', '$.a' RETURNING DECIMAL(4,2)), JSON_VALUE('{"a": 12.5}', '$.a' RETURNING SIGNED), JSON_VALUE('{"a": "12.5"}', '$.a' RETURNING SIGNED), JSON_VALUE('{"a": "7"}', '$.a' RETURNING SIGNED)"#,
            "NULL|NULL|NULL|NULL|12|NULL|7",
        ),
        (
            r#"SELECT CAST(JSON_EXTRACT('{"a": 18446744073709551615}', '$.a') AS SIGNED), CAST(JSON_EXTRACT('[1e30]', '$[0]') AS SIGNED)"#,
            "-1|9223372036854775807",
        ),
        (
            r#"SELECT CAST(JSON_EXTRACT('{"a": 18446744073709551615}', '$.a') AS UNSIGNED), CAST(CAST(1.25 AS JSON) AS SIGNED), CAST(CAST(1.25 AS JSON) AS DECIMAL(5,1)), CAST(CAST(true AS JSON) AS SIGNED), CAST(JSON_EXTRACT('["7"]', '$[0]') AS SIGNED), CAST(JSON_EXTRACT('["7.5"]', '$[0]') AS DECIMAL(4,1))"#,
            "18446744073709551615|1|1.3|1|7|7.5",
        ),
    ]);
}

#[test]
fn subqueries_and_windows_give_labels() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, en ENUM('z','a','m'), st SET('a','b','c'), bt BIT(4))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 'z', 'a,b', 5), (2, 1, 'a', 'c', 2), (3, 2, 'm', 'b', 1), (4, 2, NULL, NULL, NULL)",
            "OK 4",
        ),
        (
            "SELECT (SELECT en FROM t WHERE id = 3) + 0, (SELECT MAX(en) FROM t) + 0 FROM t WHERE id = 1",
            "0|0",
        ),
        (
            "SELECT (SELECT en FROM t WHERE id = 3) = 3, (SELECT st FROM t WHERE id = 1) + 0, (SELECT bt FROM t WHERE id = 1) + 0, (SELECT MAX(bt) FROM t) + 0, MAX(bt) + 0, MIN(bt) > 0 FROM t",
            "0|0|5|5|5|1",
        ),
        ("SELECT COUNT(*) FROM t WHERE (SELECT MAX(st) FROM t)", "0"),
        (
            "SELECT COUNT(*) FROM t WHERE (SELECT en FROM t WHERE id = 3)",
            "0",
        ),
        (
            "SELECT a, MAX(en) + 1, IF(MAX(en), 'y', 'n'), CAST(MAX(st) AS CHAR), CONCAT(MIN(en), '!') FROM t GROUP BY a ORDER BY a",
            "1|2|y|c|a!;2|4|y|b|m!",
        ),
        (
            "SELECT m, m + 0 FROM (SELECT MAX(en) m FROM t GROUP BY a) x ORDER BY 1",
            "z|1;m|3",
        ),
        (
            "SELECT a, MAX(en) m FROM t GROUP BY a ORDER BY m",
            "1|z;2|m",
        ),
        (
            "SELECT a, MAX(en) m FROM t GROUP BY a ORDER BY MAX(en) DESC",
            "2|m;1|z",
        ),
        (
            "SELECT a, MAX(en) m FROM t GROUP BY a HAVING m = 'm' ORDER BY a",
            "2|m",
        ),
        (
            "SELECT a, MAX(en) m FROM t GROUP BY a HAVING MAX(en) > 'n' ORDER BY a",
            "1|z",
        ),
        (
            "SELECT a, MAX(en) m FROM t GROUP BY a HAVING MAX(en) IN ('z', 'q') ORDER BY a",
            "1|z",
        ),
        (
            "SELECT id, FIRST_VALUE(en) OVER (ORDER BY id) + 0, LAG(en) OVER (ORDER BY id) + 0, MAX(en) OVER (ORDER BY id) + 0, LEAD(st) OVER (ORDER BY id) + 0 FROM t ORDER BY id",
            "1|0|NULL|0|0;2|0|0|0|0;3|0|0|0|NULL;4|0|0|0|NULL",
        ),
        (
            "SELECT id, FIRST_VALUE(en) OVER (ORDER BY id) f, LAG(en) OVER (ORDER BY id) l, MAX(st) OVER (ORDER BY id) m FROM t ORDER BY id",
            "1|z|NULL|a,b;2|z|z|c;3|z|a|c;4|z|m|c",
        ),
        (
            "SELECT id, FIRST_VALUE(bt) OVER (ORDER BY id) f, LAG(bt) OVER (ORDER BY id) l, MAX(bt) OVER (ORDER BY id) m, SUM(bt) OVER (ORDER BY id) s FROM t ORDER BY id",
            "1|5|NULL|5|5;2|5|5|5|7;3|5|2|5|8;4|5|1|5|8",
        ),
        (
            "SELECT m, m + 0 FROM (SELECT id, LAST_VALUE(en) OVER (ORDER BY id) m FROM t) x ORDER BY id",
            "z|0;a|0;m|0;NULL|NULL",
        ),
        (
            "SELECT id, LAG(en, 1, 'q') OVER (ORDER BY id) l, LAG(bt, 1, 9) OVER (ORDER BY id) b, NTH_VALUE(en, 2) OVER (ORDER BY id) n FROM t ORDER BY id",
            "1|q|9|NULL;2|z|5|a;3|a|2|a;4|m|1|a",
        ),
        (
            "SELECT id FROM (SELECT id, LAG(en) OVER (ORDER BY id) l FROM t) x WHERE l = 1 OR l = 'a' ORDER BY id",
            "3",
        ),
        (
            "SELECT id, MAX(en) OVER (PARTITION BY a ORDER BY id) m FROM t ORDER BY m, id",
            "3|m;4|m;1|z;2|z",
        ),
        (
            "CREATE TABLE c AS SELECT FIRST_VALUE(en) OVER (ORDER BY id) f, MAX(st) OVER (ORDER BY id) g, LAG(bt) OVER (ORDER BY id) h FROM t",
            "OK 4",
        ),
        ("SELECT * FROM c", "z|a,b|NULL;z|c|5;z|c|2;z|c|1"),
        (
            "SELECT id FROM t WHERE en = (SELECT en FROM t WHERE id = 2) ORDER BY id",
            "2",
        ),
        (
            "UPDATE t SET en = (SELECT * FROM (SELECT en FROM t WHERE id = 3) x) WHERE id = 4",
            "OK 1",
        ),
        (
            "UPDATE t SET st = (SELECT * FROM (SELECT st FROM t WHERE id = 1) x), bt = (SELECT * FROM (SELECT bt FROM t WHERE id = 1) x) WHERE id = 4",
            "OK 1",
        ),
        ("SELECT en + 0, st + 0, bt + 0 FROM t WHERE id = 4", "3|3|5"),
    ]);
}

#[test]
fn a_number_and_a_date_have_text_in_common() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, g DECIMAL(6,2), h DATETIME, d DATE, tm TIME, y YEAR, f DOUBLE, u BIGINT UNSIGNED)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 7, 1.00, '2024-01-01 00:00:00', '2024-01-01', '10:00:00', 2024, 1.5, 3), (2, NULL, 2.50, NULL, '2023-02-03', '00:00:00', NULL, NULL, 12), (3, 100, NULL, '2023-05-06 07:08:09', NULL, NULL, 2001, 100, NULL), (4, NULL, 10.00, NULL, '2024-05-05', '23:00:00', 1999, NULL, NULL)",
            "OK 4",
        ),
        (
            "SELECT id, COALESCE(g, h) < '5', IFNULL(g, h) < '5', IF(id < 9, g, h) < '5', CASE WHEN g IS NULL THEN h ELSE g END < '5' FROM t ORDER BY id",
            "1|1|1|1|1;2|1|1|1|1;3|1|1|NULL|1;4|1|1|1|1",
        ),
        (
            "SELECT id, COALESCE(g, h), COALESCE(i, d), COALESCE(f, tm), COALESCE(h, i), COALESCE(d, h), COALESCE(y, d), COALESCE(u, tm) FROM t ORDER BY id",
            "1|1.00|7|1.5|2024-01-01 00:00:00|2024-01-01 00:00:00|2024|3;2|2.50|2023-02-03|00:00:00|NULL|2023-02-03 00:00:00|2023-02-03|12;3|2023-05-06 07:08:09|100|100|2023-05-06 07:08:09|2023-05-06 07:08:09|2001|NULL;4|10.00|2024-05-05|23:00:00|NULL|2024-05-05 00:00:00|1999|23:00:00",
        ),
        (
            "SELECT COALESCE(g, h) c FROM t ORDER BY c",
            "1.00;10.00;2.50;2023-05-06 07:08:09",
        ),
        (
            "SELECT MAX(COALESCE(g, h)), MIN(COALESCE(i, d)), MAX(IF(id > 0, f, tm)) FROM t",
            "2023-05-06 07:08:09|100|100",
        ),
        (
            "SELECT id FROM t WHERE COALESCE(i, d) < '5' ORDER BY id",
            "2;3;4",
        ),
        ("SELECT id FROM t WHERE COALESCE(i, d) = 7 ORDER BY id", "1"),
        (
            "SELECT id FROM t WHERE COALESCE(i, d) IN ('7', '2023-02-03') ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE IFNULL(g, h) BETWEEN '1' AND '3' ORDER BY id",
            "1;2;3;4",
        ),
        (
            "SELECT id FROM t WHERE COALESCE(d, i) = '2024-1-1' ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE COALESCE(d, h) = '2024-1-1' ORDER BY id",
            "1",
        ),
        (
            "SELECT id, CONCAT(COALESCE(g, h)), LENGTH(COALESCE(i, tm)), COALESCE(i, d) + 1 FROM t ORDER BY id",
            "1|1.00|1|8;2|2.50|8|2024;3|2023-05-06 07:08:09|3|101;4|10.00|8|2025",
        ),
        (
            "SELECT COUNT(*) FROM t a JOIN t b ON COALESCE(a.i, a.d) = COALESCE(b.i, b.d)",
            "4",
        ),
        (
            "SELECT COALESCE(i, d) k, COUNT(*) FROM t GROUP BY k ORDER BY k",
            "100|1;2023-02-03|1;2024-05-05|1;7|1",
        ),
    ]);
}

#[test]
fn an_aggregate_of_an_outer_query_uses_its_group() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, KEY (a))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 10), (2, 2, 20), (3, 3, 30), (4, NULL, 40), (5, 2, 50)",
            "OK 5",
        ),
        (
            "SELECT a, (SELECT COUNT(*) FROM t x WHERE x.b > AVG(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|1;1|4;2|2;3|2",
        ),
        (
            "SELECT a, (SELECT MIN(x.b) FROM t x WHERE x.b >= SUM(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|NULL;3|30",
        ),
        (
            "SELECT a FROM t GROUP BY a HAVING EXISTS (SELECT 1 FROM t x WHERE x.b = SUM(t.b)) ORDER BY a",
            "NULL;1;3",
        ),
        (
            "SELECT a FROM t GROUP BY a HAVING 30 IN (SELECT x.b FROM t x WHERE x.b >= MAX(t.b)) ORDER BY a",
            "1;3",
        ),
        (
            "SELECT a, (SELECT SUM(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|70;3|30",
        ),
        (
            "SELECT a, (SELECT SUM(t.b) + 1) FROM t GROUP BY a ORDER BY a",
            "NULL|41;1|11;2|71;3|31",
        ),
        (
            "SELECT a, (SELECT SUM(b)) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|70;3|30",
        ),
        (
            "SELECT a, (SELECT SUM(x.b) FROM t x) FROM t GROUP BY a ORDER BY a",
            "NULL|150;1|150;2|150;3|150",
        ),
        (
            "SELECT a, (SELECT SUM(x.b + t.a) FROM t x) FROM t GROUP BY a ORDER BY a",
            "NULL|NULL;1|155;2|160;3|165",
        ),
        (
            "SELECT a, (SELECT SUM(t.b) FROM t x) FROM t GROUP BY a ORDER BY a",
            "E1242",
        ),
        (
            "SELECT a, (SELECT MAX(t.b) FROM t x LIMIT 1) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|50;3|30",
        ),
        (
            "SELECT a, (SELECT SUM(t.b) + SUM(x.b) FROM t x) FROM t GROUP BY a ORDER BY a",
            "NULL|190;1|160;2|220;3|180",
        ),
        (
            "SELECT a, (SELECT SUM(1) FROM t x) FROM t GROUP BY a ORDER BY a",
            "NULL|5;1|5;2|5;3|5",
        ),
        (
            "SELECT a, (SELECT COUNT(t.b) FROM t x WHERE x.a = t.a) FROM t GROUP BY a ORDER BY a",
            "E1242",
        ),
        (
            "SELECT id, (SELECT COUNT(t.b) FROM t x WHERE x.a = t.a) FROM t ORDER BY id",
            "1|5",
        ),
        (
            "SELECT id FROM t WHERE (SELECT COUNT(t.b) FROM t x WHERE x.a = t.a) > 1 ORDER BY id",
            "2;5",
        ),
        (
            "SELECT id FROM t WHERE EXISTS (SELECT SUM(t.b) FROM t x) ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id, (SELECT SUM(t.b) FROM t x HAVING SUM(t.b) > 20) FROM t ORDER BY id",
            "E1242",
        ),
        (
            "SELECT id FROM t WHERE id IN (SELECT MAX(t.id) FROM t x) ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE id = (SELECT MAX(t.id) FROM t x WHERE x.id < 3) ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT a, (SELECT GROUP_CONCAT(t.id) FROM t x WHERE x.id = 1) FROM t GROUP BY a ORDER BY a",
            "NULL|4;1|1;2|2,5;3|3",
        ),
        (
            "SELECT a, (SELECT (SELECT SUM(t.b))) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|70;3|30",
        ),
        (
            "SELECT a, (SELECT SUM(t.b) UNION SELECT 1 LIMIT 1) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|70;3|30",
        ),
        (
            "SELECT a, (SELECT x.id FROM t x WHERE x.id = COUNT(t.b)) c FROM t GROUP BY a ORDER BY a",
            "NULL|1;1|1;2|2;3|1",
        ),
        (
            "SELECT (SELECT x.id FROM t x WHERE x.id = COUNT(t.b)) c FROM t",
            "5",
        ),
        (
            "SELECT (SELECT COUNT(t.b) FROM t x WHERE x.id = 1) + COUNT(*) FROM t",
            "10",
        ),
        ("SELECT (SELECT SUM(t.b)) FROM t", "150"),
        ("SELECT (SELECT MAX(t.a)) + 1, COUNT(*) FROM t", "4|5"),
        (
            "SELECT (SELECT x.b FROM t x WHERE x.id = MAX(t.id)) FROM t",
            "50",
        ),
        (
            "SELECT a, (SELECT x.b FROM t x WHERE x.id = MAX(t.id)) last_b FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|50;3|30",
        ),
        (
            "SELECT a, (SELECT x.b FROM t x WHERE x.id = MAX(t.id)) last_b FROM t GROUP BY a ORDER BY last_b DESC",
            "2|50;NULL|40;3|30;1|10",
        ),
        (
            "SELECT a FROM t GROUP BY a HAVING (SELECT SUM(t.b) > 30) ORDER BY a",
            "NULL;2",
        ),
        (
            "SELECT a FROM t GROUP BY a HAVING SUM(b) > (SELECT AVG(x.b) FROM t x WHERE x.id <= COUNT(t.id)) ORDER BY a",
            "NULL;2;3",
        ),
        (
            "SELECT a FROM t GROUP BY a ORDER BY (SELECT SUM(t.b)) DESC",
            "2;NULL;3;1",
        ),
        (
            "SELECT a, (SELECT COUNT(DISTINCT t.b)), (SELECT GROUP_CONCAT(t.id ORDER BY t.id DESC)) FROM t GROUP BY a ORDER BY a",
            "NULL|1|4;1|1|1;2|2|5,2;3|1|3",
        ),
        (
            "SELECT a, (SELECT GROUP_CONCAT(x.id ORDER BY x.id) FROM t x WHERE x.b <= SUM(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|1,2,3,4;1|1;2|1,2,3,4,5;3|1,2,3",
        ),
        (
            "SELECT a, (SELECT SUM(x.b) FROM t x WHERE x.a = t.a), (SELECT SUM(b) FROM t x WHERE x.a = t.a) FROM t GROUP BY a ORDER BY a",
            "NULL|NULL|NULL;1|10|10;2|70|70;3|30|30",
        ),
        (
            "SELECT a, EXISTS (SELECT 1 FROM t x WHERE x.b = SUM(t.b)), 30 IN (SELECT x.b FROM t x WHERE x.b >= MAX(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|1|0;1|1|1;2|0|0;3|1|1",
        ),
        (
            "SELECT a, (SELECT (SELECT x.b FROM t y WHERE y.id = 1 AND x.id = MAX(t.id)) FROM t x WHERE x.id = MAX(t.id)) FROM t GROUP BY a ORDER BY a",
            "NULL|40;1|10;2|50;3|30",
        ),
        (
            "SELECT a, (SELECT MAX(y.v) FROM (SELECT x.b v FROM t x) y WHERE y.v < SUM(t.b)) FROM t GROUP BY a ORDER BY a",
            "NULL|30;1|NULL;2|50;3|20",
        ),
        (
            "SELECT COUNT(*) FROM t HAVING (SELECT COUNT(*) FROM t x WHERE x.id < COUNT(t.id)) = 4",
            "5",
        ),
        (
            "SELECT x.a, (SELECT SUM(x.b + y.b) FROM t y WHERE y.id = 1) FROM t x GROUP BY x.a ORDER BY x.a",
            "NULL|50;1|20;2|30;3|40",
        ),
        (
            "SELECT a, (SELECT STDDEV_POP(t.b)), (SELECT BIT_OR(t.id)), (SELECT AVG(t.b) FROM t x LIMIT 1) FROM t GROUP BY a ORDER BY a",
            "NULL|0|4|40.0000;1|0|1|10.0000;2|15|7|35.0000;3|0|3|30.0000",
        ),
        (
            "SELECT a, SUM(b), (SELECT SUM(t.b) + COUNT(*) FROM t x) FROM t GROUP BY a WITH ROLLUP",
            "NULL|40|45;1|10|15;2|70|75;3|30|35;NULL|150|155",
        ),
        (
            "SELECT DISTINCT (SELECT COUNT(t.b)) c FROM t GROUP BY a ORDER BY c",
            "1;2",
        ),
        (
            "SELECT a, (SELECT MAX(x.b) FROM t x WHERE x.id <= COUNT(*)) FROM t GROUP BY a ORDER BY a",
            "NULL|10;1|10;2|20;3|10",
        ),
        (
            "SELECT a, (SELECT COUNT(*) FROM t x WHERE x.id <= COUNT(*)) FROM t GROUP BY a ORDER BY a",
            "NULL|1;1|1;2|2;3|1",
        ),
        (
            "SELECT a, (SELECT x.w FROM (SELECT 1 w UNION SELECT 2) x WHERE x.w = COUNT(*)) FROM t GROUP BY a ORDER BY a",
            "NULL|1;1|1;2|2;3|1",
        ),
        ("SELECT a FROM t WHERE SUM(b) > 1", "E1111"),
        (
            "SELECT a FROM t WHERE (SELECT x.id FROM t x WHERE x.b = SUM(t.b)) > 1",
            "E1111",
        ),
        (
            "SELECT a, (SELECT x.id FROM t x WHERE x.b = SUM(x.b)) FROM t GROUP BY a",
            "E1111",
        ),
    ]);
}

#[test]
fn variables_are_assigned_in_the_order_of_the_result() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, g INT, score INT, name VARCHAR(10), KEY (g), KEY gs (g, score))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,10,'a'),(2,2,50,'b'),(3,1,30,'c'),(4,NULL,40,'d'),(5,2,20,'e'),(6,3,60,'f')",
            "OK 6",
        ),
        (
            "SELECT @r := @r + 1 rn, id, score FROM t, (SELECT @r := 0) i ORDER BY score DESC",
            "1|6|60;2|2|50;3|4|40;4|3|30;5|5|20;6|1|10",
        ),
        (
            "SELECT @r := @r + 1 rn, id FROM t, (SELECT @r := 0) i ORDER BY id",
            "1|1;2|2;3|3;4|4;5|5;6|6",
        ),
        (
            "SELECT @r := @r + 1 rn, id FROM t JOIN (SELECT @r := 0) i ORDER BY id DESC",
            "1|6;2|5;3|4;4|3;5|2;6|1",
        ),
        (
            "SELECT @r := @r + 1 rn, name FROM t CROSS JOIN (SELECT @r := 0) i ORDER BY name DESC",
            "1|f;2|e;3|d;4|c;5|b;6|a",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT (@r := @r + 1) rn, id FROM t ORDER BY g, score",
            "1|4;2|1;3|3;4|5;5|2;6|6",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT (@r := @r + 1) rn, id FROM t WHERE g IS NOT NULL ORDER BY score DESC LIMIT 3",
            "1|6;2|2;3|3",
        ),
        ("SELECT @r", "3"),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT (@r := @r + 1) rn, id FROM t ORDER BY score DESC LIMIT 2 OFFSET 2",
            "1|4;2|3",
        ),
        ("SELECT @r", "2"),
        ("SET @r = 0, @g = NULL", "OK 0"),
        (
            "SELECT id, g, @r := IF(@g <=> g, @r + 1, 1) rn, @g := g gg FROM t ORDER BY g, score DESC",
            "4|NULL|1|NULL;3|1|1|1;1|1|2|1;2|2|1|2;5|2|2|2;6|3|1|3",
        ),
        (
            "SELECT id, g, rn FROM (SELECT id, g, @r := IF(@g <=> g, @r + 1, 1) rn, @g := g gg FROM t, (SELECT @r := 0, @g := NULL) i ORDER BY g, score DESC LIMIT 100) x WHERE rn <= 1 ORDER BY id",
            "2|2|1;3|1|1;4|NULL|1;6|3|1",
        ),
        (
            "SELECT * FROM (SELECT id, @r := @r + 1 rn FROM t, (SELECT @r := 0) i ORDER BY id) x WHERE rn = 2",
            "2|2",
        ),
        (
            "SELECT * FROM (SELECT id, @r := @r + 1 rn FROM t, (SELECT @r := 0) i ORDER BY score DESC LIMIT 10) x WHERE rn = 2",
            "2|2",
        ),
        ("SET @s = 0", "OK 0"),
        (
            "SELECT id, score, (@s := @s + score) run FROM t ORDER BY score DESC, id",
            "6|60|60;2|50|110;4|40|150;3|30|180;5|20|200;1|10|210",
        ),
        ("SET @s = 0", "OK 0"),
        (
            "SELECT DISTINCT (@s := @s + 1) x FROM t ORDER BY x DESC",
            "6;5;4;3;2;1",
        ),
        ("SET @s = 0", "OK 0"),
        (
            "SELECT g, COUNT(*) c, (@s := @s + 1) x FROM t GROUP BY g ORDER BY c DESC, g DESC",
            "2|2|3;1|2|2;3|1|4;NULL|1|1",
        ),
        ("SET @p = NULL", "OK 0"),
        (
            "SELECT id, score - @p diff, @p := score p FROM t ORDER BY id",
            "1|NULL|10;2|40|50;3|-20|30;4|10|40;5|-20|20;6|40|60",
        ),
        (
            "SELECT x.id, @r := @r + 1 rn FROM t x JOIN t y ON y.id = x.id, (SELECT @r := 0) i ORDER BY x.score",
            "1|1;5|2;3|3;4|4;2|5;6|6",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT id, (@r := @r + 1) rn FROM t ORDER BY -score",
            "6|1;2|2;4|3;3|4;5|5;1|6",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT id, (@r := @r + 1) rn FROM t HAVING rn <> 3 ORDER BY score DESC",
            "6|7;2|8;4|9;5|10;1|11",
        ),
        (
            "CREATE TABLE d (id INT AUTO_INCREMENT PRIMARY KEY, src INT, rn INT)",
            "OK 0",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "INSERT INTO d (src, rn) SELECT id, @r := @r + 1 FROM t ORDER BY score DESC",
            "OK 6",
        ),
        (
            "SELECT * FROM d ORDER BY id",
            "1|6|1;2|2|2;3|4|3;4|3|4;5|5|5;6|1|6",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT id, (@r := @r + 1) rn FROM t ORDER BY rn DESC",
            "6|6;5|5;2|4;3|3;1|2;4|1",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT id, @r := @r + 1 FROM t WHERE id < 4 UNION ALL SELECT id, @r := @r + 1 FROM t WHERE id > 3 ORDER BY 1 DESC",
            "6|6;5|5;4|4;3|3;2|2;1|1",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "(SELECT id, (@r := @r + 1) rn FROM t ORDER BY score DESC LIMIT 2) UNION ALL (SELECT id, (@r := @r + 1) rn FROM t ORDER BY score LIMIT 2)",
            "6|1;2|2;1|3;5|4",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT x.id, (SELECT @r := @r + 1) rn FROM t x ORDER BY score DESC",
            "6|1;2|2;4|3;3|4;5|5;1|6",
        ),
        ("SET @r = 0", "OK 0"),
        (
            "SELECT x.id, (SELECT @r := @r + y.score FROM t y WHERE y.id = x.id) rn FROM t x ORDER BY score DESC",
            "6|60;2|110;4|150;3|180;5|200;1|210",
        ),
    ]);
}

#[test]
fn a_key_finds_a_row_only_under_the_collation_of_the_comparison() {
    check(&[
        (
            "CREATE TABLE c (k VARCHAR(10) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY, v INT)",
            "OK 0",
        ),
        (
            "CREATE TABLE b (k VARCHAR(10) COLLATE utf8mb4_bin PRIMARY KEY, v INT)",
            "OK 0",
        ),
        ("INSERT INTO c VALUES ('a',1),('B',2),('x ',3)", "OK 3"),
        ("INSERT INTO b VALUES ('a',1),('B',2),('A',3)", "OK 3"),
        ("SELECT * FROM c WHERE k = 'A' COLLATE utf8mb4_bin", ""),
        (
            "SELECT * FROM c WHERE k = 'A' COLLATE utf8mb4_bin FOR UPDATE",
            "",
        ),
        (
            "SELECT * FROM c WHERE k COLLATE utf8mb4_bin = 'A' FOR UPDATE",
            "",
        ),
        (
            "UPDATE c SET v = v + 10 WHERE k = 'A' COLLATE utf8mb4_bin",
            "OK 0",
        ),
        (
            "UPDATE c SET v = v + 10 WHERE k = 'A' COLLATE utf8mb4_bin LIMIT 1",
            "OK 0",
        ),
        (
            "UPDATE c SET v = v + 10 WHERE k = 'A' COLLATE utf8mb4_bin AND v > 0",
            "OK 0",
        ),
        (
            "UPDATE c SET v = v + 10 WHERE 'A' COLLATE utf8mb4_bin = k",
            "OK 0",
        ),
        (
            "UPDATE c SET v = v + 10 WHERE k IN ('A' COLLATE utf8mb4_bin)",
            "OK 0",
        ),
        ("UPDATE c SET v = v + 10 WHERE k = BINARY 'A'", "OK 0"),
        ("UPDATE c SET v = v + 10 WHERE k = 'A'", "OK 1"),
        (
            "UPDATE c x SET v = v + 100 WHERE x.k = 'A' COLLATE utf8mb4_bin",
            "OK 0",
        ),
        ("SELECT * FROM c ORDER BY k", "a|11;B|2;x |3"),
        ("DELETE FROM c WHERE k = 'A' COLLATE utf8mb4_bin", "OK 0"),
        (
            "DELETE FROM c WHERE k = 'A' COLLATE utf8mb4_bin LIMIT 1",
            "OK 0",
        ),
        ("SELECT * FROM c ORDER BY k", "a|11;B|2;x |3"),
        (
            "UPDATE b SET v = v + 10 WHERE k = 'A' COLLATE utf8mb4_0900_ai_ci",
            "OK 2",
        ),
        (
            "UPDATE b SET v = v + 10 WHERE k = 'b' COLLATE utf8mb4_general_ci",
            "OK 1",
        ),
        ("SELECT * FROM b ORDER BY v", "a|11;B|12;A|13"),
        (
            "SELECT * FROM b WHERE k = 'A' COLLATE utf8mb4_0900_ai_ci ORDER BY v FOR UPDATE",
            "a|11;A|13",
        ),
        (
            "DELETE FROM b WHERE k = 'a' COLLATE utf8mb4_0900_ai_ci",
            "OK 2",
        ),
        (
            "DELETE FROM b WHERE k = 'b' COLLATE utf8mb4_general_ci LIMIT 1",
            "OK 1",
        ),
        ("SELECT * FROM b ORDER BY v", ""),
        ("BEGIN", "OK 0"),
        (
            "UPDATE c SET v = v + 10 WHERE k = 'b' COLLATE utf8mb4_bin",
            "OK 0",
        ),
        ("DELETE FROM c WHERE k = 'b' COLLATE utf8mb4_bin", "OK 0"),
        (
            "SELECT * FROM c WHERE k = 'b' COLLATE utf8mb4_bin FOR SHARE",
            "",
        ),
        ("COMMIT", "OK 0"),
        ("SELECT * FROM c ORDER BY k", "a|11;B|2;x |3"),
        (
            "CREATE TABLE p (id INT, k CHAR(5) COLLATE utf8mb4_general_ci, v INT, PRIMARY KEY (id, k), UNIQUE KEY u (k))",
            "OK 0",
        ),
        (
            "INSERT INTO p VALUES (1, 'a', 1), (2, 'b', 2), (3, 'C', 3)",
            "OK 3",
        ),
        (
            "UPDATE p SET v = v + 10 WHERE k = 'A' COLLATE utf8mb4_bin",
            "OK 0",
        ),
        (
            "UPDATE p SET v = v + 10 WHERE id = 1 AND k = 'A' COLLATE utf8mb4_bin",
            "OK 0",
        ),
        (
            "UPDATE p SET v = v + 10 WHERE k IN ('A' COLLATE utf8mb4_bin, 'b')",
            "OK 1",
        ),
        (
            "DELETE FROM p WHERE k BETWEEN 'c' COLLATE utf8mb4_bin AND 'd'",
            "OK 0",
        ),
        ("SELECT * FROM p ORDER BY id", "1|a|1;2|b|12;3|C|3"),
    ]);
}

#[test]
fn between_a_null_that_is_a_number_compares_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, ch CHAR(5), st SET('a','b','c'), en ENUM('a','b','c'), s VARCHAR(5), d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,NULL,'a','a,b','b','b','2024-01-01'),(2,NULL,'c','a','a','a',NULL),(3,5,'2','b,c','c','3','2023-01-01'),(4,NULL,'b','','a','7','2020-02-02')",
            "OK 4",
        ),
        (
            "SELECT id, ch NOT BETWEEN st AND NULLIF(1, 1), ch NOT BETWEEN st AND i, ch NOT BETWEEN st AND NULL, ch NOT BETWEEN st AND CAST(NULL AS SIGNED) FROM t",
            "1|1|1|1|1;2|1|1|NULL|1;3|1|1|1|1;4|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id, s NOT BETWEEN ch AND NULLIF(1, 1), s NOT BETWEEN ch AND NULL, s BETWEEN NULLIF(1, 1) AND ch FROM t",
            "1|NULL|NULL|NULL;2|NULL|1|NULL;3|NULL|NULL|0;4|NULL|1|0",
        ),
        (
            "SELECT id, s NOT BETWEEN en AND NULLIF(1.5, 1.5), s NOT BETWEEN en AND IF(1, NULL, 1), en NOT BETWEEN s AND COALESCE(NULL, i) FROM t",
            "1|1|1|NULL;2|1|1|NULL;3|NULL|NULL|0;4|NULL|NULL|1",
        ),
        (
            "SELECT id, s NOT BETWEEN en AND NULLIF(i, 5), s NOT BETWEEN en AND (SELECT NULL + 1), en NOT BETWEEN s AND NULLIF(d, d) FROM t",
            "1|1|1|NULL;2|1|1|NULL;3|NULL|NULL|NULL;4|NULL|NULL|NULL",
        ),
        (
            "SELECT id, s NOT BETWEEN en AND CASE WHEN id > 9 THEN 1 END, s NOT BETWEEN en AND (SELECT MAX(x.i) FROM t x WHERE x.id > t.id + 9) FROM t",
            "1|1|1;2|1|1;3|NULL|NULL;4|NULL|NULL",
        ),
        (
            "SELECT id, s NOT BETWEEN en AND IF(1, NULL, NULL), s NOT BETWEEN en AND COALESCE(NULL, NULL), s NOT BETWEEN en AND NULLIF(NULL, 1), s NOT BETWEEN en AND CASE WHEN 1 THEN NULL END FROM t",
            "1|NULL|NULL|NULL|NULL;2|NULL|NULL|NULL|NULL;3|1|1|1|1;4|1|1|1|1",
        ),
        (
            "SELECT id, s NOT BETWEEN en AND NULLIF('a', 'a'), i NOT BETWEEN '3x' AND NULLIF('a', 'a'), d NOT BETWEEN '2023-06-01' AND NULLIF(d, d) FROM t",
            "1|NULL|NULL|NULL;2|NULL|NULL|NULL;3|1|NULL|1;4|1|NULL|1",
        ),
        (
            "SELECT id FROM t WHERE s NOT BETWEEN en AND NULLIF(1, 1) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM t WHERE NOT (s BETWEEN en AND IF(id > 0, NULL, 1)) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.s NOT BETWEEN y.en AND NULLIF(x.id, x.id) ORDER BY x.id, y.id",
            "1|1;1|2;1|3;1|4;2|1;2|2;2|3;2|4",
        ),
    ]);
}

#[test]
fn lag_and_lead_give_the_type_of_the_value_and_the_default() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, i INT, s VARCHAR(5), d DATE, h DATETIME, y YEAR, c DECIMAL(6,2), f DOUBLE, en ENUM('b','a'))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,NULL,'b','2024-01-01','2024-01-01 10:00:00',2001,1.50,1.5,'a'),(2,1,NULL,'a',NULL,NULL,NULL,2,NULL,'b'),(3,2,5,'3','2023-01-01','2023-01-01 00:00:00',1999,NULL,3,NULL),(4,2,NULL,'7','2020-02-02',NULL,2020,-1,0.25,'a')",
            "OK 4",
        ),
        (
            "SELECT id, LAG(c, 1, -9) OVER (ORDER BY id), LEAD(c, 2, 0) OVER (ORDER BY id), LEAD(i, 1, 1.5) OVER (ORDER BY id), LAG(s, 1, 0) OVER (ORDER BY id) FROM t",
            "1|-9.00|NULL|NULL|0;2|1.50|-1.00|5.0|b;3|2.00|0.00|NULL|a;4|NULL|0.00|1.5|3",
        ),
        (
            "SELECT id, LAG(i, 1, 'x') OVER (ORDER BY id), LEAD(y, 1, 0) OVER (ORDER BY id), LEAD(c, 1, 1e0) OVER (ORDER BY id), LAG(a, 1, 2.50) OVER (ORDER BY id) FROM t",
            "1|x|NULL|2|2.50;2|NULL|1999|NULL|1.00;3|NULL|2020|-1|1.00;4|5|0|1|2.00",
        ),
        (
            "SELECT id, LAG(c, 1, -9) OVER (ORDER BY id) + 0, LAG(c, 1, 9.999) OVER (ORDER BY id), CONCAT(LAG(a, 1, 1.5) OVER (ORDER BY id)) FROM t",
            "1|-9.00|9.999|1.5;2|1.50|1.500|1.0;3|2.00|2.000|1.0;4|NULL|NULL|2.0",
        ),
        (
            "SELECT id, LAG(d, 1, h) OVER (ORDER BY id), LAG(h, 1, d) OVER (ORDER BY id), LAG(d, 1, 5) OVER (ORDER BY id), LAG(a, 1, d) OVER (ORDER BY id) FROM t",
            "1|2024-01-01 10:00:00|2024-01-01 00:00:00|5|2024-01-01;2|2024-01-01 00:00:00|2024-01-01 10:00:00|2024-01-01|1;3|NULL|NULL|NULL|1;4|2023-01-01 00:00:00|2023-01-01 00:00:00|2023-01-01|2",
        ),
        (
            "SELECT id, LAG(en, 1, 'z') OVER (ORDER BY id), LAG(en, 1, 5) OVER (ORDER BY id), LAG(a, 1, en) OVER (ORDER BY id), LEAD(f, 1, 2) OVER (ORDER BY id) FROM t",
            "1|z|5|a|NULL;2|a|a|1|3;3|b|b|1|0.25;4|NULL|NULL|2|2",
        ),
        (
            "SELECT id, LAG(a, 1, 0.5) OVER (ORDER BY id) / 3, LAG(a, 1, 1e0) OVER (ORDER BY id) / 3, LAG(a, 1, NULL) OVER (ORDER BY id) / 3 FROM t",
            "1|0.16667|0.3333333333333333|NULL;2|0.33333|0.3333333333333333|0.3333;3|0.33333|0.3333333333333333|0.3333;4|0.66667|0.6666666666666666|0.6667",
        ),
        (
            "SELECT id, x < '10' FROM (SELECT id, LAG(id * 5, 1, 'q') OVER (ORDER BY id) x FROM t) q ORDER BY id",
            "1|0;2|0;3|0;4|0",
        ),
        (
            "SELECT a, LAG(SUM(c), 1, 0) OVER (ORDER BY a), LEAD(AVG(a), 1, 0) OVER (ORDER BY a) FROM t GROUP BY a ORDER BY a",
            "1|0.00|2.0000;2|3.50|0.0000",
        ),
        (
            "SELECT id, LAG(c, 1, 0) OVER w, LAG(c, 1, 0) OVER w - c FROM t WINDOW w AS (PARTITION BY a ORDER BY id) ORDER BY id",
            "1|0.00|-1.50;2|1.50|-0.50;3|0.00|NULL;4|NULL|NULL",
        ),
    ]);
}

#[test]
fn a_time_next_to_a_string_column_is_its_text() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20), k VARCHAR(20), vb VARBINARY(20), e ENUM('x','9:00','10:00:00'), st SET('9:00','10:00:00'), tm TIME, d DATE, i INT, KEY (k))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'10:00:00','10:00:00','10:00:00','10:00:00','10:00:00','10:00:00','2024-01-01',20240101),(2,'9:00','9:00','9:00','9:00','9:00','09:00:00','2024-01-02',5),(3,'5','5','5','x','','00:00:05',NULL,NULL),(4,NULL,NULL,NULL,NULL,NULL,NULL,'1999-01-01',19990101),(5,'','','','x','9:00,10:00:00','-01:00:00','2024-01-01',0)",
            "OK 5",
        ),
        (
            "SELECT id FROM t WHERE s < TIME('10:00:00') ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM t WHERE k < TIME('10:00:00') ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM t WHERE vb < TIME('10:00:00') ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM t WHERE e < TIME('10:00:00') ORDER BY id",
            "",
        ),
        ("SELECT id FROM t WHERE st < TIME('9:00') ORDER BY id", "3"),
        (
            "SELECT id FROM t WHERE s = TIME('9:00') OR vb = TIME('9:00') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE TIME('10:00:00') = s ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE s <> TIME('9:00') ORDER BY id",
            "1;2;3;5",
        ),
        ("SELECT id FROM t WHERE s IN (TIME('9:00')) ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE s IN (TIME('9:00'), TIME('10:00:00')) ORDER BY id",
            "1",
        ),
        (
            "SELECT id, s IN (TIME('9:00'), TIME('10:00:00')), s IN (TIME('9:00'), NULL) FROM t ORDER BY id",
            "1|1|NULL;2|0|NULL;3|0|NULL;4|NULL|NULL;5|0|NULL",
        ),
        (
            "SELECT id, s < TIME('10:00:00'), s = TIME('9:00') FROM t ORDER BY id",
            "1|0|0;2|0|0;3|0|0;4|NULL|NULL;5|1|0",
        ),
        (
            "SELECT COUNT(*), MIN(id) FROM t WHERE s < TIME('10:00:00')",
            "1|5",
        ),
        (
            "SELECT id FROM t WHERE s < (SELECT TIME('10:00:00')) ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM t WHERE s < (SELECT MAX(tm) FROM t) ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM t WHERE tm = (SELECT MIN(s) FROM t WHERE id = 2) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE tm = (SELECT s FROM t WHERE id = 1) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE i = (SELECT MAX(d) FROM t WHERE id < 2) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE i >= (SELECT MIN(d) FROM t) ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM t WHERE d = (SELECT i FROM t WHERE id = 1) ORDER BY id",
            "1;5",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t y WHERE y.s < x.tm) FROM t x ORDER BY id",
            "1|1;2|1;3|1;4|0;5|1",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.s < y.tm AND y.s < TIME('10:00:00') ORDER BY 1, 2",
            "5|5",
        ),
        (
            "UPDATE t SET i = 7 WHERE s < TIME('10:00:00') AND id > 1",
            "OK 1",
        ),
        ("DELETE FROM t WHERE s = TIME('9:00')", "OK 0"),
        (
            "SELECT id, i FROM t ORDER BY id",
            "1|20240101;2|5;3|NULL;4|19990101;5|7",
        ),
    ]);
}

#[test]
fn a_computed_time_next_to_a_string_is_its_text() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, tm TIME, h DATETIME, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'09:00:00','2024-01-01 09:00:00','9:00'),(2,'17:00:00','2024-01-02 17:00:00','17:00:00'),(3,NULL,NULL,NULL),(4,'00:00:05','2024-01-03 00:00:05','5'),(5,'23:59:59','2024-01-04 23:59:59','abc')",
            "OK 5",
        ),
        ("SELECT id FROM t WHERE TIME(h) = '9:00' ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE TIME(h) = '09:00:00' ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) <= '17:00' ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) < '5' ORDER BY id",
            "1;2;4;5",
        ),
        ("SELECT id FROM t WHERE '9:00' <= TIME(h) ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE TIME(h) BETWEEN '09:00' AND '17:00' ORDER BY id",
            "1",
        ),
        (
            "SELECT id, TIME(h) = '9:00', TIME(h) <= '17:00', TIME(h) <=> '17:00', TIME(h) <> '9:00', '9:00' < TIME(h) FROM t ORDER BY id",
            "1|0|1|0|1|0;2|0|0|0|1|0;3|NULL|NULL|0|NULL|NULL;4|0|1|0|1|0;5|0|0|0|1|0",
        ),
        ("SELECT id FROM t WHERE tm = '9:00' ORDER BY id", "1"),
        ("SELECT id FROM t WHERE tm <= '17:00' ORDER BY id", "1;2;4"),
        (
            "SELECT id FROM t WHERE tm < CONCAT('9:0', 1) ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id, tm = '9:00', tm <= '17:00', tm IN ('9:00', '17:00') FROM t ORDER BY id",
            "1|1|1|1;2|0|1|1;3|NULL|NULL|NULL;4|0|1|0;5|0|0|0",
        ),
        (
            "SELECT id FROM t WHERE IFNULL(tm, tm) = '9:00' OR SEC_TO_TIME(TIME_TO_SEC(tm)) = '17:00' ORDER BY id",
            "",
        ),
        ("SELECT id FROM t WHERE TIME(h) IN ('9:00') ORDER BY id", ""),
        (
            "SELECT id FROM t WHERE TIME(h) IN ('9:00', '17:00') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) IN ('9:00', '17:00:00') ORDER BY id",
            "2",
        ),
        (
            "SELECT id, TIME(h) IN ('9:00', '17:00:00'), TIME(h) NOT IN ('9:00', '17:00') FROM t ORDER BY id",
            "1|0|1;2|1|1;3|NULL|NULL;4|0|1;5|0|1",
        ),
        (
            "SELECT TIME('9:00') = '9:00', TIME('9:00') = '09:00:00', TIME'09:00:00' < '9:00', '9:00' IN (TIME('9:00')), '9:00' IN (TIME('9:00'), TIME('10:00'))",
            "0|1|1|0|0",
        ),
        (
            "SELECT id FROM t WHERE CONCAT(s) < (SELECT MAX(tm) FROM t) ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) = (SELECT s FROM t WHERE id = 1) ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) = (SELECT s FROM t WHERE id = 2) ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) = (SELECT tm FROM t WHERE id = 1) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) + 0 = (SELECT tm FROM t WHERE id = 1) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE (id + 90000 - 1) = (SELECT tm FROM t WHERE id = 1) ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM t WHERE COALESCE(s, 'x') >= (SELECT TIME('17:00')) ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE TIME(h) > 90000 AND TIME(h) < TIME('17:00') + INTERVAL 1 HOUR ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t HAVING (SELECT TIME(h)) = '9:00' ORDER BY id",
            "",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON TIME(x.h) = y.s ORDER BY 1, 2",
            "2|2",
        ),
        (
            "UPDATE t SET s = 'ok' WHERE TIME(h) = '9:00' OR TIME(h) = '17:00:00'",
            "OK 1",
        ),
        (
            "SELECT id, s FROM t ORDER BY id",
            "1|9:00;2|ok;3|NULL;4|5;5|abc",
        ),
    ]);
}

#[test]
fn parameters_next_to_a_time_are_times() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, tm TIME, h DATETIME, s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'09:00:00','2024-01-01 09:00:00','9:00'),(2,'17:00:00','2024-01-02 17:00:00','17:00:00'),(3,NULL,NULL,NULL),(4,'00:00:05','2024-01-03 00:00:05','5')",
            "OK 4",
        ),
        ("SET @a = '9:00', @b = '17:00'", "OK 0"),
        (
            "PREPARE p1 FROM 'SELECT id FROM t WHERE TIME(h) BETWEEN ? AND ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE p1 USING @a, @b", "1;2"),
        (
            "PREPARE p2 FROM 'SELECT id FROM t WHERE tm BETWEEN ? AND ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE p2 USING @a, @b", "1;2"),
        (
            "PREPARE p3 FROM 'SELECT id FROM t WHERE TIME(h) >= ? AND TIME(h) <= ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE p3 USING @a, @b", "1;2"),
        (
            "PREPARE p4 FROM 'SELECT id FROM t WHERE TIME(h) IN (?, ?) ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE p4 USING @a, @b", ""),
        (
            "PREPARE p5 FROM 'SELECT ? BETWEEN ? AND ?, id, ? BETWEEN tm AND tm, s BETWEEN ? AND ? FROM t ORDER BY id'",
            "OK 0",
        ),
        (
            "EXECUTE p5 USING @a, @b, @b, @a, @a, @a",
            "0|1|1|1;0|2|0|0;0|3|NULL|NULL;0|4|0|0",
        ),
    ]);
}

#[test]
fn rollup_leaves_out_the_columns_of_a_star() {
    check(&[
        ("CREATE TABLE t (a INT, b INT)", "OK 0"),
        (
            "INSERT INTO t VALUES (1,1),(1,2),(2,1),(2,1),(NULL,3)",
            "OK 5",
        ),
        (
            "SELECT * FROM t GROUP BY a, b WITH ROLLUP",
            "NULL|3;NULL|NULL;1|1;1|2;1|NULL;2|1;2|NULL;NULL|NULL",
        ),
        (
            "SELECT *, COUNT(*) FROM t GROUP BY a, b WITH ROLLUP",
            "NULL|3|1;NULL|NULL|1;1|1|1;1|2|1;1|NULL|2;2|1|2;2|NULL|2;NULL|NULL|5",
        ),
        (
            "SELECT t.*, SUM(a) FROM t GROUP BY a, b WITH ROLLUP",
            "NULL|3|NULL;NULL|NULL|NULL;1|1|1;1|2|1;1|NULL|2;2|1|4;2|NULL|4;NULL|NULL|6",
        ),
        (
            "SELECT *, COUNT(*) FROM t GROUP BY b, a WITH ROLLUP ORDER BY 1, 2, 3",
            "NULL|NULL|5;NULL|1|3;NULL|2|1;NULL|3|1;NULL|3|1;1|1|1;1|2|1;2|1|2",
        ),
        (
            "SELECT q.*, GROUPING(q.a) FROM (SELECT a, b FROM t) q GROUP BY a, b WITH ROLLUP HAVING b IS NULL",
            "NULL|NULL|0;1|NULL|0;2|NULL|0;NULL|NULL|1",
        ),
        (
            "SELECT x.*, y.* FROM (SELECT 1 k) x JOIN t y GROUP BY k, a, b WITH ROLLUP",
            "1|NULL|3;1|NULL|NULL;1|1|1;1|1|2;1|1|NULL;1|2|1;1|2|NULL;1|NULL|NULL;NULL|NULL|NULL",
        ),
        (
            "SELECT * FROM (SELECT * FROM t GROUP BY a, b WITH ROLLUP) q WHERE b IS NULL",
            "NULL|NULL;1|NULL;2|NULL;NULL|NULL",
        ),
        (
            "SELECT DISTINCT * FROM t GROUP BY a, b WITH ROLLUP",
            "NULL|3;NULL|NULL;1|1;1|2;1|NULL;2|1;2|NULL",
        ),
        (
            "SELECT * FROM t GROUP BY a, b WITH ROLLUP LIMIT 2",
            "NULL|3;NULL|NULL",
        ),
        (
            "SELECT * FROM (SELECT 1 a, 2 b) x JOIN (SELECT 1 a, 3 c) y USING (a) GROUP BY a, b, c WITH ROLLUP",
            "1|2|3;1|2|NULL;1|NULL|NULL;NULL|NULL|NULL",
        ),
        (
            "WITH q AS (SELECT a, b FROM t) SELECT *, COUNT(*) FROM q GROUP BY a, b WITH ROLLUP",
            "NULL|3|1;NULL|NULL|1;1|1|1;1|2|1;1|NULL|2;2|1|2;2|NULL|2;NULL|NULL|5",
        ),
        (
            "SELECT a, (SELECT COUNT(*) FROM (SELECT * FROM t GROUP BY a, b WITH ROLLUP) q WHERE q.a <=> t.a) c FROM t ORDER BY 1, 2",
            "NULL|3;1|3;1|3;2|2;2|2",
        ),
        ("SELECT * FROM t WHERE 0 GROUP BY a, b WITH ROLLUP", ""),
        (
            "SELECT *, COUNT(*) FROM t x JOIN t y USING (a) GROUP BY a, x.b, y.b WITH ROLLUP",
            "1|1|1|1;1|1|2|1;1|1|NULL|2;1|2|1|1;1|2|2|1;1|2|NULL|2;1|NULL|NULL|4;2|1|1|4;2|1|NULL|4;2|NULL|NULL|4;NULL|NULL|NULL|8",
        ),
        (
            "SELECT *, COUNT(*) FROM t x LEFT JOIN t y ON x.a = y.a AND y.b = 1 GROUP BY x.a, y.a, x.b, y.b WITH ROLLUP HAVING GROUPING(y.a) = 1",
            "NULL|NULL|NULL|NULL|1;1|NULL|NULL|NULL|2;2|NULL|NULL|NULL|4;NULL|NULL|NULL|NULL|7",
        ),
        (
            "SELECT * FROM t x RIGHT JOIN t y USING (a, b) GROUP BY a, b WITH ROLLUP",
            "NULL|3;NULL|NULL;1|1;1|2;1|NULL;2|1;2|NULL;NULL|NULL",
        ),
        (
            "SELECT * FROM t GROUP BY 1, 2 WITH ROLLUP",
            "NULL|3;NULL|NULL;1|1;1|2;1|NULL;2|1;2|NULL;NULL|NULL",
        ),
    ]);
}

#[test]
fn rollup_orders_enum_and_set_keys_by_label() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, e ENUM('z','a','m','b'), s SET('z','a','b'), x INT)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'a','a',1),(2,'z','z',1),(3,'b','z,a',2),(4,NULL,NULL,2),(5,'m','b',1),(6,'z','z',3)",
            "OK 6",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e ORDER BY e",
            "NULL|1;z|2;a|1;m|1;b|1",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e WITH ROLLUP",
            "NULL|1;z|2;a|1;m|1;b|1;NULL|6",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e WITH ROLLUP ORDER BY e, 2",
            "NULL|1;NULL|6;a|1;b|1;m|1;z|2",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e WITH ROLLUP ORDER BY 1, 2",
            "NULL|1;NULL|6;a|1;b|1;m|1;z|2",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e WITH ROLLUP ORDER BY e DESC, 2",
            "z|2;m|1;b|1;a|1;NULL|1;NULL|6",
        ),
        (
            "SELECT e, COUNT(*) FROM t GROUP BY e WITH ROLLUP ORDER BY GROUPING(e), e",
            "NULL|1;a|1;b|1;m|1;z|2;NULL|6",
        ),
        (
            "SELECT COUNT(*) FROM t GROUP BY e WITH ROLLUP HAVING GROUPING(e) = 0 ORDER BY e",
            "1;1;1;1;2",
        ),
        (
            "SELECT s, COUNT(*) FROM t GROUP BY s WITH ROLLUP ORDER BY s, 2",
            "NULL|1;NULL|6;a|1;b|1;z|2;z,a|1",
        ),
        (
            "SELECT s, COUNT(*) FROM t GROUP BY s WITH ROLLUP",
            "NULL|1;z|2;a|1;z,a|1;b|1;NULL|6",
        ),
        (
            "SELECT x, e, COUNT(*) FROM t GROUP BY x, e WITH ROLLUP ORDER BY x, e, 3",
            "NULL|NULL|6;1|NULL|3;1|a|1;1|m|1;1|z|1;2|NULL|1;2|NULL|2;2|b|1;3|NULL|1;3|z|1",
        ),
        (
            "SELECT e, x, COUNT(*) FROM t GROUP BY e, x WITH ROLLUP ORDER BY 1, 2, 3 LIMIT 5",
            "NULL|NULL|1;NULL|NULL|6;NULL|2|1;a|NULL|1;a|1|1",
        ),
        (
            "SELECT * FROM (SELECT e, COUNT(*) n FROM t GROUP BY e WITH ROLLUP) q ORDER BY e, n",
            "NULL|1;NULL|6;a|1;b|1;m|1;z|2",
        ),
        (
            "SELECT * FROM (SELECT e, COUNT(*) n FROM t GROUP BY e) q ORDER BY e, n",
            "NULL|1;z|2;a|1;m|1;b|1",
        ),
        (
            "SELECT * FROM (SELECT e, s FROM t) q GROUP BY e, s WITH ROLLUP ORDER BY 1, 2",
            "NULL|NULL;NULL|NULL;NULL|NULL;a|NULL;a|a;b|NULL;b|z,a;m|NULL;m|b;z|NULL;z|z",
        ),
        (
            "SELECT MAX(q.e), COUNT(*) FROM (SELECT e FROM t GROUP BY e WITH ROLLUP) q WHERE e > 'b'",
            "z|2",
        ),
    ]);
}

#[test]
fn expressions_over_outer_columns_keep_their_collation() {
    check(&[
        ("SET collation_connection = 'utf8mb4_0900_ai_ci'", "OK 0"),
        (
            "CREATE TABLE t (id INT PRIMARY KEY, c VARCHAR(9) COLLATE utf8mb4_bin, d VARCHAR(9) COLLATE utf8mb4_0900_ai_ci)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'a','a'),(2,'A','A'),(3,'b','B')",
            "OK 3",
        ),
        (
            "CREATE TABLE r (x VARCHAR(9) COLLATE utf8mb4_bin, y INT)",
            "OK 0",
        ),
        ("INSERT INTO r VALUES ('A',1),('b',2)", "OK 2"),
        (
            "SELECT id, (SELECT GREATEST(m.c, 'a') = 'A') x FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE GREATEST(m.c, 'a') = 'A') n FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE CONCAT(m.c, 'a') = 'AA') n FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE UPPER(m.c) = 'a') n FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE COALESCE(m.c, 'a') = 'A') n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE LEFT(m.c, 1) = 'A') n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE IF(s.id, m.c, m.c) = 'A') n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE TRIM(m.c) IN ('A', 'B')) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE TRIM(m.c) BETWEEN 'A' AND 'B') n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE TRIM(m.c) LIKE 'A%') n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE UPPER(m.c) = s.id OR CONCAT(m.c, '') > 'a') n FROM t m ORDER BY id",
            "1|0;2|0;3|3",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE CASE TRIM(m.c) WHEN 'A' THEN 1 END) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE CASE m.c WHEN 'A' THEN 1 END) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE (m.c, 1) IN (SELECT 'A', 1)) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE (TRIM(m.c), 1) = ('A', 1)) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE LOCATE('A', CONCAT(m.c, 'x'))) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE STRCMP(TRIM(m.c), 'A') = 0) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM t s WHERE TRIM(m.c) = ANY (SELECT 'A')) n FROM t m ORDER BY id",
            "1|0;2|3;3|0",
        ),
        (
            "SELECT id, (SELECT NULLIF(TRIM(m.c), 'A')) n FROM t m ORDER BY id",
            "1|a;2|NULL;3|b",
        ),
        (
            "SELECT id, (SELECT TRIM(m.c)) = 'A' n FROM t m ORDER BY id",
            "1|0;2|1;3|0",
        ),
        (
            "SELECT id, (SELECT (SELECT TRIM(m.c)) = 'A') n FROM t m ORDER BY id",
            "1|0;2|1;3|0",
        ),
        (
            "SELECT id, (SELECT (SELECT UPPER(m.c) = 'a')) n FROM t m ORDER BY id",
            "1|0;2|0;3|0",
        ),
        (
            "SELECT id FROM t m WHERE EXISTS (SELECT 1 FROM r WHERE LOWER(m.d) = CONCAT(r.x, '') COLLATE utf8mb4_0900_ai_ci) ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM t m WHERE 'A' IN (SELECT TRIM(m.c) FROM r) ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t m WHERE NOT EXISTS (SELECT 1 FROM r WHERE TRIM(m.c) <> 'A') ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM t m WHERE (SELECT MAX(CONCAT(m.c, r.y)) FROM r) = 'A2' ORDER BY id",
            "2",
        ),
        (
            "SELECT id, (SELECT COLLATION(m.d)) a, (SELECT COLLATION(CONCAT(m.c, 'x'))) b, (SELECT COLLATION(m.c)) c FROM t m ORDER BY id",
            "1|utf8mb4_0900_ai_ci|utf8mb4_bin|utf8mb4_bin;2|utf8mb4_0900_ai_ci|utf8mb4_bin|utf8mb4_bin;3|utf8mb4_0900_ai_ci|utf8mb4_bin|utf8mb4_bin",
        ),
        (
            "SELECT id, (SELECT COUNT(DISTINCT CONCAT(m.c, IF(r.y = 1, 'x', 'X'))) FROM r) n FROM t m ORDER BY id",
            "1|2;2|2;3|2",
        ),
        (
            "SELECT id, dt.n FROM t m, LATERAL (SELECT TRIM(m.c) = 'A' AS n) dt ORDER BY id",
            "1|0;2|1;3|0",
        ),
        (
            "SELECT id, dt.x = 'A' n FROM t m, LATERAL (SELECT TRIM(m.c) AS x) dt ORDER BY id",
            "1|0;2|1;3|0",
        ),
    ]);
}

#[test]
fn keys_and_indexes_follow_the_collation_of_an_outer_column() {
    check(&[
        ("SET collation_connection = 'utf8mb4_0900_ai_ci'", "OK 0"),
        (
            "CREATE TABLE t (id INT PRIMARY KEY, c VARCHAR(9) COLLATE utf8mb4_bin, d VARCHAR(9) COLLATE utf8mb4_0900_ai_ci)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,'a','a'),(2,'A','A'),(3,'b','B')",
            "OK 3",
        ),
        (
            "CREATE TABLE k (id INT PRIMARY KEY, c VARCHAR(9) COLLATE utf8mb4_bin, d VARCHAR(9) COLLATE utf8mb4_0900_ai_ci, KEY kc (c), KEY kd (d))",
            "OK 0",
        ),
        (
            "INSERT INTO k VALUES (1,'a','a'),(2,'A','A'),(3,'b','B'),(4,'B','b'),(5,'x','x'),(6,'y','y'),(7,'z','z'),(8,'w','w')",
            "OK 8",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.d = m.c) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.c = m.d) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.d = TRIM(m.c)) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.c = TRIM(m.d)) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.d IN (TRIM(m.c), 'q')) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.d BETWEEN TRIM(m.c) AND TRIM(m.c)) n FROM t m ORDER BY id",
            "1|1;2|1;3|1",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE k.d <= TRIM(m.c)) n FROM t m ORDER BY id",
            "1|3;2|1;3|4",
        ),
        (
            "SELECT id, (SELECT MIN(k.id) FROM k JOIN k j ON k.d = TRIM(m.c) AND j.d = k.d) n FROM t m ORDER BY id",
            "1|1;2|2;3|4",
        ),
        (
            "SELECT id FROM t m WHERE EXISTS (SELECT 1 FROM k WHERE k.d = TRIM(m.c) AND k.c <> m.c) ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM t m WHERE 2 = (SELECT COUNT(*) FROM k WHERE k.d = TRIM(m.c)) ORDER BY id",
            "",
        ),
        (
            "SELECT id, (SELECT GROUP_CONCAT(DISTINCT CONCAT(TRIM(m.c), k.d) ORDER BY CONCAT(TRIM(m.c), k.d)) FROM k WHERE k.id < 4) n FROM t m ORDER BY id",
            "1|aA,aB,aa;2|AA,AB,Aa;3|bA,bB,ba",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM (SELECT CONCAT(m.c, k.d) x FROM k GROUP BY CONCAT(m.c, k.d)) q) n FROM t m ORDER BY id",
            "1|8;2|8;3|8",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM (SELECT CONCAT(m.c, k.d) x FROM k GROUP BY x) q) n FROM t m ORDER BY id",
            "1|8;2|8;3|8",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM (SELECT DISTINCT CONCAT(m.c, k.d) x FROM k) q) n FROM t m ORDER BY id",
            "1|8;2|8;3|8",
        ),
        (
            "SELECT id, (SELECT CONCAT(m.c, k.d) x FROM k WHERE k.id < 5 ORDER BY x DESC, k.id LIMIT 1) n FROM t m ORDER BY id",
            "1|ab;2|Ab;3|bb",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM k WHERE TRIM(m.c) = k.d COLLATE utf8mb4_0900_ai_ci) n FROM t m ORDER BY id",
            "1|2;2|2;3|2",
        ),
        (
            "SELECT id, (SELECT COUNT(*) FROM (SELECT TRIM(m.c) x UNION SELECT 'A') q) n FROM t m ORDER BY id",
            "1|2;2|1;3|2",
        ),
        (
            "SELECT id, (SELECT MAX(q.x) FROM (SELECT MAX(CONCAT(m.c, k.d)) OVER () x FROM k WHERE k.id < 3) q) n FROM t m ORDER BY id",
            "1|aa;2|Aa;3|ba",
        ),
        (
            "SELECT id, (SELECT k.id FROM k WHERE k.id < 5 AND k.c <> m.id ORDER BY CONCAT(TRIM(m.c), k.d) DESC, k.id LIMIT 1) n FROM t m ORDER BY id",
            "1|4;2|4;3|4",
        ),
        (
            "SELECT id, (SELECT k.id FROM k WHERE k.id < 5 ORDER BY CONCAT(TRIM(m.c), k.d), k.id DESC LIMIT 1) n FROM t m ORDER BY id",
            "1|2;2|2;3|2",
        ),
        (
            "SELECT id, (SELECT k.id FROM k WHERE k.id <> m.id AND k.id < 5 ORDER BY CONCAT(m.c, k.d), k.id DESC LIMIT 1) n FROM t m ORDER BY id",
            "1|2;2|3;3|2",
        ),
        (
            "SELECT id, (SELECT SUM(q.r * q.i) FROM (SELECT k.id i, RANK() OVER (ORDER BY CONCAT(m.c, k.d)) r FROM k WHERE k.id < 5) q) n FROM t m ORDER BY id",
            "1|27;2|27;3|27",
        ),
        (
            "SELECT id, (SELECT SUM(q.r * q.i) FROM (SELECT k.id i, COUNT(*) OVER (PARTITION BY CONCAT(m.c, k.d)) r FROM k WHERE k.id < 5) q) n FROM t m ORDER BY id",
            "1|10;2|10;3|10",
        ),
    ]);
}
