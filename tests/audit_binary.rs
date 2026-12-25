//! Binary strings and BIT columns next to other values, long numbers in time functions, and the
//! changes of JSON values before the first element. All expected results come from MySQL 8.4.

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
fn bit_columns_next_to_other_values_give_bytes() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, u INT UNSIGNED, c DECIMAL(8,2), f DOUBLE, s VARCHAR(20), d DATE, y YEAR, en ENUM('z','5','b'), st SET('5','a','b'), vb VARBINARY(20), bt BIT(12), b8 BIT(8))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 5, 5, 5.00, 5.5, '5', '2024-01-01', 2005, '5', '5', '5', 5, 65), (2, 20240101, 20240101, 1.50, 1.5, '2024-01-01', '2024-01-01', 2024, 'z', 'a', '2024-01-01', 2024, 66), (3, 0, 0, 0.50, 0, 'b', '1999-12-31', 1999, 'b', 'b', 'b', 0, 0), (4, 123000, 4294967295, 0.00, -2.5, '12:30:00', '2024-02-29', 2000, 'z', '', '', 1, 127), (5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
            "OK 5",
        ),
        (
            "SELECT id, LENGTH(IF(id<3,bt,i)), LENGTH(COALESCE(bt,i)), LENGTH(COALESCE(bt)), LENGTH(IF(id<3,bt,u)), LENGTH(IF(id<3,bt,s)), LENGTH(IF(id<3,bt,b8)), CHARSET(IF(id<3,bt,s)), CHARSET(COALESCE(bt,s)), CHARSET(COALESCE(bt)), CHARSET(IF(id<3,bt,i)), CHARSET(COALESCE(bt,i)), COLLATION(COALESCE(bt,d)), CHARSET(COALESCE(bt,en)) FROM t",
            "1|2|1|1|2|2|2|binary|binary|binary|binary|binary|binary|binary;2|2|4|4|2|2|2|binary|binary|binary|binary|binary|binary|binary;3|1|1|1|1|1|1|binary|binary|binary|binary|binary|binary|binary;4|6|1|1|10|8|1|binary|binary|binary|binary|binary|binary|binary;5|NULL|NULL|NULL|NULL|NULL|NULL|binary|binary|binary|binary|binary|binary|binary",
        ),
        (
            "SELECT id, COALESCE(b8,s) = s, COALESCE(b8,s) = 65, COALESCE(b8,s) = 'A', COALESCE(b8,s) = 'a', IF(id<3,b8,s) = 'a', IF(id<3,b8,s) = 65, IF(id<3,b8,i) = 65, IF(id<3,b8,i) = 'A', COALESCE(b8,i) = 'A', b8 = 'A', b8 = 65, CONCAT(b8) = 'a', IF(id<3,b8,i) < s FROM t",
            "1|0|0|1|0|0|1|1|0|0|0|1|0|0;2|0|0|0|0|0|0|0|0|0|0|0|0|1;3|0|0|0|0|0|0|0|1|1|1|0|0|0;4|0|0|0|0|0|0|0|0|0|0|0|0|0;5|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id, UPPER(COALESCE(b8,'x')), COALESCE(b8, 'x') LIKE 'a', b8 LIKE 'a', IF(1,b8,'x') LIKE 'a%', COALESCE(b8,s) + 0, IF(id<3,b8,s) + 0, b8 + 0, COALESCE(b8,i) + 0, COALESCE(b8, NULL) + 0, CAST(b8 AS CHAR), CAST(COALESCE(b8,s) AS CHAR), CAST(b8 AS BINARY), CAST(b8 AS SIGNED), CAST(COALESCE(b8,s) AS SIGNED) FROM t",
            "1|x41|0|0|0|0|65|65|65|65|A|A|x41|65|0;2|x42|0|0|0|0|66|66|66|66|B|B|x42|66|0;3|x00|0|0|0|0|0|0|0|0|\u{0}|\u{0}|x00|0|0;4|x7f|0|0|0|0|12|127|127|127|\u{7f}|\u{7f}|x7f|127|0;5|x78|0|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT b8 x FROM t UNION SELECT s FROM t ORDER BY HEX(x)",
            "NULL;x30;x313237;x31323a33303a3030;x323032342d30312d3031;x35;x3635;x3636;x62",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT s FROM t) q ORDER BY 1",
            "NULL|binary;30|binary;313237|binary;31323A33303A3030|binary;323032342D30312D3031|binary;35|binary;3635|binary;3636|binary;62|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT i FROM t) q ORDER BY 1",
            "NULL|binary;0|binary;134D6E5|binary;1E078|binary;41|binary;42|binary;5|binary;7F|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT bt FROM t) q ORDER BY 1",
            "NULL|binary;0|binary;1|binary;41|binary;42|binary;5|binary;7E8|binary;7F|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT c FROM t) q ORDER BY 1",
            "NULL|binary;0|binary;1|binary;2|binary;41|binary;42|binary;5|binary;7F|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT d FROM t) q ORDER BY 1",
            "NULL|binary;30|binary;313237|binary;313939392D31322D3331|binary;323032342D30312D3031|binary;323032342D30322D3239|binary;3635|binary;3636|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT en FROM t) q ORDER BY 1",
            "NULL|binary;30|binary;313237|binary;35|binary;3635|binary;3636|binary;62|binary;7A|binary",
        ),
        (
            "SELECT HEX(x), CHARSET(x) FROM (SELECT b8 x FROM t UNION SELECT y FROM t) q ORDER BY 1",
            "NULL|binary;0|binary;41|binary;42|binary;7CF|binary;7D0|binary;7D5|binary;7E8|binary;7F|binary",
        ),
        (
            "CREATE TABLE c1 AS SELECT COALESCE(b8,s) a, IF(id<3,bt,s) b, COALESCE(b8,i) c, IF(id<3,b8,i) d, IFNULL(b8,'zz') e, COALESCE(b8,bt) f, GREATEST(b8,s) g FROM t",
            "OK 5",
        ),
        (
            "SELECT HEX(a), HEX(b), HEX(c), HEX(d), HEX(e), HEX(f), HEX(g) FROM c1",
            "41|0005|41|41|41|41|41;42|07E8|42|42|42|42|42;00|62|0|0|00|0|62;7F|31323A33303A3030|7F|1E078|7F|7F|7F;NULL|NULL|NULL|NULL|7A7A|NULL|NULL",
        ),
    ]);
}

#[test]
fn bit_columns_in_functions_and_comparisons() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, b8 BIT(8), bt BIT(12), b1 BIT(1), b64 BIT(64), s VARCHAR(20), vb VARBINARY(20), i INT, d DATE, en ENUM('A','b'))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 65, 2024, 1, 18446744073709551615, 'A', 'A', 65, '2024-01-01', 'A'), (2, 98, 0, 0, 0, 'b', 'b', 98, '1999-12-31', 'b'), (3, 200, 255, 1, 255, NULL, NULL, NULL, NULL, NULL), (4, NULL, NULL, NULL, NULL, 'x', 'x', 5, '2024-01-02', 'A')",
            "OK 4",
        ),
        (
            "SELECT id, HEX(CONCAT(b8, bt)), HEX(CONCAT_WS(',', b8, s, bt)), HEX(UPPER(b8)), HEX(LOWER(b8)), HEX(REVERSE(bt)), HEX(LEFT(bt, 1)), HEX(SUBSTRING(bt, 2)), HEX(TRIM(b8)), HEX(LPAD(b8, 3, '-')), HEX(RPAD(b8, 3, bt)), HEX(REPLACE(s, 'A', b8)), HEX(REPLACE(b8, 'A', 'z')), HEX(REPEAT(b8, 2)), HEX(INSERT(bt, 1, 1, 'z')) FROM t",
            "1|4107E8|412C412C07E8|41|41|E807|07|E8|41|2D2D41|4107E8|41|7A|4141|7AE8;2|620000|622C622C0000|62|62|0000|00|00|62|2D2D62|620000|62|62|6262|7A00;3|C800FF|C82C00FF|C8|C8|FF00|00|FF|C8|2D2DC8|C800FF|NULL|C8|C8C8|7AFF;4|NULL|78|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id, LENGTH(b8), LENGTH(bt), LENGTH(b64), CHAR_LENGTH(b64), BIT_LENGTH(bt), LENGTH(CONCAT(b64)), ASCII(b8), ORD(bt), HEX(b8), HEX(bt), MD5(b8), SHA1(bt), CRC32(b8), TO_BASE64(b8), TO_BASE64(CONCAT(b8)), QUOTE(b8) = CONCAT('''', b8, ''''), INSTR(b8, 'A'), INSTR(b8, 'a'), LOCATE('A', b8), POSITION('B' IN b8), FIND_IN_SET(b8, 'A,b'), FIELD(b8, 'A', 'b'), FIELD(b8, 65, 98), ELT(b1, 'x') FROM t",
            "E3854",
        ),
        (
            "SELECT id, b8 = 'A', b8 = '65', b8 = 65, b8 = s, b8 = vb, b8 = i, b8 = bt, b8 = d, b8 = en, b8 IN ('A', 'b'), b8 IN (65, 98), b8 IN ('65', 98), b8 BETWEEN 'A' AND 'z', b8 BETWEEN 60 AND 99, b8 <=> s, b8 > s, s < b8, b8 = 0x41, b8 = b'1000001' FROM t",
            "1|0|1|1|0|0|1|0|0|0|0|1|1|0|1|0|1|1|1|1;2|0|0|0|0|0|1|0|0|0|0|1|1|0|1|0|1|1|0|0;3|0|0|0|NULL|NULL|NULL|0|NULL|NULL|0|0|0|0|0|0|NULL|NULL|0|0;4|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|0|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id, STRCMP(b8, 'A'), STRCMP(b8, 'a'), STRCMP(b8, 65), NULLIF(b8, 65), NULLIF(b8, 'A'), NULLIF(b8, s), NULLIF(s, b8), ISNULL(b8), CASE b8 WHEN 65 THEN 'n' WHEN 'b' THEN 's' END FROM t",
            "1|0|-1|1|NULL|x41|x41|A|0|n;2|1|1|1|x62|x62|x62|b|0|NULL;3|1|1|1|xc8|xc8|xc8|NULL|0|NULL;4|NULL|NULL|NULL|NULL|NULL|NULL|x|1|NULL",
        ),
        (
            "SELECT id, b8 + 0, -b8, ~b8, b8 & 15, b8 | bt, b8 ^ 1, b8 << 1, b8 & 'x', b8 DIV 2, b8 MOD 7, b8 * 1.5, b8 / 2, SQRT(b8), ABS(b8), ROUND(b8), FLOOR(b8), b8 AND 1, NOT b8, IF(b8, 1, 0), BIT_COUNT(b8), CONV(b8, 10, 2), BIN(b8), OCT(b8), CHAR(b8), b8 IS TRUE FROM t",
            "1|65|-65|18446744073709551550|1|2025|64|130|0|32|2|97.5|32.5000|8.06225774829855|65|65|65|1|0|1|2|1000001|1000001|101|x41|1;2|98|-98|18446744073709551517|2|98|99|196|0|49|0|147.0|49.0000|9.899494936611665|98|98|98|1|0|1|3|1100010|1100010|142|x62|1;3|200|-200|18446744073709551415|8|255|201|400|0|100|4|300.0|100.0000|14.142135623730951|200|200|200|1|0|1|3|11001000|11001000|310|xc8|1;4|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|0|NULL|NULL|NULL|NULL|x|0",
        ),
        (
            "SELECT HEX(MIN(b8)), HEX(MAX(b8)), SUM(b8), AVG(b8), COUNT(DISTINCT b8), HEX(GROUP_CONCAT(b8 ORDER BY id)), HEX(GROUP_CONCAT(bt ORDER BY id SEPARATOR '')), CHARSET(GROUP_CONCAT(b8)), BIT_AND(b8), BIT_OR(b8), BIT_XOR(b8), CHARSET(MAX(b8)), MAX(b8) = 'A', CONCAT(MIN(b8)) = 'a' FROM t",
            "41|C8|363|121.0000|3|36352C39382C323030|3230323430323535|binary|64|235|235|binary|0|0",
        ),
        (
            "SELECT id, HEX(IF(id < 3, b8, en)), HEX(CASE WHEN id < 3 THEN b8 ELSE d END), HEX(COALESCE(bt, vb)), HEX(COALESCE(vb, bt)), HEX(IFNULL(d, b8)), HEX(COALESCE(bt, i, s)), HEX(COALESCE(i, bt, s)), HEX(NULLIF(bt, 5)), HEX(IF(1, bt, 'x')), HEX(LEAST(bt, 'x')), HEX(GREATEST(bt, s, i)) FROM t",
            "1|41|41|07E8|41|323032342D30312D3031|07E8|3635|7E8|07E8|07E8|41;2|62|62|0000|62|313939392D31322D3331|0000|3938|0|0000|0000|62;3|NULL|NULL|00FF|00FF|C8|00FF|00FF|FF|00FF|00FF|NULL;4|41|323032342D30312D3032|78|78|323032342D30312D3032|35|35|NULL|NULL|NULL|NULL",
        ),
        (
            "SELECT id, COALESCE(bt, vb) + 0, IF(1, b8, 'x') + 0, IF(1, b8, 'x') = 'a', IF(1, b8, 'x') = 'A', IF(1, b8, 'x') < 'B', IF(1, b8, b8) = 'A', IF(1, b8, b8) = 65, COALESCE(b8, b8) = 'A', COALESCE(b8, b8) = 65, COALESCE(b8, b8) + 1, IFNULL(b8, 0) = 'A' FROM t",
            "1|0|65|0|1|1|0|1|0|1|66|0;2|0|98|0|0|0|0|0|0|0|99|0;3|0|200|0|0|0|0|0|0|0|201|0;4|0|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|1",
        ),
        (
            "SELECT CAST(bt AS CHAR) = CONCAT(bt), HEX(CAST(bt AS BINARY)), HEX(CAST(b8 AS CHAR(1))), CAST(bt AS UNSIGNED), CAST(bt AS DECIMAL(10,2)), CAST(b8 AS DOUBLE), HEX(CONVERT(b8, CHAR)), HEX(BINARY bt), CAST(b1 AS SIGNED) FROM t WHERE id < 3",
            "NULL|07E8|41|2024|2024.00|65|41|07E8|1;1|0000|62|0|0.00|98|62|0000|0",
        ),
        (
            "SELECT id, CONCAT('n', b1) = 'n1', CONCAT('n', b1 + 0), b1 = '1', b1 = 1, b1 = TRUE, IF(b1, 'y', 'n') FROM t",
            "1|0|n1|1|1|1|y;2|0|n0|0|0|0|n;3|0|n1|1|1|1|y;4|NULL|NULL|NULL|NULL|NULL|n",
        ),
        ("SELECT * FROM t WHERE CONCAT(b8) = 'a'", ""),
        (
            "SELECT id FROM t WHERE CONCAT(b8, s) = 'aa' OR UPPER(b8) = 'a' OR IFNULL(b8, 'x') = 'X' ORDER BY id",
            "",
        ),
        ("SELECT id FROM t ORDER BY CONCAT(b8), id", "4;1;2;3"),
        ("SELECT id FROM t ORDER BY IFNULL(b8, 'a'), id", "1;4;2;3"),
        (
            "SELECT HEX(CONCAT(b8)) h, COUNT(*) FROM t GROUP BY CONCAT(b8) ORDER BY 1",
            "NULL|1;41|1;62|1;C8|1",
        ),
        (
            "SELECT DISTINCT HEX(COALESCE(b8, s)) FROM t ORDER BY 1",
            "41;62;78;C8",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.b8 = y.s ORDER BY 1, 2",
            "",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON CONCAT(x.b8) = y.s ORDER BY 1, 2",
            "1|1;2|2",
        ),
        (
            "SELECT x.id, y.id FROM t x JOIN t y ON x.b8 = y.i ORDER BY 1, 2",
            "1|1;2|2",
        ),
        (
            "CREATE TABLE c1 AS SELECT CONCAT(b8, bt) a, CONCAT(b8, s) b, UPPER(b8) c, GROUP_CONCAT(b8) d, COALESCE(b8, vb) e, COALESCE(vb, s) f, IF(1, b64, 'x') g, IFNULL(b8, d) h, COALESCE(bt, en) i, LEFT(b8, 1) j, REPEAT(b8, 3) k, IF(1, b8, b64) l, COALESCE(b8, NULL) m, IF(1, b8, NULL) n, IFNULL(s, vb) o FROM t GROUP BY id",
            "OK 4",
        ),
        (
            "SELECT HEX(a), HEX(b), HEX(c), HEX(d), HEX(e), HEX(f), HEX(g), HEX(h), HEX(i), HEX(j), HEX(k), HEX(l), HEX(m), HEX(n), HEX(o) FROM c1",
            "4107E8|4141|41|41|41|41|FFFFFFFFFFFFFFFF|41|07E8|41|414141|41|41|41|41;620000|6262|62|62|62|62|0000000000000000|62|0000|62|626262|62|62|62|62;C800FF|NULL|C8|C8|C8|NULL|00000000000000FF|C8|00FF|C8|C8C8C8|C8|C8|C8|NULL;NULL|NULL|NULL|NULL|78|78|NULL|323032342D30312D3032|41|NULL|NULL|NULL|NULL|NULL|78",
        ),
        (
            "CREATE TABLE c2 AS SELECT b8 a, bt b FROM t UNION SELECT s, i FROM t UNION SELECT d, vb FROM t",
            "OK 10",
        ),
        (
            "SHOW CREATE TABLE c2",
            "c2|CREATE TABLE `c2` (
  `a` varbinary(80) DEFAULT NULL,
  `b` varbinary(20) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        ),
        (
            "SELECT HEX(a), HEX(b) FROM c2 ORDER BY 1, 2",
            "NULL|NULL;313939392D31322D3331|62;323030|323535;323032342D30312D3031|41;323032342D30312D3032|78;3635|32303234;3938|30;41|3635;62|3938;78|35",
        ),
        (
            "CREATE TABLE g (id INT PRIMARY KEY, b BIT(12), c VARBINARY(20) AS (CONCAT(b, 'z')) STORED, e VARCHAR(20) AS (HEX(CONCAT(b))) VIRTUAL, UNIQUE KEY (c))",
            "OK 0",
        ),
        (
            "INSERT INTO g (id, b) VALUES (1, 2024), (2, 2025), (3, 255), (4, 254)",
            "OK 4",
        ),
        (
            "SELECT id, HEX(c), e FROM g ORDER BY id",
            "1|07E87A|07E8;2|07E97A|07E9;3|00FF7A|00FF;4|00FE7A|00FE",
        ),
        (
            "SELECT id FROM g WHERE c = CONCAT(b'11111100', 'z') OR c = CONCAT(b, 'z') ORDER BY id",
            "1;2;3;4",
        ),
        (
            "INSERT INTO t (id, s) SELECT 10, b8 FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO t (id, vb) SELECT 11, bt FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO t (id, vb) SELECT 12, CONCAT(bt) FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO t (id, i) SELECT 13, bt FROM t WHERE id = 1",
            "OK 1",
        ),
        ("UPDATE t SET vb = b8 WHERE id = 3", "OK 1"),
        (
            "SELECT id, HEX(s), HEX(vb), i FROM t WHERE id > 2 ORDER BY id",
            "3|NULL|323030|NULL;4|78|78|5;10|3635|NULL|NULL;11|NULL|32303234|NULL;12|NULL|07E8|NULL;13|NULL|NULL|2024",
        ),
    ]);
}

#[test]
fn stored_bit_values() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, b8 BIT(8), bt BIT(12))",
            "OK 0",
        ),
        ("INSERT INTO t VALUES (1, 65, 2024), (2, 200, 5)", "OK 2"),
        (
            "CREATE TABLE r (id INT AUTO_INCREMENT PRIMARY KEY, s VARCHAR(20) CHARACTER SET utf8mb4, vb VARBINARY(20), bl BLOB, tx TEXT, c CHAR(9), b BINARY(3), i INT, f DOUBLE, de DECIMAL(8,2), bi BIT(16), d VARCHAR(9), en ENUM('A','b'))",
            "OK 0",
        ),
        (
            "INSERT INTO r (s, vb, bl, tx, c, b) SELECT b8, b8, b8, b8, b8, b8 FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, bl, b) SELECT b8, b8, b8 FROM t WHERE id = 2",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, bl, i, f, de, bi) SELECT bt, bt, bt, bt, bt, bt FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (s, vb, bl, tx, c) SELECT IF(1, b8, NULL), IF(1, b8, NULL), IF(1, b8, NULL), IF(1, b8, NULL), IF(1, b8, NULL) FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, i, bi) SELECT IF(1, bt, NULL), IF(1, bt, NULL), IF(1, bt, NULL) FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, i, bi) SELECT IF(1, bt, 7), IF(1, bt, 7), IF(1, bt, 7) FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, bi) SELECT IF(1, bt, 'x'), IF(1, bt, 'x') FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, s) SELECT MAX(b8), MIN(b8) FROM t",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, s) SELECT ANY_VALUE(b8), NULLIF(b8, 5) FROM t WHERE id = 1 GROUP BY id",
            "OK 1",
        ),
        (
            "INSERT INTO r (vb, s) SELECT COALESCE(b8), (SELECT b8 FROM t WHERE id = 1) FROM t WHERE id = 1",
            "OK 1",
        ),
        (
            "INSERT INTO r (s, vb, i, bi, c, f) VALUES (b'1000001', b'1000001', b'1000001', b'1000001', b'1000001', b'1000001')",
            "OK 1",
        ),
        (
            "INSERT INTO r (s, vb, i, bi) VALUES (0x41, 0x41, 0x41, 0x41)",
            "OK 1",
        ),
        (
            "INSERT INTO r (s, vb) VALUES ((SELECT b8 FROM t WHERE id = 1), (SELECT b8 FROM t WHERE id = 1))",
            "OK 1",
        ),
        ("INSERT INTO r (en) SELECT b8 FROM t WHERE id = 1", "E1265"),
        ("INSERT INTO r (en) VALUES (b'1')", "E1265"),
        ("INSERT INTO r (en) VALUES (b'1000001')", "OK 1"),
        (
            "UPDATE r, t SET r.s = t.b8, r.vb = t.bt, r.d = t.bt WHERE r.id = 1 AND t.id = 1",
            "OK 1",
        ),
        (
            "CREATE TABLE u (id INT PRIMARY KEY, b BIT(16), s VARCHAR(20), vb VARBINARY(20), i INT)",
            "OK 0",
        ),
        ("INSERT INTO u (id, b) VALUES (1, 16706), (2, 200)", "OK 2"),
        ("UPDATE u SET s = b, vb = b, i = b WHERE id = 1", "OK 1"),
        (
            "UPDATE u SET vb = CONCAT(b), i = b + 1 WHERE id = 2",
            "OK 1",
        ),
        (
            "SELECT id, HEX(s), HEX(vb), i FROM u ORDER BY id",
            "1|3136373036|3136373036|16706;2|NULL|00C8|201",
        ),
        ("UPDATE u SET b = 'AB' WHERE id = 2", "OK 1"),
        ("UPDATE u SET b = vb WHERE id = 1", "E1406"),
        ("SELECT id, HEX(b) FROM u ORDER BY id", "1|4142;2|4142"),
        ("INSERT INTO u (id, b) VALUES (3, '16706')", "E1406"),
        ("INSERT INTO u (id, b) VALUES (4, '1')", "OK 1"),
        (
            "INSERT INTO u (id, b) VALUES (5, 1.5), (6, TRUE), (7, 1e2)",
            "OK 3",
        ),
        (
            "SELECT id, HEX(b) FROM u ORDER BY id",
            "1|4142;2|4142;4|31;5|2;6|1;7|64",
        ),
        (
            "SELECT id, HEX(b'1000001'), b'1000001', b'1000001' + 0, CONCAT(b'1000001', 'x'), HEX(CONCAT(b'100000011')), LENGTH(b'100000011'), b'1000001' = 'a', b'1000001' = 'A', b'1000001' = 65, CHARSET(b'1'), COERCIBILITY(b'1'), HEX(IF(1, b'1000001', NULL)), HEX(COALESCE(b'1000001', 'x')), HEX(COALESCE(b'1000001', 5)), JSON_ARRAY(b'1000001') FROM u WHERE id = 1",
            r#"1|41|x41|65|x4178|0103|2|0|1|1|binary|4|41|41|41|["base64:type15:QQ=="]"#,
        ),
    ]);
}

#[test]
fn binary_strings_in_aggregates_casts_and_defaults() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, g INT, b8 BIT(8), vb VARBINARY(10), s VARCHAR(10))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 65, 0x41, 'A'), (2, 1, 97, 0xC8FF, 'a'), (3, 2, 200, 0x61, 'ä'), (4, 2, 65, 0x41, 'A'), (5, 2, 97, 0x61, NULL)",
            "OK 5",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(b8)), HEX(GROUP_CONCAT(vb)), HEX(GROUP_CONCAT(s)), HEX(GROUP_CONCAT(id, b8)), HEX(GROUP_CONCAT(s, vb)) FROM t",
            "412C612CC82C412C61|412CC8FF2C612C412C61|412C612CC3A42C41|31412C32612C33C82C34412C3561|41412C61C8FF2CC3A4612C4141",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(b8 ORDER BY id)) a, HEX(GROUP_CONCAT(vb ORDER BY id DESC)) b, HEX(GROUP_CONCAT(IF(1, b8, NULL) ORDER BY id)) c, HEX(GROUP_CONCAT(b8, s ORDER BY id)) d, HEX(GROUP_CONCAT(CONCAT(b8) ORDER BY id)) e, HEX(GROUP_CONCAT(COALESCE(b8, 'x') ORDER BY id)) f FROM t",
            "36352C39372C3230302C36352C3937|612C412C612CC8FF2C41|36352C39372C3230302C36352C3937|3635412C3937612C323030C3A42C363541|412C612CC82C412C61|412C612CC82C412C61",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(DISTINCT b8)) a, HEX(GROUP_CONCAT(DISTINCT vb)) b, HEX(GROUP_CONCAT(DISTINCT vb ORDER BY vb)) c, HEX(GROUP_CONCAT(DISTINCT b8 ORDER BY b8 DESC)) d, HEX(GROUP_CONCAT(DISTINCT CONCAT(b8, '') ORDER BY 1)) e FROM t",
            "36352C39372C323030|412C612CC8FF|412C612CC8FF|3230302C39372C3635|412C612CC8",
        ),
        (
            "SELECT g, HEX(GROUP_CONCAT(vb ORDER BY id SEPARATOR '-')), HEX(GROUP_CONCAT(b8 SEPARATOR '')), CHARSET(GROUP_CONCAT(vb)), CHARSET(GROUP_CONCAT(s)), CHARSET(GROUP_CONCAT(id)), CHARSET(GROUP_CONCAT(b8, s)) FROM t GROUP BY g ORDER BY g",
            "1|412DC8FF|4161|binary|utf8mb4|utf8mb4|binary;2|612D412D61|C84161|binary|utf8mb4|utf8mb4|binary",
        ),
        (
            "SELECT GROUP_CONCAT(vb) = 'A', GROUP_CONCAT(vb), UPPER(GROUP_CONCAT(vb)) FROM t WHERE id IN (3, 5)",
            "0|x612c61|x612c61",
        ),
        (
            "SELECT GROUP_CONCAT(vb) = 'A,A', GROUP_CONCAT(s) = 'A,A' FROM t WHERE id IN (3, 5) OR id = 5",
            "0|0",
        ),
        ("SET group_concat_max_len = 5", "OK 0"),
        (
            "SELECT HEX(GROUP_CONCAT(vb ORDER BY id)), HEX(GROUP_CONCAT(s ORDER BY id DESC)), LENGTH(GROUP_CONCAT(vb, s)) FROM t",
            "412CC8FF2C|412CC3A42C|5",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(vb, 'ää')), HEX(GROUP_CONCAT(s, 'ää')) FROM t WHERE id = 1",
            "41C3A4C3A4|41C3A4C3A4",
        ),
        ("SET group_concat_max_len = 1024", "OK 0"),
        (
            "SELECT id, HEX(GROUP_CONCAT(vb) OVER (ORDER BY id)) FROM t",
            "E1235",
        ),
        (
            "SELECT g, HEX(GROUP_CONCAT(DISTINCT vb, b8 ORDER BY vb, b8)) FROM t GROUP BY g WITH ROLLUP",
            "1|4136352CC8FF3937;2|4136352C6139372C61323030;NULL|4136352C6139372C613230302CC8FF3937",
        ),
        (
            "SELECT HEX(b8), HEX(MAX(b8) OVER ()), HEX(CAST(b8 AS CHAR)), HEX(CAST(vb AS CHAR)), CAST(vb AS CHAR(1)), HEX(CONVERT(vb USING utf8mb4)), HEX(CAST(b8 AS CHAR CHARACTER SET binary)), HEX(CONVERT(b8 USING utf8mb4)) FROM t",
            "41|C8|41|41|A|41|41|41;61|C8|61|NULL|NULL|NULL|61|61;C8|C8|NULL|61|a|61|C8|NULL;41|C8|41|41|A|41|41|41;61|C8|61|61|a|61|61|61",
        ),
        (
            "SELECT HEX(LEFT(vb, 1)), HEX(RIGHT(vb, 1)), HEX(SUBSTRING(vb, 2)), HEX(SUBSTRING(vb, -1, 1)), HEX(TRIM(vb)), HEX(SUBSTRING_INDEX(vb, 'x', 1)), HEX(TRIM(LEADING 0xC8 FROM vb)), HEX(REVERSE(vb)), HEX(LPAD(vb, 4, 0xFF)), HEX(REPLACE(vb, 0xFF, 'z')), HEX(INSERT(vb, 1, 1, 'z')), HEX(REPEAT(vb, 2)), HEX(UPPER(vb)), HEX(CONCAT(vb, 'a')), HEX(CONCAT_WS(0xFF, vb, 'a')), HEX(CONCAT(UPPER(CONCAT(vb, 'a')))) FROM t WHERE id < 4",
            "41|41||41|41|41|41|41|FFFFFF41|41|7A|4141|41|4161|41FF61|4161;C8|FF|FF|FF|C8FF|C8FF|FF|FFC8|FFFFC8FF|C87A|7AFF|C8FFC8FF|C8FF|C8FF61|C8FFFF61|C8FF61;61|61||61|61|61|61|61|FFFFFF61|61|7A|6161|61|6161|61FF61|6161",
        ),
        ("SELECT COUNT(*) FROM t WHERE vb LIKE 'a'", "2"),
        ("SELECT id FROM t WHERE vb LIKE CONCAT(0xC8, '%')", "2"),
        (
            "SELECT id FROM t WHERE vb = 0xC8FF OR INSTR(vb, 0xFF) = 2",
            "2",
        ),
        ("SELECT id FROM t WHERE LOCATE(0xFF, vb)", "2"),
        (
            "SELECT HEX(ELT(1, vb)), HEX(COALESCE(vb, 'x')), HEX(IF(1, vb, s)), HEX(NULLIF(vb, 'x')), HEX(GREATEST(vb, 'a')), HEX(MAX(vb)), HEX(ANY_VALUE(vb)), HEX(CASE WHEN 1 THEN vb END), QUOTE(vb) = 'x', ASCII(vb), ORD(vb), CHAR_LENGTH(vb), CRC32(vb), MD5(vb) FROM t WHERE id = 2 GROUP BY id",
            "E3854",
        ),
        (
            "SELECT HEX(b'11001000'), HEX(CONCAT(b'11001000')), b'' = '', LENGTH(b''), HEX(b'000000001'), b'1' + 1, b'1' | 2, b'01000001' LIKE 'a', LENGTH(b'000000001'), b'11' IN (3), b'11' = 3, MAX(b'11'), SUM(b'11'), -b'11', b'11' * 2, b'11' DIV 2, ~b'11' & 7 FROM t WHERE id = 1",
            "C8|C8|1|0|0001|2|3|0|2|1|1|x03|3|-3|6|1|4",
        ),
        (
            "CREATE TABLE d (id INT PRIMARY KEY, b BIT(4) DEFAULT b'101', s VARCHAR(5) DEFAULT b'1000001', i INT DEFAULT b'11', vb VARBINARY(4) DEFAULT b'11001000')",
            "OK 0",
        ),
        ("INSERT INTO d (id) VALUES (1)", "OK 1"),
        ("SELECT id, b + 0, s, i, HEX(vb) FROM d", "1|5|A|3|C8"),
        ("ALTER TABLE t ADD COLUMN x BIT(8)", "OK 0"),
        ("UPDATE t SET x = b8", "OK 5"),
        ("ALTER TABLE t MODIFY x VARCHAR(10)", "OK 5"),
        (
            "SELECT id, x FROM t ORDER BY id",
            "1|65;2|97;3|200;4|65;5|97",
        ),
    ]);
}

#[test]
fn distinct_group_concat_is_sorted() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, g INT, i INT, s VARCHAR(10) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, d DECIMAL(5,2), f DOUBLE, dt DATE, en ENUM('z','a'), u BIGINT UNSIGNED)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 1, 30, 'b', 3, 3, '2024-03-01', 'z', 9), (2, 1, 4, 'a', 11, 11, '2024-01-01', 'a', 18446744073709551615), (3, 1, -5, 'C', 2.5, -2.5, '2023-01-01', 'z', 10), (4, 2, 30, 'B', 3, 3, '2024-03-01', 'z', 9), (5, 2, 100, 'aa', 1, 1, '2022-01-01', 'a', 1), (6, 2, 4, 'Ä', 11, 11, NULL, 'z', 5)",
            "OK 6",
        ),
        (
            "SELECT GROUP_CONCAT(DISTINCT i), GROUP_CONCAT(DISTINCT s), GROUP_CONCAT(DISTINCT d), GROUP_CONCAT(DISTINCT f), GROUP_CONCAT(DISTINCT dt), GROUP_CONCAT(DISTINCT en), GROUP_CONCAT(DISTINCT u) FROM t",
            "-5,4,30,100|a,aa,b,C|1.00,2.50,3.00,11.00|-2.5,1,3,11|2022-01-01,2023-01-01,2024-01-01,2024-03-01|z,a|1,5,9,10,18446744073709551615",
        ),
        (
            "SELECT g, GROUP_CONCAT(DISTINCT i), GROUP_CONCAT(DISTINCT s), GROUP_CONCAT(DISTINCT s, i), GROUP_CONCAT(DISTINCT i, s) FROM t GROUP BY g ORDER BY g",
            "1|-5,4,30|a,b,C|a4,b30,C-5|-5C,4a,30b;2|4,30,100|Ä,aa,B|Ä4,aa100,B30|4Ä,30B,100aa",
        ),
        (
            "SELECT GROUP_CONCAT(DISTINCT i + 1), GROUP_CONCAT(DISTINCT CONCAT(s, 'x')), GROUP_CONCAT(DISTINCT i % 3), GROUP_CONCAT(DISTINCT UPPER(s) SEPARATOR ';'), GROUP_CONCAT(DISTINCT i ORDER BY id), GROUP_CONCAT(DISTINCT s ORDER BY g, id) FROM t",
            "-4,5,31,101|aax,ax,bx,Cx|-2,0,1|A;AA;B;C|30,4,-5,100|b,a,C,aa",
        ),
        (
            "SELECT GROUP_CONCAT(DISTINCT s) FROM t WHERE id IN (1, 2)",
            "a,b",
        ),
        ("SELECT GROUP_CONCAT(DISTINCT g) FROM t", "1,2"),
    ]);
}

#[test]
fn types_of_created_columns_from_binary_strings() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, c CHAR(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, vb VARBINARY(12), bn BINARY(5), b8 BIT(8), bt BIT(12), i INT, d DATE, dt DATETIME(3), tm TIME, dc DECIMAL(7,2), f DOUBLE, y YEAR, tx TEXT)",
            "OK 0",
        ),
        (
            "INSERT INTO t (id, s, vb, bn, b8, bt, i, d) VALUES (1, 'a', 'b', 'c', 65, 66, 7, '2024-01-01')",
            "OK 1",
        ),
        (
            "CREATE TABLE a1 AS SELECT CONCAT(vb, s) a, CONCAT(vb, i) b, CONCAT(bn, b8) c, COALESCE(vb, i) d, COALESCE(vb, d) e, COALESCE(vb, dt) f, COALESCE(vb, dc) g, COALESCE(vb, f) h, COALESCE(vb, y) i, COALESCE(vb, bn) j, COALESCE(b8, tm) k, COALESCE(b8, dt) l, COALESCE(vb, b8) m FROM t",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a1' AND COLUMN_NAME NOT IN ('r') AND COLUMN_NAME NOT IN ('t') ORDER BY ORDINAL_POSITION",
            "a|varbinary(92);b|varbinary(23);c|varbinary(13);d|varbinary(12);e|varbinary(12);f|varbinary(23);g|varbinary(12);h|varbinary(22);i|varbinary(12);j|varbinary(12);k|varbinary(10);l|varbinary(23);m|varbinary(12)",
        ),
        (
            "CREATE TABLE a2 AS SELECT UPPER(vb) a, LEFT(vb, 3) b, SUBSTRING(vb, 2) c, SUBSTRING(vb, 2, 4) d, REVERSE(bn) e, TRIM(vb) f, LPAD(vb, 9, 'x') g, CONCAT_WS(',', vb, s) h, GREATEST(vb, s) i, LEAST(vb, i) j, NULLIF(vb, 'x') k, MAX(vb) l, MIN(bn) m FROM t GROUP BY id",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a2' AND COLUMN_NAME NOT IN ('g') ORDER BY ORDINAL_POSITION",
            "a|varbinary(12);b|varbinary(3);c|varbinary(11);d|varbinary(4);e|varbinary(5);f|varbinary(12);h|varbinary(96);i|varbinary(80);j|varbinary(12);k|varbinary(12);l|varbinary(12);m|binary(5)",
        ),
        (
            "CREATE TABLE a3 AS SELECT IF(1, vb, s) a, IF(1, vb, i) b, CASE WHEN 1 THEN bn ELSE c END c, (SELECT vb FROM t LIMIT 1) d, ANY_VALUE(vb) e, vb f, CAST(vb AS CHAR) g, CAST(vb AS CHAR(4)) h, HEX(vb) i, IF(1, b8, d) j, IF(1, b8, dt) k, IF(1, b8, tm) l, CONCAT(b8) m, CONCAT(b8, bt) n, COALESCE(vb, tx) o FROM t",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a3' AND COLUMN_NAME NOT IN ('o') AND COLUMN_NAME NOT IN ('j', 'k', 'l', 'm', 'n', 'p', 'q', 'r', 't', 'v', 'w', 'x', 'y') AND COLUMN_NAME NOT IN ('i') ORDER BY ORDINAL_POSITION",
            "a|varbinary(80);b|varbinary(12);c|varbinary(12);d|varbinary(12);e|varbinary(12);f|varbinary(12);g|varchar(12);h|varchar(4)",
        ),
        (
            "CREATE TABLE a4 AS SELECT vb a, s b, i c, b8 d, b8 e, bn f, d g FROM t UNION SELECT s, vb, vb, s, vb, bn, vb FROM t",
            "OK 2",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a4' AND COLUMN_NAME NOT IN ('a', 'b', 'c', 'd', 'e', 'f', 'k', 'l', 'm', 'n', 'o', 's') ORDER BY ORDINAL_POSITION",
            "g|varbinary(12)",
        ),
        (
            "CREATE TABLE a5 AS SELECT CAST(s AS BINARY) a, CAST(s AS BINARY(4)) b, CAST(i AS BINARY) c, CAST(vb AS BINARY) d, 0x4142 e, CONCAT(0x41, s) f, COALESCE(0x4142, s) g, UNHEX(s) h, UNHEX('4142') i, BINARY s j, LAG(vb) OVER (ORDER BY id) k, FIRST_VALUE(b8) OVER (ORDER BY id) l FROM t",
            "OK 1",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a5' AND COLUMN_NAME NOT IN ('g') AND COLUMN_NAME NOT IN ('i', 'm', 'n', 'o', 'q', 'w') AND COLUMN_NAME NOT IN ('f', 'h') ORDER BY ORDINAL_POSITION",
            "a|varbinary(80);b|varbinary(4);c|varbinary(11);d|varbinary(12);e|varbinary(2);j|varbinary(80);k|varbinary(12);l|int unsigned",
        ),
    ]);
}

#[test]
fn types_of_created_columns_from_functions() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, c CHAR(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, vb VARBINARY(12), bn BINARY(5), b8 BIT(8), bt BIT(12), i INT, d DATE, dt DATETIME(3), tm TIME, dc DECIMAL(7,2), f DOUBLE, y YEAR, tx TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, bl BLOB, mt MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci)",
            "OK 0",
        ),
        (
            "CREATE TABLE a1 AS SELECT HEX(s) a, HEX(i) b, HEX(vb) c, HEX(b8) d, HEX(dc) e, HEX(d) f, MD5(s) g, SHA1(s) h, SHA2(s, 256) i, TO_BASE64(s) j, TO_BASE64(vb) k, FROM_BASE64(s) l, UNHEX(vb) m, UNHEX(i) n, QUOTE(s) o, SOUNDEX(s) p, SPACE(5) q, SPACE(i) r, REPEAT(s, 3) s, REPEAT(s, i) t, REPEAT(vb, 2) u FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a1' AND COLUMN_NAME NOT IN ('r') AND COLUMN_NAME NOT IN ('t') ORDER BY ORDINAL_POSITION",
            "a|varchar(160);b|varchar(16);c|varchar(24);d|varchar(16);e|varchar(16);f|varchar(20);g|varchar(32);h|varchar(40);i|varchar(64);j|varchar(109);k|varchar(16);l|varbinary(60);m|varbinary(6);n|varbinary(6);o|varchar(42);p|varchar(20);q|varchar(5);s|varchar(60);u|varbinary(24)",
        ),
        (
            "CREATE TABLE a2 AS SELECT REPLACE(s, 'a', 'bcd') a, REPLACE(s, 'abc', 'd') b, REPLACE(s, c, s) c, REPLACE(vb, 'a', 'bb') d, INSERT(s, 1, 2, 'xyz') e, INSERT(vb, 1, 2, s) f, LPAD(s, i, 'x') g, RPAD(vb, 20, 0x00) h, CHAR(65) i, CHAR(65, 66 USING utf8mb4) j, BIN(i) k, OCT(i) l, CONV(i, 10, 2) m, FORMAT(dc, 2) n, FORMAT(i, 0) o, ELT(i, 'a', s) p, ELT(i, vb, 'abc') q, MAKE_SET(3, 'a', s) r, EXPORT_SET(5, 'Y', 'N') s, SUBSTRING_INDEX(vb, 'x', 1) t FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a2' AND COLUMN_NAME NOT IN ('g') ORDER BY ORDINAL_POSITION",
            "a|varchar(40);b|varchar(20);c|varchar(380);d|varbinary(84);e|varchar(23);f|varbinary(92);h|varbinary(20);i|varbinary(4);j|varchar(8);k|varchar(65);l|varchar(65);m|varchar(65);n|varchar(44);o|varchar(46);p|varchar(20);q|varbinary(12);r|varchar(22);s|varchar(127);t|varbinary(12)",
        ),
        (
            "CREATE TABLE a3 AS SELECT DATE_FORMAT(d, '%Y-%m') a, DATE_FORMAT(d, '%M %W') b, DATE_FORMAT(d, s) c, TIME_FORMAT(tm, '%H:%i') d, DAYNAME(d) e, MONTHNAME(d) f, DATABASE() g, USER() h, VERSION() i, UUID() j, FROM_UNIXTIME(i) k, FROM_UNIXTIME(i, '%Y') l, CONVERT(vb USING utf8mb4) m, CONVERT(s USING latin1) n, CAST(tx AS CHAR) o, CAST(d AS CHAR) p, CAST(dc AS CHAR) q, CAST(f AS CHAR) r, TRIM('x' FROM s) s, REGEXP_REPLACE(s, 'a', 'b') t, REGEXP_SUBSTR(s, 'a') u, INET_NTOA(i) v, INET6_ATON(s) w, INET6_NTOA(vb) x FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a3' AND COLUMN_NAME NOT IN ('o') AND COLUMN_NAME NOT IN ('j', 'k', 'l', 'm', 'n', 'p', 'q', 'r', 't', 'v', 'w', 'x', 'y') AND COLUMN_NAME NOT IN ('i') ORDER BY ORDINAL_POSITION",
            "a|varchar(7);b|varchar(129);c|varchar(200);d|varchar(10);e|varchar(9);f|varchar(9);g|varchar(64);h|varchar(288);s|varchar(20);u|varchar(20)",
        ),
        (
            "CREATE TABLE a4 AS SELECT COALESCE(vb, tx) a, COALESCE(bl, s) b, COALESCE(tx, s) c, CONCAT(tx, 'a') d, CONCAT(bl, s) e, UPPER(tx) f, LEFT(tx, 5) g, SUBSTRING(tx, 3, 4) h, MAX(tx) i, MIN(bl) j, GREATEST(tx, s) k, IF(1, tx, i) l, IFNULL(tx, vb) m, NULLIF(tx, 'a') n, CONCAT(mt, 'x') o, LEFT(mt, 100) p, GROUP_CONCAT(s) q, GROUP_CONCAT(vb) r, LAG(tx) OVER () s FROM t GROUP BY id",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a4' AND COLUMN_NAME NOT IN ('a', 'b', 'c', 'd', 'e', 'f', 'k', 'l', 'm', 'n', 'o', 's') ORDER BY ORDINAL_POSITION",
            "g|varchar(5);h|varchar(4);i|text;j|blob;p|varchar(100);q|text;r|blob",
        ),
        (
            "CREATE TABLE a5 AS SELECT c a, bn b, c, vb d, c e, tx f, tx g, mt h, d i, tm j, dt k, dt l, f m, y n FROM t UNION SELECT c, bn, s, bl, bn, tx, bl, tx, d, tm, dt, d, dc, y FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a5' AND COLUMN_NAME NOT IN ('g') AND COLUMN_NAME NOT IN ('i', 'm', 'n', 'o', 'q', 'w') AND COLUMN_NAME NOT IN ('f', 'h') ORDER BY ORDINAL_POSITION",
            "a|char(3);b|binary(5);c|varchar(20);d|blob;e|binary(12);j|time;k|datetime(3);l|datetime(3)",
        ),
        (
            "CREATE TABLE a6 AS SELECT CONCAT_WS(',', vb, s) a, CONCAT_WS(',', s, i) b, CONCAT_WS(s, 'a', 'b') c, CONCAT_WS(',', 'a', i) d, CONCAT_WS(',', id, 'a') e, CONCAT(id, 'a') f, IFNULL(s, 'x') g, IFNULL(vb, s) h, COALESCE(s, 'x') i, ELT(1, 'a') j, IF(1, 'a', 'b') k, 0x4142 l, IFNULL(vb, 0x41) m, IFNULL(vb, 'a') n, COALESCE(d, '2020-01-01') o, IFNULL(d, CURDATE()) p FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a6' ORDER BY ORDINAL_POSITION",
            "a|varbinary(96);b|varchar(32);c|varchar(22);d|varchar(13);e|varchar(13);f|varchar(12);g|varchar(20);h|varbinary(80);i|varchar(20);j|varchar(1);k|varchar(1);l|varbinary(2);m|varbinary(12);n|varbinary(12);o|varchar(10);p|date",
        ),
    ]);
}

#[test]
fn types_of_created_columns_from_long_texts() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n INT NOT NULL, s VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL, c CHAR(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, c5 CHAR(5) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL, vb VARBINARY(12) NOT NULL, bn BINARY(5), b8 BIT(8), i INT, d DATE, dc DECIMAL(7,2), f DOUBLE, y YEAR, en ENUM('a','bcd'), st SET('x','yz'), tx TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci, bl BLOB)",
            "OK 0",
        ),
        (
            "CREATE TABLE a1 AS SELECT CONCAT('a','b') a, CONCAT(s, 'a') b, CONCAT(n, 'a') c, CONCAT(n) d, CONCAT_WS(',','a','b') e, CONCAT_WS(',',s,s) f, UPPER(s) g, LEFT(s,2) h, REPLACE(s,'a','bb') i, REPLACE(s,'a','bbbb') j, REPLACE(s, 'a', '') k, REPLACE(i, 1, 'abc') l, REPLACE(vb, 0x61, 0x626262) m, REVERSE(s) n, HEX(f) o, HEX(y) p, HEX(en) q, HEX(tx) r, HEX(bn) s, HEX('ab') t, HEX(255) u FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a1' AND COLUMN_NAME NOT IN ('r') AND COLUMN_NAME NOT IN ('t') ORDER BY ORDINAL_POSITION",
            "a|varchar(2);b|varchar(21);c|varchar(12);d|varchar(11);e|varchar(3);f|varchar(41);g|varchar(20);h|varchar(2);i|varchar(20);j|varchar(60);k|varchar(20);l|varchar(22);m|varbinary(24);n|varchar(20);o|varchar(16);p|varchar(16);q|varchar(24);s|varchar(10);u|varchar(16)",
        ),
        (
            "CREATE TABLE a2 AS SELECT c a, c b, c5 c, c d, en e, en f, bn g, bn h, c i, st j FROM t UNION SELECT c5, 'abcdefg', c5, s, en, st, c5, vb, NULL, 'x' FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a2' AND COLUMN_NAME NOT IN ('g') ORDER BY ORDINAL_POSITION",
            "a|char(5);b|varchar(7);c|char(5);d|varchar(20);e|varchar(3);f|varchar(4);h|varbinary(12);i|char(3);j|varchar(4)",
        ),
        (
            "CREATE TABLE a3 AS SELECT COALESCE(c, c5) a, IFNULL(c, c5) b, IF(1, bn, bn) c, IF(1, c, c) d, MAX(c) e, ANY_VALUE(c) f, NULLIF(c, 'a') g, COALESCE(en, st) h, COALESCE(en) i, COALESCE(tx) j, COALESCE(bl, 1) k, COALESCE(tx, bl) l, GREATEST(bl, 'a') m, CASE WHEN 1 THEN tx END n, (SELECT tx FROM t LIMIT 1) o, REPLACE(tx, 'a', 'b') p, TRIM(tx) q, HEX(bl) r, MD5(tx) s, CONCAT_WS(',', tx, 1) t, LPAD(tx, 10, 'x') u, SUBSTRING_INDEX(tx, ',', 1) v, QUOTE(tx) w, INSERT(tx,1,1,'x') x, TO_BASE64(tx) y, RIGHT(bl, 3) z FROM t GROUP BY id",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a3' AND COLUMN_NAME NOT IN ('o') AND COLUMN_NAME NOT IN ('j', 'k', 'l', 'm', 'n', 'p', 'q', 'r', 't', 'v', 'w', 'x', 'y') AND COLUMN_NAME NOT IN ('i') ORDER BY ORDINAL_POSITION",
            "a|varchar(5);b|varchar(5);c|varbinary(5);d|varchar(3);e|char(3);f|varchar(3);g|varchar(3);h|varchar(4);s|varchar(32);u|varchar(10);z|varbinary(3)",
        ),
        (
            "CREATE TABLE a4 AS SELECT MAKE_SET(3, 'a', 'b') a, ELT(1, 'a') b, EXPORT_SET(5, 'Y', 'N') c, INSERT(s, 1, 2, 'x') d, LPAD(s, 5, 'x') e, REPEAT(s, 2) f, REPEAT('a', 3) g, SUBSTRING(s, 2) h, SUBSTRING_INDEX(s, ',', 1) i, TRIM(s) j, QUOTE(s) k, SOUNDEX(s) l, CAST(s AS CHAR) m, CONVERT(s USING utf8mb4) n, CAST(vb AS CHAR) o, CONVERT(vb USING utf8mb4) p, BINARY s q, FORMAT(n, 2) r, CONV(n, 10, 2) s, BIN(n) t, CHAR(n) u, INET_NTOA(n) v, IF(n, 'a', 'b') w, IF(n, s, 'b') x, CASE n WHEN 1 THEN 'a' ELSE 'bc' END y, CASE n WHEN 1 THEN 'a' END z FROM t",
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a4' AND COLUMN_NAME NOT IN ('a', 'b', 'c', 'd', 'e', 'f', 'k', 'l', 'm', 'n', 'o', 's') ORDER BY ORDINAL_POSITION",
            "g|varchar(3);h|varchar(19);i|varchar(20);j|varchar(20);p|varchar(12);q|varbinary(80);r|varchar(46);t|varchar(65);u|varbinary(4);v|varchar(31);w|varchar(1);x|varchar(20);y|varchar(2);z|varchar(1)",
        ),
        (
            r#"CREATE TABLE a5 AS SELECT ADDTIME('10:00', '1:00') a, DATE_ADD('2024-01-01', INTERVAL 1 DAY) b, DATE_FORMAT('2024-01-01', '%Y') c, SEC_TO_TIME(n) d, MAKEDATE(n, 1) e, GET_FORMAT(DATE, 'USA') f, TIMEDIFF('10:00', '9:00') g, STR_TO_DATE(s, '%Y') h, JSON_UNQUOTE('"a"') i, JSON_QUOTE('a') j, JSON_EXTRACT('{}', '$.a') k, JSON_KEYS('{}') l, COMPRESS(s) m, UNCOMPRESS(vb) n, RANDOM_BYTES(4) o, AES_ENCRYPT(s, 'k') p, CURRENT_USER() q, SCHEMA() r, COLLATION(s) s, CHARSET(s) t, UUID_TO_BIN(UUID()) u, BIN_TO_UUID(vb) v, LOAD_FILE('x') w, SHA2(s, 512) x FROM t"#,
            "OK 0",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'a5' AND COLUMN_NAME NOT IN ('g') AND COLUMN_NAME NOT IN ('i', 'm', 'n', 'o', 'q', 'w') AND COLUMN_NAME NOT IN ('f', 'h') ORDER BY ORDINAL_POSITION",
            "a|varchar(29);b|varchar(29);c|varchar(4);d|time;e|date;j|varchar(8);k|json;l|json;p|varbinary(96);r|varchar(64);s|varchar(64);t|varchar(64);u|varbinary(16);v|varchar(36);x|varchar(128)",
        ),
    ]);
}

#[test]
fn long_numbers_are_dates_in_time_functions() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, n BIGINT, dc DECIMAL(20,3), f DOUBLE, d DATE, dt DATETIME(1), tm TIME)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, 20240229101112, 20240229101112.5, 20240229101112, '2024-02-29', '2024-02-29 23:59:59', '10:11:12'), (2, 101112, 101112.5, 101112.25, '1999-12-31', '2000-01-01', '-00:00:01'), (3, 20240229, 20240229, 20240229, '2024-01-01', '1970-01-01', '100:00:00'), (4, 8385959, 8385960, 8395959, '1970-01-01', '1970-01-01', '00:00:00')",
            "OK 4",
        ),
        (
            "SELECT id, TIME(n), TIME(dc) = TIME'10:11:12.5', HOUR(f), MINUTE(n), SECOND(dc), TIME_TO_SEC(n), MICROSECOND(dc) FROM t",
            "1|10:11:12|1|10|11|12|36672|500000;2|10:11:12|1|10|11|12|36672|500000;3|NULL|NULL|NULL|NULL|NULL|NULL|NULL;4|838:59:59|NULL|NULL|59|NULL|3020399|NULL",
        ),
        (
            "SELECT id, EXTRACT(HOUR FROM n), EXTRACT(MICROSECOND FROM f), EXTRACT(HOUR_SECOND FROM dc), TIME_FORMAT(n, '%H:%i') FROM t",
            "1|10|0|101112|10:11;2|10|250000|101112|10:11;3|NULL|NULL|NULL|NULL;4|838|NULL|NULL|838:59",
        ),
        (
            "SELECT id, ADDTIME(n, tm), SUBTIME(n, tm), ADDTIME(20240131235959, '0:0:1'), ADDTIME(240131235959, tm) FROM t",
            "1|2024-02-29 20:22:24|2024-02-29 00:00:00|2024-02-01 00:00:00|2024-02-01 10:11:11;2|10:11:11|10:11:13|2024-02-01 00:00:00|2024-01-31 23:59:58;3|NULL|NULL|2024-02-01 00:00:00|2024-02-05 03:59:59;4|838:59:59|838:59:59|2024-02-01 00:00:00|2024-01-31 23:59:59",
        ),
        (
            "SELECT id, TIMESTAMP(d, n), TIMESTAMP(dt, 20240131235959), TIMESTAMP(d, 101112) FROM t",
            "1|NULL|NULL|2024-02-29 10:11:12;2|1999-12-31 10:11:12|NULL|1999-12-31 10:11:12;3|NULL|NULL|2024-01-01 10:11:12;4|1970-02-04 22:59:59|NULL|1970-01-01 10:11:12",
        ),
        (
            "SELECT id, TIMEDIFF(n, dt) IS NULL, TIMEDIFF(20240131235959, n), TIMEDIFF(n, tm) FROM t",
            "1|0|-682:11:13|NULL;2|1|NULL|10:11:13;3|1|NULL|NULL;4|1|NULL|838:59:59",
        ),
        (
            "SELECT id, DATE(f), TIMESTAMP(20201228050607e0) = '2020-12-28 05:06:07', MICROSECOND(20201228050607e0) FROM t WHERE id = 1",
            "1|2024-02-29|1|0",
        ),
        (
            "SELECT UNIX_TIMESTAMP('1970-01-01 00:00:00.5') + 0 = 0, UNIX_TIMESTAMP('1970-01-01 00:00:01') = 1, UNIX_TIMESTAMP('1970-01-01 00:00:01.5') = 1.5",
            "1|1|1",
        ),
        (
            "SELECT FROM_UNIXTIME(5, ''), FROM_UNIXTIME(5, '%s'), DATE_FORMAT('2024-01-01', '')",
            "NULL|05|NULL",
        ),
        (
            "SELECT PERIOD_ADD(202401, 1000000000000), PERIOD_ADD(202401, -1), PERIOD_ADD(9912, 1)",
            "8333333535705|202312|200001",
        ),
        (
            "SELECT DATE('2024-01-31 23:59:59.9999999'), TIMESTAMP('2024-12-31 23:59:59.9999999') = '2025-01-01', SECOND('10:11:12.9999999')",
            "2024-02-01|1|13",
        ),
        (
            "SELECT id, '2024-01-01' + INTERVAL d DAY, DATE_ADD('2024-01-01', INTERVAL tm SECOND) = '2024-01-02 04:05:12' FROM t WHERE id = 1",
            "1|NULL|1",
        ),
    ]);
}

#[test]
fn an_enum_column_as_a_subquery_keeps_its_number() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, en ENUM('10','20','3x'), st SET('10','20','3'))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1, '10', '10'), (2, '20', '20'), (3, '3x', '10,20'), (4, NULL, NULL)",
            "OK 4",
        ),
        (
            "SELECT id, (SELECT en) + 0, (SELECT en) = 1, (SELECT en) = 10, (SELECT st) + 0, (SELECT en) = '20', CONCAT((SELECT en)), (SELECT MAX(x.en) FROM t x) + 0 FROM t",
            "1|1|1|0|1|0|10|3;2|2|0|0|2|1|20|3;3|3|0|0|3|0|3x|3;4|NULL|NULL|NULL|NULL|NULL|NULL|3",
        ),
        ("SELECT id FROM t WHERE (SELECT en) = 2", "2"),
        ("SELECT id FROM t WHERE (SELECT en) + 0 = 2", "2"),
        (
            "SELECT id FROM t WHERE (SELECT x.en FROM t x WHERE x.id = t.id) + 0 = 20",
            "2",
        ),
        ("SELECT id FROM t ORDER BY (SELECT en) DESC, id", "3;2;1;4"),
    ]);
}

#[test]
fn json_changes_before_the_first_element() {
    check(&[
        ("CREATE TABLE t (id INT PRIMARY KEY, j JSON)", "OK 0"),
        (
            r#"INSERT INTO t VALUES (1, '[]'), (2, '[1]'), (3, '[1,2,3]'), (4, '5'), (5, '{"a":[1],"b":2,"c":[]}'), (6, '"x"'), (7, 'null')"#,
            "OK 7",
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[last]', 9), JSON_SET(j, '$[last]', 9), JSON_REPLACE(j, '$[last]', 9), JSON_ARRAY_INSERT(j, '$[last]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[1]|[9]|[9]|[9, 1];3|[1, 2, 3]|[1, 2, 9]|[1, 2, 9]|[1, 2, 9, 3];4|5|9|9|5;6|"x"|9|9|"x";7|null|9|9|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[last-1]', 9), JSON_SET(j, '$[last-1]', 9), JSON_REPLACE(j, '$[last-1]', 9), JSON_ARRAY_INSERT(j, '$[last-1]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[9, 1]|[9, 1]|[1]|[9, 1];3|[1, 2, 3]|[1, 9, 3]|[1, 9, 3]|[1, 9, 2, 3];4|[9, 5]|[9, 5]|5|5;6|[9, "x"]|[9, "x"]|"x"|"x";7|[9, null]|[9, null]|null|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[last-5]', 9), JSON_SET(j, '$[last-5]', 9), JSON_REPLACE(j, '$[last-5]', 9), JSON_ARRAY_INSERT(j, '$[last-5]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[9, 1]|[9, 1]|[1]|[9, 1];3|[9, 1, 2, 3]|[9, 1, 2, 3]|[1, 2, 3]|[9, 1, 2, 3];4|[9, 5]|[9, 5]|5|5;6|[9, "x"]|[9, "x"]|"x"|"x";7|[9, null]|[9, null]|null|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[0]', 9), JSON_SET(j, '$[0]', 9), JSON_REPLACE(j, '$[0]', 9), JSON_ARRAY_INSERT(j, '$[0]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[1]|[9]|[9]|[9, 1];3|[1, 2, 3]|[9, 2, 3]|[9, 2, 3]|[9, 1, 2, 3];4|5|9|9|5;6|"x"|9|9|"x";7|null|9|9|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[1]', 9), JSON_SET(j, '$[1]', 9), JSON_REPLACE(j, '$[1]', 9), JSON_ARRAY_INSERT(j, '$[1]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[1, 9]|[1, 9]|[1]|[1, 9];3|[1, 2, 3]|[1, 9, 3]|[1, 9, 3]|[1, 9, 2, 3];4|[5, 9]|[5, 9]|5|5;6|["x", 9]|["x", 9]|"x"|"x";7|[null, 9]|[null, 9]|null|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[7]', 9), JSON_SET(j, '$[7]', 9), JSON_REPLACE(j, '$[7]', 9), JSON_ARRAY_INSERT(j, '$[7]', 9) FROM t WHERE id <> 5 ORDER BY id",
            r#"1|[9]|[9]|[]|[9];2|[1, 9]|[1, 9]|[1]|[1, 9];3|[1, 2, 3, 9]|[1, 2, 3, 9]|[1, 2, 3]|[1, 2, 3, 9];4|[5, 9]|[5, 9]|5|5;6|["x", 9]|["x", 9]|"x"|"x";7|[null, 9]|[null, 9]|null|null"#,
        ),
        (
            "SELECT id, JSON_INSERT(j, '$[last]', 9), JSON_SET(j, '$[last-1]', 9), JSON_SET(j, '$[last-2]', 9), JSON_INSERT(j, '$[1]', 9), JSON_ARRAY_INSERT(j, '$[1]', 9) FROM t WHERE id = 5",
            r#"5|{"a": [1], "b": 2, "c": []}|[9, {"a": [1], "b": 2, "c": []}]|[9, {"a": [1], "b": 2, "c": []}]|[{"a": [1], "b": 2, "c": []}, 9]|{"a": [1], "b": 2, "c": []}"#,
        ),
        (
            "SELECT JSON_SET(j, '$.a[last]', 9), JSON_SET(j, '$.a[last-1]', 9), JSON_SET(j, '$.b[last]', 9), JSON_SET(j, '$.b[last-1]', 9), JSON_SET(j, '$.c[last]', 9), JSON_SET(j, '$.c[last-1]', 9), JSON_SET(j, '$.d[last]', 9), JSON_SET(j, '$.d[0]', 9) FROM t WHERE id = 5",
            r#"{"a": [9], "b": 2, "c": []}|{"a": [9, 1], "b": 2, "c": []}|{"a": [1], "b": 9, "c": []}|{"a": [1], "b": [9, 2], "c": []}|{"a": [1], "b": 2, "c": [9]}|{"a": [1], "b": 2, "c": [9]}|{"a": [1], "b": 2, "c": []}|{"a": [1], "b": 2, "c": []}"#,
        ),
        (
            "SELECT id, JSON_REMOVE(j, '$[last]'), JSON_REMOVE(j, '$[last-1]'), JSON_REMOVE(j, '$[1]'), JSON_ARRAY_APPEND(j, '$[last]', 9), JSON_ARRAY_APPEND(j, '$[0]', 9), JSON_ARRAY_APPEND(j, '$', 9), JSON_ARRAY_APPEND(j, '$[last-1]', 9), JSON_ARRAY_APPEND(j, '$.a', 9) FROM t ORDER BY id",
            r#"1|[]|[]|[]|[]|[]|[9]|[]|[];2|[]|[1]|[1]|[[1, 9]]|[[1, 9]]|[1, 9]|[1]|[1];3|[1, 2]|[1, 3]|[1, 3]|[1, 2, [3, 9]]|[[1, 9], 2, 3]|[1, 2, 3, 9]|[1, [2, 9], 3]|[1, 2, 3];4|5|5|5|[5, 9]|[5, 9]|[5, 9]|5|5;5|{"a": [1], "b": 2, "c": []}|{"a": [1], "b": 2, "c": []}|{"a": [1], "b": 2, "c": []}|[{"a": [1], "b": 2, "c": []}, 9]|[{"a": [1], "b": 2, "c": []}, 9]|[{"a": [1], "b": 2, "c": []}, 9]|{"a": [1], "b": 2, "c": []}|{"a": [1, 9], "b": 2, "c": []};6|"x"|"x"|"x"|["x", 9]|["x", 9]|["x", 9]|"x"|"x";7|null|null|null|[null, 9]|[null, 9]|[null, 9]|null|null"#,
        ),
        (
            "SELECT id, JSON_REMOVE(j, '$[0]') FROM t ORDER BY id",
            r#"1|[];2|[];3|[2, 3];4|5;5|{"a": [1], "b": 2, "c": []};6|"x";7|null"#,
        ),
    ]);
}

#[test]
fn created_columns_hold_long_texts() {
    check(&[
        (
            "CREATE TABLE a (id INT PRIMARY KEY, l LONGTEXT, m MEDIUMTEXT, t TEXT, b LONGBLOB, s VARCHAR(20))",
            "OK 0",
        ),
        (
            "INSERT INTO a VALUES (1, REPEAT('a', 70000), REPEAT('ä', 40000), 'x', REPEAT('b', 70000), 'y'), (2, 'a', 'b', 'c', 'd', 'e')",
            "OK 2",
        ),
        (
            "CREATE TABLE b AS SELECT id, l, COALESCE(l, 'x') c, CONCAT(m, s) d, CONCAT(b) e, REPEAT(s, 100000) f, IF(id = 1, l, t) g, CONCAT(b, l) h, UPPER(m) i, REPLACE(s, 'y', l) j FROM a",
            "OK 2",
        ),
        (
            "SELECT id, LENGTH(l), LENGTH(c), LENGTH(d), LENGTH(e), LENGTH(f), LENGTH(g), LENGTH(h), LENGTH(i), LENGTH(j), RIGHT(d, 2), RIGHT(i, 2) FROM b ORDER BY id",
            "1|70000|70000|80001|70000|100000|70000|140000|80000|70000|äy|ÄÄ;2|1|1|2|1|100000|1|2|1|1|be|B",
        ),
        (
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'b' AND COLUMN_NAME IN ('l', 'c', 'e', 'f', 'g', 'h') ORDER BY ORDINAL_POSITION",
            "l|longtext;c|longtext;e|longblob;f|longtext;g|longtext;h|longblob",
        ),
        (
            "CREATE TABLE c AS SELECT l x FROM a UNION ALL SELECT s FROM a",
            "OK 4",
        ),
        (
            "SELECT LENGTH(x), COUNT(*) FROM c GROUP BY x ORDER BY 1",
            "1|1;1|1;1|1;70000|1",
        ),
        (
            "CREATE TEMPORARY TABLE d AS SELECT CONCAT(l, m) x FROM a",
            "OK 2",
        ),
        ("SELECT LENGTH(x) FROM d ORDER BY 1", "2;150000"),
    ]);
}

#[test]
fn whole_doubles_and_parameters_next_to_columns() {
    check(&[
        (
            "CREATE TABLE a (id INT PRIMARY KEY, n BIGINT, y YEAR, d DATE, dt DATETIME, tm TIME, KEY (n), KEY (y), KEY (d), KEY (dt), KEY (tm))",
            "OK 0",
        ),
        (
            "INSERT INTO a VALUES (1, 9007199254740992, 2005, '2005-01-01', '2005-01-01', '00:00:05'), (2, 9007199254740993, 1970, '1970-01-02', '1970-01-02 10:00:00', '10:00:00'), (3, 9007199254740994, 0, '2024-02-29', '2024-02-29 10:00:00', '-00:00:05'), (4, NULL, NULL, NULL, NULL, NULL)",
            "OK 4",
        ),
        ("SELECT id FROM a WHERE n = 9007199254740992e0", "1"),
        (
            "SELECT id FROM a WHERE n > 9007199254740992e0 ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM a WHERE n BETWEEN 9007199254740992e0 AND 9007199254740992e0",
            "1",
        ),
        (
            "SELECT id, n = 9007199254740992e0, n <> 9007199254740992e0, 9007199254740992e0 < n, n + 0 = 9007199254740992e0, n <=> 9007199254740992e0 FROM a ORDER BY id",
            "1|1|0|0|1|1;2|0|1|1|1|0;3|0|1|1|0|0;4|NULL|NULL|NULL|NULL|0",
        ),
        (
            "SELECT id FROM a IGNORE INDEX (n) WHERE n = 9007199254740992e0",
            "1",
        ),
        ("SELECT id FROM a WHERE y = 5.5e0", "1"),
        ("SELECT id FROM a WHERE y = 5.4", "1"),
        (
            "SET @five = 5, @tenth = 1e-1, @big = 9007199254740992e0, @time = 20240229100000, @half = 2005.5e0, @zero = '0', @seventy = 70",
            "OK 0",
        ),
        ("PREPARE s FROM 'SELECT id FROM a WHERE n = ?'", "OK 0"),
        ("EXECUTE s USING @big", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE n >= ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @big", "1;2;3"),
        (
            "PREPARE s FROM 'SELECT id FROM a IGNORE INDEX (y) WHERE y = ?'",
            "OK 0",
        ),
        ("EXECUTE s USING @five", ""),
        ("EXECUTE s USING @tenth", ""),
        ("EXECUTE s USING @half", "1"),
        ("EXECUTE s USING @zero", "3"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE y < ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @tenth", ""),
        ("EXECUTE s USING @half", "2;3"),
        (
            "PREPARE s FROM 'SELECT id FROM a IGNORE INDEX (y) WHERE ? < y ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @five", "1;2"),
        ("EXECUTE s USING @tenth", "1;2"),
        (
            "PREPARE s FROM 'SELECT id FROM a IGNORE INDEX (y) WHERE y BETWEEN ? AND ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @zero, @zero", "3"),
        ("EXECUTE s USING @tenth, @half", "1;2"),
        ("EXECUTE s USING @half, @half", ""),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d > ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @five", ""),
        ("EXECUTE s USING @tenth", "1;2;3"),
        ("EXECUTE s USING @zero", ""),
        ("PREPARE s FROM 'SELECT id FROM a WHERE d = ?'", "OK 0"),
        ("EXECUTE s USING @time", ""),
        ("PREPARE s FROM 'SELECT id FROM a WHERE dt = ?'", "OK 0"),
        ("EXECUTE s USING @time", "3"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE dt <> ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @tenth", "1;2;3"),
        ("EXECUTE s USING @five", ""),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE tm < ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @seventy", ""),
        ("EXECUTE s USING @five", "3"),
        ("PREPARE s FROM 'UPDATE a SET y = ? WHERE y = ?'", "OK 0"),
        ("EXECUTE s USING @five, @five", "OK 0"),
        ("EXECUTE s USING @five, @half", "OK 0"),
        (
            "PREPARE s FROM 'DELETE FROM a WHERE d >= ? AND n <> ?'",
            "OK 0",
        ),
        ("EXECUTE s USING @tenth, @big", "OK 2"),
        ("SELECT id, y FROM a ORDER BY id", "1|2005;4|NULL"),
        (
            "PREPARE s FROM 'SELECT COUNT(*) FROM a x IGNORE INDEX (y) JOIN a z ON x.id = z.id AND x.y > ? AND z.d > ?'",
            "OK 0",
        ),
        ("EXECUTE s USING @five, @tenth", "1"),
        (
            "PREPARE s FROM 'SELECT y FROM a GROUP BY y HAVING y > ? ORDER BY y'",
            "OK 0",
        ),
        ("EXECUTE s USING @five", "2005"),
        ("SET @end = 20240230, @endtext = '2024-02-30'", "OK 0"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d < ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @end", "1"),
        ("EXECUTE s USING @endtext", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE dt <> ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @end", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a IGNORE INDEX (d) WHERE d = ?'",
            "OK 0",
        ),
        ("EXECUTE s USING @end", ""),
    ]);
}

#[test]
fn parameters_follow_a_changed_column() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, y YEAR, b BIGINT, d DATE)",
            "OK 0",
        ),
        ("INSERT INTO t VALUES (1, 2005, 5, '2024-01-01')", "OK 1"),
        ("SET @f = 5, @t = 0.5", "OK 0"),
        ("PREPARE s FROM 'SELECT id FROM t WHERE y = ?'", "OK 0"),
        ("PREPARE s2 FROM 'SELECT id FROM t WHERE b = ?'", "OK 0"),
        ("PREPARE s3 FROM 'SELECT id FROM t WHERE d > ?'", "OK 0"),
        ("EXECUTE s USING @f", ""),
        ("EXECUTE s2 USING @f", "1"),
        ("EXECUTE s3 USING @t", "1"),
        (
            "ALTER TABLE t MODIFY y INT, MODIFY b YEAR, MODIFY d DECIMAL(20,2)",
            "OK 1",
        ),
        ("UPDATE t SET y = 5, b = 2005, d = 0.3", "OK 1"),
        ("EXECUTE s USING @f", "1"),
        ("EXECUTE s2 USING @f", ""),
        ("EXECUTE s3 USING @t", ""),
        ("UPDATE t SET d = 0.6", "OK 1"),
        ("EXECUTE s3 USING @t", "1"),
        ("PREPARE s FROM 'SELECT id FROM t WHERE b = ?'", "OK 0"),
        ("CREATE TEMPORARY TABLE t (id INT, b INT)", "OK 0"),
        ("INSERT INTO t VALUES (7, 5), (8, 2005)", "OK 2"),
        ("EXECUTE s USING @f", "7"),
        ("ALTER TABLE t MODIFY b YEAR", "OK 2"),
        ("EXECUTE s USING @f", ""),
        ("DROP TEMPORARY TABLE t", "OK 0"),
        ("EXECUTE s USING @f", ""),
        ("SELECT id FROM t WHERE b = 5", "1"),
        ("DROP TABLE t", "OK 0"),
        ("EXECUTE s USING @f", "E1146"),
        ("CREATE TABLE t (id INT, b BIGINT)", "OK 0"),
        ("INSERT INTO t VALUES (1, 5)", "OK 1"),
        ("EXECUTE s USING @f", "1"),
    ]);
}

#[test]
fn constants_are_rounded_to_the_digits_of_time_columns() {
    check(&[
        (
            "CREATE TABLE a (id INT PRIMARY KEY, t0 TIME, t2 TIME(2), dt0 DATETIME, dt2 DATETIME(2), ts0 TIMESTAMP NULL, d DATE)",
            "OK 0",
        ),
        (
            "INSERT INTO a VALUES (1, '00:00:23', '00:00:23', '2024-02-29 10:00:23', '2024-02-29 10:00:23', '2024-02-29 10:00:23', '2024-02-29'), (2, '00:00:24', '00:00:23.50', '2024-02-29 10:00:24', '2024-02-29 10:00:23.50', '2024-02-29 10:00:24', '2024-03-01'), (3, '00:00:25', '00:00:23.51', '2024-02-29 10:00:25', '2024-02-29 10:00:23.51', '2024-02-29 10:00:25', '2024-02-28'), (4, '-00:00:24', '00:00:24', '2024-02-29 00:00:00', '2024-02-29 00:00:00', '2024-02-29 00:00:00', '2024-12-31'), (5, '-00:00:23', '-00:00:23.50', '2024-03-01 00:00:00', '2024-03-01 00:00:00', '2024-03-01 00:00:00', '2025-01-01'), (6, NULL, NULL, NULL, NULL, NULL, NULL)",
            "OK 6",
        ),
        (
            "CREATE TABLE b (id INT PRIMARY KEY, t0 TIME, t2 TIME(2), dt0 DATETIME, dt2 DATETIME(2), ts0 TIMESTAMP NULL, d DATE, KEY (t0), KEY (t2), KEY (dt0), KEY (dt2), KEY (ts0), KEY (d))",
            "OK 0",
        ),
        ("INSERT INTO b SELECT * FROM a", "OK 6"),
        ("CREATE TABLE p (t0 TIME PRIMARY KEY, id INT)", "OK 0"),
        (
            "INSERT INTO p SELECT t0, id FROM a WHERE t0 IS NOT NULL",
            "OK 5",
        ),
        ("SELECT id FROM a WHERE t0 = 23.5 ORDER BY id", "2"),
        ("SELECT id FROM a WHERE t0 < 23.5 ORDER BY id", "1;4;5"),
        ("SELECT id FROM a WHERE t0 > 23.5 ORDER BY id", "3"),
        ("SELECT id FROM a WHERE t0 <= 23.4 ORDER BY id", "1;4;5"),
        ("SELECT id FROM a WHERE 23.4 <= t0 ORDER BY id", "1;2;3"),
        (
            "SELECT id FROM a WHERE t0 IN (23.5, 23.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE t0 BETWEEN 23.4 AND 23.5 ORDER BY id",
            "1;2",
        ),
        ("SELECT id FROM a WHERE t0 <> 23.5 ORDER BY id", "1;3;4;5"),
        ("SELECT id FROM a WHERE t0 = '00:00:23.5' ORDER BY id", "2"),
        (
            "SELECT id FROM a WHERE t0 < '00:00:23.5' ORDER BY id",
            "1;4;5",
        ),
        ("SELECT id FROM a WHERE t0 > '00:00:23.5' ORDER BY id", "3"),
        (
            "SELECT id FROM a WHERE t0 <= '00:00:23.4' ORDER BY id",
            "1;4;5",
        ),
        (
            "SELECT id FROM a WHERE '00:00:23.4' <= t0 ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM a WHERE t0 IN ('00:00:23.5', '00:00:23.4') ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE t0 BETWEEN '00:00:23.4' AND '00:00:23.5' ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE t0 <> '00:00:23.5' ORDER BY id",
            "1;3;4;5",
        ),
        ("SELECT id FROM a WHERE t0 = -23.5 ORDER BY id", "4"),
        ("SELECT id FROM a WHERE t0 < -23.5 ORDER BY id", ""),
        ("SELECT id FROM a WHERE t0 > -23.5 ORDER BY id", "1;2;3;5"),
        ("SELECT id FROM a WHERE t0 <= -23.4 ORDER BY id", "4;5"),
        ("SELECT id FROM a WHERE -23.4 <= t0 ORDER BY id", "1;2;3;5"),
        (
            "SELECT id FROM a WHERE t0 IN (-23.5, -23.4) ORDER BY id",
            "4;5",
        ),
        (
            "SELECT id FROM a WHERE t0 BETWEEN -23.4 AND -23.5 ORDER BY id",
            "",
        ),
        ("SELECT id FROM a WHERE t0 <> -23.5 ORDER BY id", "1;2;3;5"),
        ("SELECT id FROM a WHERE t2 = 23.505 ORDER BY id", "3"),
        ("SELECT id FROM a WHERE t2 < 23.505 ORDER BY id", "1;2;5"),
        ("SELECT id FROM a WHERE t2 > 23.505 ORDER BY id", "4"),
        (
            "SELECT id FROM a WHERE t2 <= '00:00:23.504' ORDER BY id",
            "1;2;5",
        ),
        (
            "SELECT id FROM a WHERE '00:00:23.504' <= t2 ORDER BY id",
            "2;3;4",
        ),
        (
            "SELECT id FROM a WHERE t2 IN (23.505, '00:00:23.504') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM a WHERE t2 BETWEEN '00:00:23.504' AND 23.505 ORDER BY id",
            "2;3",
        ),
        ("SELECT id FROM a WHERE t2 <> 23.505 ORDER BY id", "1;2;4;5"),
        (
            "SELECT id FROM a WHERE dt0 = 20240229100023.5 ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM a WHERE dt0 < 20240229100023.5 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM a WHERE dt0 > 20240229100023.5 ORDER BY id",
            "3;5",
        ),
        (
            "SELECT id FROM a WHERE dt0 <= 20240229100023.4 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM a WHERE 20240229100023.4 <= dt0 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM a WHERE dt0 IN (20240229100023.5, 20240229100023.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE dt0 BETWEEN 20240229100023.4 AND 20240229100023.5 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE dt0 <> 20240229100023.5 ORDER BY id",
            "1;3;4;5",
        ),
        ("SELECT id FROM a WHERE dt0 = 20240229.5 ORDER BY id", "4"),
        ("SELECT id FROM a WHERE dt0 < 20240229.5 ORDER BY id", ""),
        (
            "SELECT id FROM a WHERE dt0 > 20240229.5 ORDER BY id",
            "1;2;3;5",
        ),
        ("SELECT id FROM a WHERE dt0 <= 20240229.4 ORDER BY id", "4"),
        (
            "SELECT id FROM a WHERE 20240229.4 <= dt0 ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM a WHERE dt0 IN (20240229.5, 20240229.4) ORDER BY id",
            "4",
        ),
        (
            "SELECT id FROM a WHERE dt0 BETWEEN 20240229.4 AND 20240229.5 ORDER BY id",
            "4",
        ),
        (
            "SELECT id FROM a WHERE dt0 <> 20240229.5 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM a WHERE dt2 = 20240229100023.505 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM a WHERE dt2 < 20240229100023.505 ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM a WHERE dt2 > 20240229100023.505 ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM a WHERE dt2 <= 20240229100023.504 ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM a WHERE 20240229100023.504 <= dt2 ORDER BY id",
            "2;3;5",
        ),
        (
            "SELECT id FROM a WHERE dt2 IN (20240229100023.505, 20240229100023.504) ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM a WHERE dt2 BETWEEN 20240229100023.504 AND 20240229100023.505 ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM a WHERE dt2 <> 20240229100023.505 ORDER BY id",
            "1;2;4;5",
        ),
        (
            "SELECT id FROM a WHERE ts0 = 20240229100023.5 ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM a WHERE ts0 < 20240229100023.5 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM a WHERE ts0 > 20240229100023.5 ORDER BY id",
            "3;5",
        ),
        (
            "SELECT id FROM a WHERE ts0 <= 20240229100023.4 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM a WHERE 20240229100023.4 <= ts0 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM a WHERE ts0 IN (20240229100023.5, 20240229100023.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE ts0 BETWEEN 20240229100023.4 AND 20240229100023.5 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM a WHERE ts0 <> 20240229100023.5 ORDER BY id",
            "1;3;4;5",
        ),
        (
            "SELECT id FROM a WHERE d = 20240228235959.5 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM a WHERE d < 20240228235959.5 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM a WHERE d > 20240228235959.5 ORDER BY id",
            "2;4;5",
        ),
        (
            "SELECT id FROM a WHERE d <= 20240228235959.4 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM a WHERE 20240228235959.4 <= d ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM a WHERE d IN (20240228235959.5, 20240228235959.4) ORDER BY id",
            "1;3",
        ),
        (
            "SELECT id FROM a WHERE d BETWEEN 20240228235959.4 AND 20240228235959.5 ORDER BY id",
            "1;3",
        ),
        (
            "SELECT id FROM a WHERE d <> 20240228235959.5 ORDER BY id",
            "2;3;4;5",
        ),
        (
            "SELECT id FROM a WHERE t0 > TIME'00:00:23.5' ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM a WHERE dt0 > '2024-02-29 10:00:23.5' ORDER BY id",
            "2;3;5",
        ),
        ("SELECT id FROM a WHERE t0 > 23 + 0.5 ORDER BY id", "3"),
        (
            "SELECT id FROM a WHERE t0 IN ('00:00:23.5', 10) ORDER BY id",
            "",
        ),
        ("SELECT id FROM b WHERE t0 = 23.5 ORDER BY id", "2"),
        ("SELECT id FROM b WHERE t0 < 23.5 ORDER BY id", "1;4;5"),
        ("SELECT id FROM b WHERE t0 > 23.5 ORDER BY id", "3"),
        ("SELECT id FROM b WHERE t0 <= 23.4 ORDER BY id", "1;4;5"),
        ("SELECT id FROM b WHERE 23.4 <= t0 ORDER BY id", "1;2;3"),
        (
            "SELECT id FROM b WHERE t0 IN (23.5, 23.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE t0 BETWEEN 23.4 AND 23.5 ORDER BY id",
            "1;2",
        ),
        ("SELECT id FROM b WHERE t0 <> 23.5 ORDER BY id", "1;3;4;5"),
        ("SELECT id FROM b WHERE t0 = '00:00:23.5' ORDER BY id", "2"),
        (
            "SELECT id FROM b WHERE t0 < '00:00:23.5' ORDER BY id",
            "1;4;5",
        ),
        ("SELECT id FROM b WHERE t0 > '00:00:23.5' ORDER BY id", "3"),
        (
            "SELECT id FROM b WHERE t0 <= '00:00:23.4' ORDER BY id",
            "1;4;5",
        ),
        (
            "SELECT id FROM b WHERE '00:00:23.4' <= t0 ORDER BY id",
            "1;2;3",
        ),
        (
            "SELECT id FROM b WHERE t0 IN ('00:00:23.5', '00:00:23.4') ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE t0 BETWEEN '00:00:23.4' AND '00:00:23.5' ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE t0 <> '00:00:23.5' ORDER BY id",
            "1;3;4;5",
        ),
        ("SELECT id FROM b WHERE t0 = -23.5 ORDER BY id", "4"),
        ("SELECT id FROM b WHERE t0 < -23.5 ORDER BY id", ""),
        ("SELECT id FROM b WHERE t0 > -23.5 ORDER BY id", "1;2;3;5"),
        ("SELECT id FROM b WHERE t0 <= -23.4 ORDER BY id", "4;5"),
        ("SELECT id FROM b WHERE -23.4 <= t0 ORDER BY id", "1;2;3;5"),
        (
            "SELECT id FROM b WHERE t0 IN (-23.5, -23.4) ORDER BY id",
            "4;5",
        ),
        (
            "SELECT id FROM b WHERE t0 BETWEEN -23.4 AND -23.5 ORDER BY id",
            "",
        ),
        ("SELECT id FROM b WHERE t0 <> -23.5 ORDER BY id", "1;2;3;5"),
        ("SELECT id FROM b WHERE t2 = 23.505 ORDER BY id", "3"),
        ("SELECT id FROM b WHERE t2 < 23.505 ORDER BY id", "1;2;5"),
        ("SELECT id FROM b WHERE t2 > 23.505 ORDER BY id", "4"),
        (
            "SELECT id FROM b WHERE t2 <= '00:00:23.504' ORDER BY id",
            "1;2;5",
        ),
        (
            "SELECT id FROM b WHERE '00:00:23.504' <= t2 ORDER BY id",
            "2;3;4",
        ),
        (
            "SELECT id FROM b WHERE t2 IN (23.505, '00:00:23.504') ORDER BY id",
            "",
        ),
        (
            "SELECT id FROM b WHERE t2 BETWEEN '00:00:23.504' AND 23.505 ORDER BY id",
            "2;3",
        ),
        ("SELECT id FROM b WHERE t2 <> 23.505 ORDER BY id", "1;2;4;5"),
        (
            "SELECT id FROM b WHERE dt0 = 20240229100023.5 ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM b WHERE dt0 < 20240229100023.5 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM b WHERE dt0 > 20240229100023.5 ORDER BY id",
            "3;5",
        ),
        (
            "SELECT id FROM b WHERE dt0 <= 20240229100023.4 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM b WHERE 20240229100023.4 <= dt0 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM b WHERE dt0 IN (20240229100023.5, 20240229100023.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE dt0 BETWEEN 20240229100023.4 AND 20240229100023.5 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE dt0 <> 20240229100023.5 ORDER BY id",
            "1;3;4;5",
        ),
        ("SELECT id FROM b WHERE dt0 = 20240229.5 ORDER BY id", "4"),
        ("SELECT id FROM b WHERE dt0 < 20240229.5 ORDER BY id", ""),
        (
            "SELECT id FROM b WHERE dt0 > 20240229.5 ORDER BY id",
            "1;2;3;5",
        ),
        ("SELECT id FROM b WHERE dt0 <= 20240229.4 ORDER BY id", "4"),
        (
            "SELECT id FROM b WHERE 20240229.4 <= dt0 ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM b WHERE dt0 IN (20240229.5, 20240229.4) ORDER BY id",
            "4",
        ),
        (
            "SELECT id FROM b WHERE dt0 BETWEEN 20240229.4 AND 20240229.5 ORDER BY id",
            "4",
        ),
        (
            "SELECT id FROM b WHERE dt0 <> 20240229.5 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM b WHERE dt2 = 20240229100023.505 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM b WHERE dt2 < 20240229100023.505 ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM b WHERE dt2 > 20240229100023.505 ORDER BY id",
            "5",
        ),
        (
            "SELECT id FROM b WHERE dt2 <= 20240229100023.504 ORDER BY id",
            "1;2;4",
        ),
        (
            "SELECT id FROM b WHERE 20240229100023.504 <= dt2 ORDER BY id",
            "2;3;5",
        ),
        (
            "SELECT id FROM b WHERE dt2 IN (20240229100023.505, 20240229100023.504) ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM b WHERE dt2 BETWEEN 20240229100023.504 AND 20240229100023.505 ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM b WHERE dt2 <> 20240229100023.505 ORDER BY id",
            "1;2;4;5",
        ),
        (
            "SELECT id FROM b WHERE ts0 = 20240229100023.5 ORDER BY id",
            "2",
        ),
        (
            "SELECT id FROM b WHERE ts0 < 20240229100023.5 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM b WHERE ts0 > 20240229100023.5 ORDER BY id",
            "3;5",
        ),
        (
            "SELECT id FROM b WHERE ts0 <= 20240229100023.4 ORDER BY id",
            "1;4",
        ),
        (
            "SELECT id FROM b WHERE 20240229100023.4 <= ts0 ORDER BY id",
            "1;2;3;5",
        ),
        (
            "SELECT id FROM b WHERE ts0 IN (20240229100023.5, 20240229100023.4) ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE ts0 BETWEEN 20240229100023.4 AND 20240229100023.5 ORDER BY id",
            "1;2",
        ),
        (
            "SELECT id FROM b WHERE ts0 <> 20240229100023.5 ORDER BY id",
            "1;3;4;5",
        ),
        (
            "SELECT id FROM b WHERE d = 20240228235959.5 ORDER BY id",
            "1",
        ),
        (
            "SELECT id FROM b WHERE d < 20240228235959.5 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM b WHERE d > 20240228235959.5 ORDER BY id",
            "2;4;5",
        ),
        (
            "SELECT id FROM b WHERE d <= 20240228235959.4 ORDER BY id",
            "3",
        ),
        (
            "SELECT id FROM b WHERE 20240228235959.4 <= d ORDER BY id",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM b WHERE d BETWEEN 20240228235959.4 AND 20240228235959.5 ORDER BY id",
            "1;3",
        ),
        (
            "SELECT id FROM b WHERE d <> 20240228235959.5 ORDER BY id",
            "2;3;4;5",
        ),
        (
            "SELECT id FROM b WHERE t0 > TIME'00:00:23.5' ORDER BY id",
            "2;3",
        ),
        (
            "SELECT id FROM b WHERE dt0 > '2024-02-29 10:00:23.5' ORDER BY id",
            "2;3;5",
        ),
        ("SELECT id FROM b WHERE t0 > 23 + 0.5 ORDER BY id", "3"),
        (
            "SELECT id FROM b WHERE t0 IN ('00:00:23.5', 10) ORDER BY id",
            "",
        ),
        ("SELECT id FROM p WHERE t0 = 23.5", "2"),
        ("SELECT id FROM p WHERE t0 > 23.5", "3"),
        (
            "SELECT id, t0 = 23.5, t0 < 23.5, dt0 = 20240229100023.5 FROM a ORDER BY t0 = 23.5, id",
            "6|NULL|NULL|NULL;1|0|1|0;3|0|0|0;4|0|1|0;5|0|1|0;2|1|0|1",
        ),
        (
            "SELECT x.id, y.id FROM a x JOIN b y ON x.t0 = 23.5 AND y.t0 = 23.4",
            "2|1",
        ),
        (
            "SELECT id FROM (SELECT id, MAX(t0) m FROM a GROUP BY id) q WHERE m = 23.5",
            "2",
        ),
        (
            "SELECT id FROM a x WHERE EXISTS (SELECT 1 FROM b y WHERE y.t0 = 23.5 AND y.id = x.id)",
            "2",
        ),
        (
            "SET @n = 23.5, @s = '00:00:23.5', @dt = 20240229100023.5, @d = 20240229.5",
            "OK 0",
        ),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE t0 > ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @n", "2;3"),
        ("EXECUTE s USING @s", "2;3"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE dt0 > ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @dt", "2;3;5"),
        ("EXECUTE s USING @d", "1;2;3;5"),
        (
            "PREPARE s FROM 'SELECT id FROM b WHERE dt0 = ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @d", "4"),
        ("SELECT id FROM a WHERE t0 = @n", ""),
        ("SET sql_mode = 'TIME_TRUNCATE_FRACTIONAL'", "OK 0"),
        ("SELECT id FROM a WHERE t0 = 23.5", "1"),
        ("SELECT id FROM b WHERE dt0 = 20240229100023.5", "1"),
        ("SET sql_mode = DEFAULT", "OK 0"),
        (
            "CREATE TABLE g (t TIME, x INT AS (t = 23.5), y INT AS (t = 23.5) STORED, CHECK (t <> 30.5))",
            "OK 0",
        ),
        (
            "INSERT INTO g (t) VALUES ('00:00:24'), ('00:00:23')",
            "OK 2",
        ),
        ("SELECT * FROM g ORDER BY t", "00:00:23|0|0;00:00:24|1|1"),
        ("INSERT INTO g (t) VALUES ('00:00:31')", "E3819"),
        ("UPDATE b SET id = id + 10 WHERE t0 = 23.5", "OK 1"),
        ("DELETE FROM b WHERE dt0 <= 20240229100022.5", "OK 2"),
        ("SELECT id FROM b ORDER BY id", "3;5;6;12"),
        (
            "SET @d = 20240229.5, @e = 20240229.4, @f = 20240229.5e0, @g = 240229.5",
            "OK 0",
        ),
        ("PREPARE s FROM 'SELECT id FROM a WHERE d = ?'", "OK 0"),
        ("EXECUTE s USING @d", "1"),
        ("EXECUTE s USING @f", "1"),
        ("EXECUTE s USING @g", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d < ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @d", "3"),
        ("EXECUTE s USING @g", "3"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d >= ? ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @d", "1;2;4;5"),
        ("EXECUTE s USING @g", "1;2;4;5"),
        ("PREPARE s FROM 'SELECT id FROM a WHERE d IN (?)'", "OK 0"),
        ("EXECUTE s USING @d", "1"),
        ("EXECUTE s USING @f", "1"),
        ("EXECUTE s USING @g", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d IN (?, ?)'",
            "OK 0",
        ),
        ("EXECUTE s USING @d, @e", "1"),
        ("EXECUTE s USING @f, @d", "1"),
        ("EXECUTE s USING @g, @g", "1"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d NOT IN (?, ?) ORDER BY id'",
            "OK 0",
        ),
        ("EXECUTE s USING @d, @e", "2;3;4;5"),
        (
            "PREPARE s FROM 'SELECT id FROM a WHERE d BETWEEN ? AND ?'",
            "OK 0",
        ),
        ("EXECUTE s USING @d, @e", "1"),
        ("EXECUTE s USING @g, @g", "1"),
    ]);
}

#[test]
fn bits_in_sorted_group_concats() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, b BIT(5), u INT UNSIGNED)",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,31,3),(2,7,31,4),(3,8,1,5),(4,NULL,2,6),(5,9,49 & 31,7)",
            "OK 5",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, i) ORDER BY id)) FROM t",
            "312C33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, i) ORDER BY id)) FROM t GROUP BY id > 2",
            "312C3331;312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(COALESCE(i, b) ORDER BY id)) FROM t",
            "312C372C382C322C39",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(COALESCE(b, i) ORDER BY id)) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(b ORDER BY id)) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, NULL) ORDER BY id)) FROM t",
            "33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(CASE WHEN i > 5 THEN b ELSE i END ORDER BY id)) FROM t",
            "312C33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(DISTINCT IF(i > 5, b, i) ORDER BY id)) FROM t",
            "312C33312C3137",
        ),
        (
            "SELECT HEX(CONCAT(IF(i > 5, b, i))) FROM t ORDER BY id",
            "31;1F;01;NULL;11",
        ),
        (
            "SELECT IF(i > 5, b, i) + 0 FROM t ORDER BY id",
            "1;31;1;NULL;17",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(i, IF(i > 5, b, i) ORDER BY id)) FROM t",
            "31312C3733312C38312C393137",
        ),
        (
            "SELECT HEX(MAX(IF(i > 5, b, i))), HEX(MIN(IF(i > 5, b, i))) FROM t",
            "1F|1",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(DISTINCT b)) FROM t",
            "312C322C31372C3331",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(DISTINCT b ORDER BY id DESC)) FROM t",
            "31372C322C312C3331",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(DISTINCT COALESCE(b, 1) ORDER BY 1)) FROM t",
            "312C322C31372C3331",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, i))) FROM t",
            "312C33312C312C3137",
        ),
        (
            "SELECT id > 2, HEX(GROUP_CONCAT(b)), HEX(GROUP_CONCAT(DISTINCT b)) FROM t GROUP BY id > 2 ORDER BY 1",
            "0|1F2C1F|3331;1|012C022C11|312C322C3137",
        ),
    ]);
}

#[test]
fn choices_of_bits_and_dates_next_to_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, i INT, b BIT(5), d DATE, s VARCHAR(5))",
            "OK 0",
        ),
        (
            "INSERT INTO t VALUES (1,1,31,'2024-01-01','a'),(2,7,31,'2024-01-01','b'),(3,8,1,'2024-01-01','c'),(4,NULL,2,'2024-01-01','d'),(5,9,49 & 31,'2024-01-01','e')",
            "OK 5",
        ),
        ("SELECT HEX(GROUP_CONCAT(b)) FROM t", "1F2C1F2C012C022C11"),
        (
            "SELECT HEX(GROUP_CONCAT(COALESCE(b, 1))) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(COALESCE(b, b))) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, NULL))) FROM t",
            "33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, b))) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, i))) FROM t",
            "312C33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(CASE WHEN i > 5 THEN b END)) FROM t",
            "33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(CASE WHEN i > 5 THEN b ELSE i END)) FROM t",
            "312C33312C312C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IFNULL(b, i))) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, s))) FROM t",
            "612C1F2C012C642C11",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(IF(i > 5, b, s) ORDER BY id)) FROM t",
            "612C1F2C012C642C11",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(NULLIF(b, 1))) FROM t",
            "33312C33312C322C3137",
        ),
        (
            "SELECT HEX(GROUP_CONCAT(GREATEST(b, 1))) FROM t",
            "33312C33312C312C322C3137",
        ),
        (
            "SELECT HEX(CONCAT(IF(i > 5, b, NULL))) FROM t",
            "NULL;1F;01;NULL;11",
        ),
        (
            "SELECT HEX(CONCAT(IFNULL(b, i))) FROM t",
            "3331;3331;31;32;3137",
        ),
        (
            "SELECT id FROM t WHERE GREATEST(d, 5) IN (20240101)",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE GREATEST(d, 5) IN (20240101, 7)",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE GREATEST(d, 5) BETWEEN 20240101 AND 20240102",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE GREATEST(d, '2023-01-01') IN (20240101)",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE LEAST(d, '2025-01-01') BETWEEN 20240101 AND 20240102",
            "1;2;3;4;5",
        ),
        (
            "SELECT id FROM t WHERE LEAST(d, d) IN (20240101)",
            "1;2;3;4;5",
        ),
    ]);
}

#[test]
fn extrema_of_dates_next_to_numbers() {
    check(&[
        (
            "CREATE TABLE t (id INT PRIMARY KEY, d DATE, y YEAR)",
            "OK 0",
        ),
        ("INSERT INTO t VALUES (1, '2024-01-01', 2024)", "OK 1"),
        ("SELECT GREATEST(d, 5) = 20240101 FROM t", "1"),
        ("SELECT 20240101 = GREATEST(d, 5) FROM t", "1"),
        ("SELECT GREATEST(d, 5) >= 20240101 FROM t", "1"),
        ("SELECT GREATEST(d, 5) <=> 20240101 FROM t", "1"),
        ("SELECT GREATEST(d, 5) IN (20240101) FROM t", "1"),
        (
            "SELECT GREATEST(d, 5) BETWEEN 20240101 AND 20240101 FROM t",
            "1",
        ),
        ("SELECT GREATEST(d, 5) = '20240101' FROM t", "0"),
        ("SELECT GREATEST(d, 5) = '2024-01-01' FROM t", "1"),
        ("SELECT GREATEST(d, 5) = d FROM t", "1"),
        ("SELECT id FROM t WHERE GREATEST(d, 5) = 20240101", "1"),
        ("SELECT GREATEST(d, 5) + 0 = 20240101 FROM t", "1"),
        ("SELECT GREATEST(d, 5) = 20240101.0 FROM t", "1"),
    ]);
}
