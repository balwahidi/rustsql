#![forbid(unsafe_code)]

//! Numbers are read, computed, stored, dumped and re-imported as MySQL 8.4.9 does.
//! Every expected value here was taken from a MySQL 8.4.9 server.

use rustsql::types::ColumnType;
use rustsql::{QueryOutput, Session, Value, export_logical_sql, import_logical_sql};

fn exec_ok(session: &mut Session, sql: &str) {
    session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"));
}

fn query(session: &mut Session, sql: &str) -> (Vec<rustsql::types::ColumnMeta>, Vec<Vec<Value>>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows } => (columns, rows),
        QueryOutput::Exec { .. } => panic!("expected rows for: {sql}"),
    }
}

/// Every row as `|`-joined text, the way the text protocol sends it.
fn rows(session: &mut Session, sql: &str) -> Vec<String> {
    query(session, sql)
        .1
        .iter()
        .map(|row| {
            row.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

fn one(session: &mut Session, sql: &str) -> String {
    let out = rows(session, sql);
    assert_eq!(out.len(), 1, "expected 1 row for: {sql}");
    out[0].clone()
}

fn errno(session: &mut Session, sql: &str) -> u16 {
    session
        .execute_one(sql)
        .expect_err(&format!("expected an error for: {sql}"))
        .errno
}

#[test]
fn exponent_literals_are_doubles() {
    let mut s = Session::new();
    for (sql, text) in [
        ("SELECT 1e3", "1000"),
        ("SELECT 1E+3", "1000"),
        ("SELECT 1.e3", "1000"),
        ("SELECT .5e1", "5"),
        ("SELECT 1.5e-3", "0.0015"),
        ("SELECT -2.5E-20", "-2.5e-20"),
        ("SELECT 1e10", "10000000000"),
        ("SELECT 1e20", "1e20"),
        ("SELECT 1e-400", "0"),
        ("SELECT 2 * 1e3", "2000"),
    ] {
        let (columns, out) = query(&mut s, sql);
        assert_eq!(out[0][0].to_string(), text, "{sql}");
        assert!(matches!(out[0][0], Value::Float(_)), "{sql}: {out:?}");
        assert_eq!(columns[0].col_type, ColumnType::Double, "{sql}");
    }
    assert_eq!(query(&mut s, "SELECT 1e3").0[0].name, "1e3");

    exec_ok(&mut s, "CREATE TABLE u (price INT)");
    exec_ok(&mut s, "INSERT INTO u VALUES (7)");
    exec_ok(&mut s, "INSERT INTO u SELECT price * 1e3 FROM u");
    exec_ok(&mut s, "INSERT INTO u VALUES (1e3), ('2.5e2')");
    assert_eq!(
        rows(&mut s, "SELECT price FROM u ORDER BY price"),
        ["7", "250", "1000", "7000"]
    );

    assert_eq!(errno(&mut s, "SELECT 1e400"), 1367);
    assert_eq!(errno(&mut s, "SELECT 1e+"), 1064);
}

#[test]
fn digits_running_into_letters_are_names() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE 1ea (1e INT, 1end INT)");
    exec_ok(&mut s, "INSERT INTO 1ea VALUES (1, 2)");
    assert_eq!(one(&mut s, "SELECT 1e, 1end FROM 1ea"), "1|2");
    assert_eq!(one(&mut s, "SELECT 1ea.1e FROM 1ea"), "1");

    exec_ok(&mut s, "CREATE TABLE t (`1e3` INT)");
    exec_ok(&mut s, "INSERT INTO t VALUES (5)");
    assert_eq!(one(&mut s, "SELECT t.1e3 FROM t"), "5");

    let (columns, out) = query(&mut s, "SELECT 1e3end");
    assert_eq!(columns[0].name, "end");
    assert_eq!(out[0][0].to_string(), "1000");
    // `0x1e3` is still a hexadecimal literal.
    assert_eq!(one(&mut s, "SELECT HEX(0x1e3)"), "01E3");
}

#[test]
fn doubles_survive_literal_storage_dump_and_import() {
    let values = [
        "0.1",
        "2.5e-20",
        "-2.5e-20",
        "123456789.12345679",
        "1234567890123456.8",
        "1e39",
        "1e15",
        "100000000000000",
        "1.7976931348623157e308",
        "-1.7976931348623157e308",
        "5e-324",
        "0.000000000000001",
        "1e-16",
        "0.3333333333333333",
        "1.8446744073709552e19",
        "0",
    ];
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE d (id INT PRIMARY KEY, v DOUBLE, f FLOAT)",
    );
    for (id, v) in values.iter().enumerate() {
        // Once as a bare literal, once through a numeric string.
        exec_ok(
            &mut s,
            &format!(
                "INSERT INTO d VALUES ({id}, {v}, 0), ({}, '{v}', 0)",
                id + 100
            ),
        );
        for row in rows(
            &mut s,
            &format!("SELECT v FROM d WHERE id IN ({id}, {})", id + 100),
        ) {
            assert_eq!(&row, v);
        }
        assert_eq!(one(&mut s, &format!("SELECT {v}")), *v);
    }
    exec_ok(
        &mut s,
        "INSERT INTO d VALUES (200, 0, 123456789), (201, 0, 0.1), (202, 0, 3.4028234e38), \
         (203, 0, 16777217), (204, 0, 9.999999e-20)",
    );
    let floats = "SELECT f FROM d WHERE id >= 200 ORDER BY id";
    let shown = rows(&mut s, floats);
    assert_eq!(
        shown,
        ["123457000", "0.1", "3.40282e38", "16777200", "1e-19"]
    );
    let exact = |s: &mut Session| query(s, "SELECT v, f FROM d ORDER BY id").1;
    let before = exact(&mut s);

    let dump = s.with_catalog_mut(export_logical_sql).expect("dump");
    let mut copy = Session::new();
    import_logical_sql(&mut copy, &dump).expect("import");
    assert_eq!(exact(&mut copy), before, "dump:\n{dump}");
    assert_eq!(rows(&mut copy, floats), shown);

    // A dumped default must read back unchanged too.
    exec_ok(
        &mut s,
        "CREATE TABLE dd (id INT, v DOUBLE DEFAULT 2.5e-20, f FLOAT DEFAULT 16777217)",
    );
    let dump = s.with_catalog_mut(export_logical_sql).expect("dump");
    let mut copy = Session::new();
    import_logical_sql(&mut copy, &dump).expect("import");
    exec_ok(&mut copy, "INSERT INTO dd (id) VALUES (1)");
    let got = query(&mut copy, "SELECT v, f FROM dd").1;
    assert_eq!(
        got[0],
        [Value::Float(2.5e-20), Value::Float32(16_777_216.0)]
    );
}

#[test]
fn doubles_as_strings_and_integers() {
    let mut s = Session::new();
    assert_eq!(one(&mut s, "SELECT CONCAT(1e20)"), "1e20");
    assert_eq!(one(&mut s, "SELECT LENGTH(1e20)"), "4");
    assert_eq!(one(&mut s, "SELECT CAST(1e3 AS CHAR)"), "1000");
    assert_eq!(
        one(&mut s, "SELECT CONCAT(-1.2345678901234567e-300)"),
        "-1.23456789012346e-300"
    );
    // A DOUBLE becomes an integer by rounding half to even; a DECIMAL rounds half away.
    assert_eq!(
        one(
            &mut s,
            "SELECT CAST(2.5e0 AS SIGNED), CAST(3.5e0 AS SIGNED), CAST(2.5 AS SIGNED), \
             ROUND(2.5e0), ROUND(2.5), ROUND(-25e0, -1)"
        ),
        "2|4|3|2|3|-20"
    );
    exec_ok(&mut s, "CREATE TABLE t (i INT, v VARCHAR(5))");
    exec_ok(
        &mut s,
        "INSERT INTO t VALUES (2.5e0, 123456.789e0), ('12.5', 1e0 / 3e0)",
    );
    assert_eq!(rows(&mut s, "SELECT i, v FROM t"), ["2|1.2e5", "13|0.333"]);
    // A column keeps every digit as a string; a computed DOUBLE is shortened to 22 characters.
    exec_ok(&mut s, "CREATE TABLE c (d DOUBLE, v VARCHAR(40))");
    exec_ok(
        &mut s,
        "INSERT INTO c (d) VALUES (-1.2345678901234568e-300)",
    );
    exec_ok(&mut s, "UPDATE c SET v = d");
    assert_eq!(
        one(
            &mut s,
            "SELECT CONCAT(d), CAST(d AS CHAR), v, LENGTH(d), CONCAT(d * 1), LENGTH(d * 1) FROM c"
        ),
        "-1.2345678901234568e-300|-1.2345678901234568e-300|-1.2345678901234568e-300|24|\
         -1.23456789012346e-300|22"
    );
    exec_ok(&mut s, "CREATE TABLE w (v VARCHAR(2))");
    assert_eq!(errno(&mut s, "INSERT INTO w VALUES (1e20)"), 1406);
    for sql in [
        "SELECT 1e308 * 10",
        "SELECT 1e308 + 1e308",
        "SELECT 1e308 / 1e-10",
    ] {
        assert_eq!(errno(&mut s, sql), 1690, "{sql}");
    }
}

#[test]
fn decimal_division_keeps_hidden_digits() {
    let mut s = Session::new();
    for (sql, text) in [
        ("SELECT 2/3*100", "66.6667"),
        ("SELECT 1/7*7000", "1000.0000"),
        ("SELECT 1/3*3", "1.0000"),
        ("SELECT 1/3*3 = 1", "0"),
        ("SELECT 1/3*3 < 1", "1"),
        ("SELECT 1/3", "0.3333"),
        ("SELECT 1.0/3*1e12", "333333333000"),
        ("SELECT 1/3.000000000*1000000000000", "333333333333.3333"),
        (
            "SELECT 1.000000000/3*1000000000000000000",
            "333333333333333333.0000000000000",
        ),
        (
            "SELECT 1/3/3/3/3/3/3/3/3",
            "0.000152415790123456790123456790",
        ),
        ("SELECT ROUND(1/3, 10)", "0.3333"),
        ("SELECT ROUND(2/3, 6) * 1000000000", "666700000.0000"),
        ("SELECT FLOOR(1/3*3)", "0"),
        ("SELECT CEIL(1/3*3)", "1"),
        ("SELECT ABS(-1/3) * 3000000000", "999999999.0000"),
        ("SELECT CAST(1/3 AS DECIMAL(30,18))", "0.333333333000000000"),
        // A computed zero keeps no hidden digits.
        (
            "SELECT (1 + 0/7) / 3 * 1000000000000000000",
            "333333333000000000.00000000",
        ),
        // `%` stays exact when the aligned dividend is wider than the result.
        (
            "SELECT 9223372036854775807 % 0.000000000000000000000007",
            "0.000000000000000000000000",
        ),
        ("SELECT CONCAT(1/3)", "0.3333"),
        ("SELECT CAST(1/3 AS CHAR)", "0.3333"),
    ] {
        assert_eq!(one(&mut s, sql), text, "{sql}");
    }

    exec_ok(
        &mut s,
        "CREATE TABLE t (d DECIMAL(30,18), f DOUBLE, i INT, v VARCHAR(20))",
    );
    exec_ok(&mut s, "INSERT INTO t VALUES (1/3, 1/3, 1/3, 1/3)");
    assert_eq!(
        one(&mut s, "SELECT d, f, i, v FROM t"),
        "0.333333333000000000|0.333333333|0|0.333333333"
    );
    exec_ok(&mut s, "UPDATE t SET d = 2/3");
    assert_eq!(one(&mut s, "SELECT d FROM t"), "0.666666666000000000");

    exec_ok(&mut s, "CREATE TABLE q (a INT, b INT)");
    exec_ok(&mut s, "INSERT INTO q VALUES (1, 3), (1, 3), (1, 3)");
    assert_eq!(one(&mut s, "SELECT SUM(a/b) FROM q"), "1.0000");
    assert_eq!(
        one(&mut s, "SELECT SUM(a/b) * 1000000000000 FROM q"),
        "999999999000.0000"
    );
    assert_eq!(one(&mut s, "SELECT AVG(a/b) FROM q"), "0.33333333");
    exec_ok(&mut s, "SET @x = 1/3");
    assert_eq!(one(&mut s, "SELECT @x"), "0.333333333");
}

#[test]
fn sum_and_avg_of_exact_numbers_are_decimal() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (i INT, b BIGINT, u BIGINT UNSIGNED, d DECIMAL(10,2), f FLOAT)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO t VALUES (1, 9223372036854775807, 18446744073709551615, 1.00, 1), \
         (2, 9223372036854775807, 18446744073709551615, 2.00, 2), (2, 1, 1, 2.00, 2)",
    );
    assert_eq!(
        one(&mut s, "SELECT AVG(i), AVG(d), AVG(f), SUM(f) FROM t"),
        "1.6667|1.666667|1.6666666666666667|5"
    );
    assert_eq!(
        one(&mut s, "SELECT SUM(i), SUM(b), SUM(u), AVG(b) FROM t"),
        "5|18446744073709551615|36893488147419103231|6148914691236517205.0000"
    );
    let (columns, _) = query(
        &mut s,
        "SELECT SUM(i), AVG(i), SUM(d), AVG(d), AVG(f) FROM t",
    );
    let types: Vec<ColumnType> = columns.iter().map(|c| c.col_type).collect();
    let decimal = |precision, scale| ColumnType::Decimal { precision, scale };
    assert_eq!(
        types,
        [
            decimal(32, 0),
            decimal(14, 4),
            decimal(32, 2),
            decimal(14, 6),
            ColumnType::Double
        ]
    );
    assert_eq!(
        rows(
            &mut s,
            "SELECT SUM(i) OVER (), AVG(i) OVER () FROM t LIMIT 1"
        ),
        ["5|1.6667"]
    );
    let (columns, _) = query(&mut s, "SELECT SUM(b) OVER (), AVG(b) OVER () FROM t");
    assert_eq!(columns[0].col_type, decimal(38, 0));
    assert_eq!(columns[1].col_type, decimal(23, 4));
    assert_eq!(
        rows(
            &mut s,
            "SELECT i, AVG(i) FROM t GROUP BY i HAVING AVG(i) > 1.5"
        ),
        ["2|2.0000"]
    );
    // FLOOR/CEIL of a short or computed DECIMAL stays an integer.
    let (columns, _) = query(&mut s, "SELECT CEIL(COUNT(*) / 10), FLOOR(1.5) FROM t");
    assert!(
        columns.iter().all(|c| c.col_type == ColumnType::BigInt),
        "{columns:?}"
    );
    // Arithmetic on FLOAT columns is DOUBLE, not BIGINT.
    let (columns, _) = query(&mut s, "SELECT f + 1, f * 2, f - i, -f FROM t");
    assert!(
        columns.iter().all(|c| c.col_type == ColumnType::Double),
        "{columns:?}"
    );
}

#[test]
fn integers_above_i64_are_unsigned() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (u BIGINT UNSIGNED, d DECIMAL(20,0), v VARCHAR(30))",
    );
    exec_ok(
        &mut s,
        "INSERT INTO t VALUES (18446744073709551615, 18446744073709551615, 18446744073709551615)",
    );
    assert_eq!(
        one(&mut s, "SELECT u, d, v FROM t"),
        "18446744073709551615|18446744073709551615|18446744073709551615"
    );
    let (columns, out) = query(&mut s, "SELECT 18446744073709551615, 9223372036854775808");
    assert_eq!(out[0], [Value::UInt(u64::MAX), Value::UInt(1 << 63)]);
    assert!(
        columns
            .iter()
            .all(|c| c.col_type == ColumnType::BigIntUnsigned)
    );
    assert_eq!(
        one(&mut s, "SELECT -9223372036854775808, -18446744073709551615"),
        "-9223372036854775808|-18446744073709551615"
    );
    assert_eq!(
        one(
            &mut s,
            "SELECT 18446744073709551616, 9223372036854775808 % 10"
        ),
        "18446744073709551616|8"
    );
    assert_eq!(
        one(
            &mut s,
            "SELECT 9223372036854775808 % 18446744073709551615, MOD(18446744073709551615, -7), \
             -7 % 18446744073709551615"
        ),
        "9223372036854775808|1|-7"
    );
    assert_eq!(
        one(&mut s, "SELECT 0.000000000000000000000000000000000001"),
        "0.000000000000000000000000000000000001"
    );
    exec_ok(&mut s, "SET @x = 18446744073709551615");
    assert_eq!(one(&mut s, "SELECT @x"), "18446744073709551615");
    for sql in [
        "SELECT 18446744073709551615 + 1",
        "SELECT 9223372036854775807 + 1",
        "SELECT 9223372036854775808 * 2",
        "SELECT -9223372036854775808 - 1",
        "SELECT ABS(-9223372036854775808)",
        "SELECT u + 1 FROM t",
    ] {
        assert_eq!(errno(&mut s, sql), 1690, "{sql}");
    }
}
