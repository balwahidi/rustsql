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
    assert_eq!(columns[0].col_type, decimal(41, 0));
    assert_eq!(columns[1].col_type, decimal(23, 4));
    assert_eq!(
        rows(
            &mut s,
            "SELECT i, AVG(i) FROM t GROUP BY i HAVING AVG(i) > 1.5"
        ),
        ["2|2.0000"]
    );
    // FLOOR/CEIL of a short DECIMAL is an integer.
    let (columns, _) = query(
        &mut s,
        "SELECT CEIL(COUNT(*) / 10), FLOOR(1.5), CEIL(AVG(i)) FROM t",
    );
    let types: Vec<ColumnType> = columns.iter().map(|c| c.col_type).collect();
    assert_eq!(
        types,
        [decimal(21, 0), ColumnType::BigInt, ColumnType::BigInt]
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

/// Prepares `sql` and executes it with `values`, which are SQL literals.
fn execute(session: &mut Session, sql: &str, values: &[&str]) -> Vec<String> {
    exec_ok(
        session,
        &format!("PREPARE p FROM '{}'", sql.replace('\'', "''")),
    );
    execute_again(session, values)
}

fn execute_again(session: &mut Session, values: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    for (i, value) in values.iter().enumerate() {
        exec_ok(session, &format!("SET @p{i} = {value}"));
        names.push(format!("@p{i}"));
    }
    let sql = format!("EXECUTE p USING {}", names.join(", "));
    match session.execute_one(&sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect(),
        Ok(QueryOutput::Exec { .. }) => Vec::new(),
        Err(err) => panic!("{sql}: {err}"),
    }
}

/// MySQL gives a parameter a type when it prepares the statement and reads a bound string as
/// that type, so the arithmetic is exact. It prints such results with 30 fraction digits; here
/// they keep the digits of the operands, and the values are the same.
#[test]
fn a_string_bound_to_a_parameter_is_read_as_the_type_of_its_place() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, b BIGINT, u BIGINT UNSIGNED, d DECIMAL(10,2), \
         big DECIMAL(30,2), f DOUBLE, s VARCHAR(20))",
    );
    exec_ok(
        &mut s,
        "INSERT INTO t VALUES (1, 5, 7, 2.50, 12345678901234567890.12, 1.5, '3.5')",
    );
    for (sql, values, expected) in [
        // Half-way cases are rounded as decimals, not as doubles.
        (
            "SELECT (? + ?) - ROUND(?, ?)",
            &["'1.00'", "10", "'5.25'", "1"][..],
            "5.70",
        ),
        (
            "SELECT COALESCE(ROUND(?, ?), d) FROM t",
            &["'2.50'", "0"],
            "3.00",
        ),
        (
            "SELECT TRUNCATE(?, ?), ROUND(?)",
            &["'1.29'", "1", "'2.5'"],
            "1.2|3",
        ),
        // More digits than a double has.
        (
            "SELECT big + ?, ? + big FROM t",
            &["'0.01'", "'1'"],
            "12345678901234567890.13|12345678901234567891.12",
        ),
        (
            "SELECT b + ?, u + ? FROM t",
            &["'9007199254740993'", "'18446744073709551600'"],
            "9007199254740998|18446744073709551607",
        ),
        (
            "SELECT b * ?, b - ? FROM t",
            &["'1.5'", "'0.25'"],
            "7.5|4.75",
        ),
        (
            "SELECT ? / 3, ? / id FROM t",
            &["'1.10'", "'1.10'"],
            "0.366666666|1.100000000",
        ),
        (
            "SELECT ? MOD 3, MOD(?, 2), ? DIV 2 FROM t",
            &["'2.50'", "'2.50'", "'5'"],
            "2.50|0.50|2",
        ),
        (
            "SELECT SUM(d) + COUNT(*) * ?, SUM(d * ?) FROM t",
            &["'1.10'", "'1.10'"],
            "3.60|2.7500",
        ),
        (
            "SELECT GREATEST(d, ?), CASE WHEN id THEN ? ELSE d END FROM t",
            &["'2.75'", "'1.5'"],
            "2.75|1.5",
        ),
        (
            "SELECT id FROM t WHERE d = ? + 0 AND ? + 0 < big",
            &["'2.5'", "'0.01'"],
            "1",
        ),
        // A number that is bound keeps its own type.
        ("SELECT b + ?, d + ? FROM t", &["1.5e0", "1.5e0"], "6.5|4"),
        ("SELECT b + ?, d + ? FROM t", &["2", "2"], "7|4.50"),
        // These places give no exact type: MySQL computes with doubles or takes the text.
        (
            "SELECT ? + ?, ABS(?), ? + s, ? + f FROM t",
            &["'1.10'", "'1.10'", "'1.10'", "'1.10'", "'1.10'"],
            "2.2|1.1|4.6|2.6",
        ),
        (
            "SELECT CONCAT(?), ?, IFNULL(s, ?) FROM t",
            &["'1.10'", "'1.10'", "'1.10'"],
            "1.10|1.10|3.5",
        ),
    ] {
        assert_eq!(execute(&mut s, sql, values), [expected], "{sql} {values:?}");
    }
    // The type belongs to the statement: every execution uses it.
    execute(
        &mut s,
        "SELECT COALESCE(ROUND(?, ?), d) FROM t",
        &["1.50", "0"],
    );
    assert_eq!(execute_again(&mut s, &["'2.50'", "0"]), ["3.00"]);
    assert_eq!(execute_again(&mut s, &["'5.25'", "1"]), ["5.30"]);
    // Statements that write.
    execute(
        &mut s,
        "UPDATE t SET big = big - ?, d = d + ?, s = CONCAT(s, ?) WHERE id = ?",
        &["'0.01'", "'0.01'", "'1.00'", "'1'"],
    );
    execute(
        &mut s,
        "INSERT INTO t (id, b, d) VALUES (? + 1, ? * 2, ? - 1)",
        &["1", "'9007199254740993'", "'1.10'"],
    );
    execute(
        &mut s,
        "INSERT INTO t (id, big) VALUES (?, 1) ON DUPLICATE KEY UPDATE big = big + ?",
        &["1", "'0.02'"],
    );
    execute(&mut s, "DELETE FROM t WHERE big = ? + 1", &["'1'"]);
    assert_eq!(
        rows(&mut s, "SELECT id, b, d, big, s FROM t"),
        [
            "1|5|2.51|12345678901234567890.13|3.51.00",
            "2|18014398509481986|0.10|NULL|NULL"
        ]
    );
}

fn warnings(session: &Session) -> Vec<String> {
    session
        .last_warnings()
        .iter()
        .map(|w| format!("{} {}", w.code, w.message))
        .collect()
}

#[test]
fn a_cast_reads_the_number_at_the_start_of_a_string() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(40), b VARBINARY(20), j JSON)",
    );
    exec_ok(
        &mut s,
        r#"INSERT INTO t VALUES (1, '12abc', '12x', '"12abc"'), (2, '', '', '""'),
           (3, ' 7 ', ' 7', '"7"'), (4, 'abc', 'abc', '[1]'), (5, '-3.7x', '-3.7', '-3.7'),
           (6, '1e3', '1e3', '1e3'), (7, '99999999999999999999', '9', 'true'),
           (8, '18446744073709551615', '1', '18446744073709551615'), (9, NULL, NULL, NULL)"#,
    );
    for (sql, expected) in [
        ("CAST(v AS SIGNED)", "12 0 7 0 -3 1 -1 -1 NULL"),
        (
            "CAST(v AS UNSIGNED)",
            "12 0 7 0 18446744073709551613 1 18446744073709551615 18446744073709551615 NULL",
        ),
        (
            "CAST(v AS DECIMAL(10,2))",
            "12.00 0.00 7.00 0.00 -3.70 1000.00 99999999.99 99999999.99 NULL",
        ),
        (
            "CAST(v AS DOUBLE)",
            "12 0 7 0 -3.7 1000 1e20 1.8446744073709552e19 NULL",
        ),
        // A binary string is text, only a literal such as 0x41 is a number.
        ("CAST(b AS SIGNED)", "12 0 7 0 -3 1 9 1 NULL"),
        (
            "CAST(b AS DECIMAL(6,1))",
            "12.0 0.0 7.0 0.0 -3.7 1000.0 9.0 1.0 NULL",
        ),
        ("CAST(j AS SIGNED)", "12 0 7 0 -4 1000 1 -1 NULL"),
        (
            "CAST(j AS DOUBLE)",
            "12 0 7 0 -3.7 1000 1 1.8446744073709552e19 NULL",
        ),
    ] {
        let sql = format!("SELECT {sql} FROM t ORDER BY id");
        assert_eq!(rows(&mut s, &sql).join(" "), expected, "{sql}");
    }
    assert_eq!(
        rows(
            &mut s,
            "SELECT v FROM t WHERE id < 6 ORDER BY CAST(v AS SIGNED), id"
        ),
        ["-3.7x", "", "abc", " 7 ", "12abc"]
    );
    for (sql, expected, warned) in [
        (
            "SELECT CAST('5x' AS SIGNED)",
            "5",
            vec!["1292 Truncated incorrect INTEGER value: '5x'"],
        ),
        (
            "SELECT CAST('' AS DECIMAL(5,2))",
            "0.00",
            vec!["1292 Truncated incorrect DECIMAL value: ''"],
        ),
        ("SELECT CAST('' AS DOUBLE)", "0", vec![]),
        (
            "SELECT CAST('x' AS DOUBLE)",
            "0",
            vec!["1292 Truncated incorrect DOUBLE value: 'x'"],
        ),
        (
            "SELECT CAST('-1' AS UNSIGNED)",
            "18446744073709551615",
            vec!["1105 Cast to unsigned converted negative integer to its positive complement"],
        ),
        (
            "SELECT CAST(0x41 AS SIGNED), CAST(x'35' AS DOUBLE)",
            "65|53",
            vec![],
        ),
        ("SELECT CAST(UNHEX('3132') AS SIGNED)", "12", vec![]),
        // Numbers that do not fit give the nearest one that does.
        ("SELECT CAST(18446744073709551615 AS SIGNED)", "-1", vec![]),
        (
            "SELECT CAST(1e20 AS SIGNED), CAST(-1.5 AS UNSIGNED)",
            "9223372036854775807|18446744073709551614",
            vec![],
        ),
        (
            "SELECT CAST(-99999999999999999999 AS SIGNED)",
            "-9223372036854775808",
            vec!["1292 Truncated incorrect DECIMAL value: '-99999999999999999999'"],
        ),
        (
            "SELECT CAST(-1234.5 AS DECIMAL(5,2))",
            "-999.99",
            vec!["1264 Out of range value for column '' at row 1"],
        ),
        // A time is the number with the digits of its parts.
        (
            "SELECT CAST(TIME'-10:11:12.6' AS SIGNED), CAST(TIME'10:59:59.6' AS SIGNED), \
             CAST(TIME'-10:11:12.6' AS DOUBLE), CAST(TIME'-00:00:12.6' AS DECIMAL(9,1))",
            "-101113|110000|-101112.6|-12.6",
            vec![],
        ),
        (
            "SELECT CAST(j AS SIGNED) FROM t WHERE id = 1",
            "12",
            vec!["3156 Invalid JSON value for CAST to INTEGER from column j at row 1"],
        ),
    ] {
        assert_eq!(one(&mut s, sql), expected, "{sql}");
        assert_eq!(warnings(&s), warned, "{sql}");
    }
    // The result of a computation is an error, a value that is only passed on is not.
    exec_ok(&mut s, "CREATE TABLE f (f DOUBLE)");
    exec_ok(&mut s, "INSERT INTO f VALUES (1e20)");
    for (operand, fits) in [
        ("1e20", true),
        ("f", true),
        ("IF(1, f, 2)", true),
        ("CASE WHEN 1 THEN f END", true),
        ("(SELECT f)", true),
        ("-f", false),
        ("f + 0", false),
        ("ROUND(f)", false),
        ("COALESCE(f, 1)", false),
        ("CAST(f AS DOUBLE)", false),
        ("SUM(f)", false),
        ("AVG(f)", false),
    ] {
        for target in ["SIGNED", "UNSIGNED"] {
            let sql = format!("SELECT CAST({operand} AS {target}) FROM f");
            if fits {
                assert_eq!(one(&mut s, &sql), "9223372036854775807", "{sql}");
            } else {
                assert_eq!(errno(&mut s, &sql), 1690, "{sql}");
            }
        }
    }
    // A statement that writes in strict mode fails instead.
    exec_ok(&mut s, "CREATE TABLE n (a INT, d DECIMAL(5,2))");
    for (sql, code) in [
        ("INSERT INTO n (a) VALUES (CAST('12abc' AS SIGNED))", 1292),
        (
            "INSERT INTO n (a) SELECT CAST(v AS SIGNED) FROM t WHERE id = 2",
            1292,
        ),
        (
            "INSERT INTO n (a) SELECT CAST(j AS SIGNED) FROM t WHERE id = 1",
            3156,
        ),
        (
            "INSERT INTO n (d) VALUES (CAST(1234.5 AS DECIMAL(5,2)))",
            1264,
        ),
        ("UPDATE t SET v = 'z' WHERE CAST(v AS SIGNED) = 12", 1292),
        ("DELETE FROM t WHERE CAST(v AS SIGNED) = 0", 1292),
    ] {
        assert_eq!(errno(&mut s, sql), code, "{sql}");
    }
    assert_eq!(
        one(&mut s, "SELECT COUNT(*) FROM t WHERE v <> 'z' OR v IS NULL"),
        "9"
    );
    exec_ok(
        &mut s,
        "INSERT IGNORE INTO n VALUES (CAST('12abc' AS SIGNED), CAST(1234.5 AS DECIMAL(5,2)))",
    );
    assert_eq!(rows(&mut s, "SELECT * FROM n"), ["12|999.99"]);
    // JSON_VALUE treats all of this as an error.
    assert_eq!(
        one(
            &mut s,
            r#"SELECT JSON_VALUE('["12.5"]', '$[0]' RETURNING SIGNED DEFAULT 77 ON ERROR),
               JSON_VALUE('[-1]', '$[0]' RETURNING UNSIGNED DEFAULT 77 ON ERROR),
               JSON_VALUE('[1e20]', '$[0]' RETURNING SIGNED DEFAULT 77 ON ERROR),
               JSON_VALUE('["12"]', '$[0]' RETURNING SIGNED DEFAULT 77 ON ERROR)"#
        ),
        "77|77|77|12"
    );
}

#[test]
fn a_stored_expression_fails_in_strict_mode_on_a_string_read_in_part() {
    let mut s = Session::new();
    for sql in [
        "CREATE TABLE a (id INT PRIMARY KEY, v VARCHAR(20), x INT, g INT AS (CAST(v AS SIGNED)) STORED)",
        "CREATE TABLE b (id INT PRIMARY KEY, v VARCHAR(20), x INT, g INT AS (v + 0) VIRTUAL)",
        "CREATE TABLE k (id INT PRIMARY KEY, v VARCHAR(20), x INT, KEY k ((CAST(v AS SIGNED))))",
        "CREATE TABLE o (id INT PRIMARY KEY, v INT, g TINYINT AS (v * 100) STORED)",
        "CREATE TABLE n (id INT PRIMARY KEY, v VARCHAR(20), g INT AS (v) STORED NOT NULL)",
    ] {
        exec_ok(&mut s, sql);
    }
    let integer = "1292 Truncated incorrect INTEGER value: '6x'";
    let double = "1292 Truncated incorrect DOUBLE value: '6x'";
    let index = "3751 Data truncated for functional index 'k' at row 1";
    for (table, code, warning) in [
        ("a", 1292, integer),
        ("b", 1292, double),
        ("k", 3751, index),
    ] {
        let insert = format!("INTO {table} (id, v) VALUES (2, '6x')");
        assert_eq!(errno(&mut s, &format!("INSERT {insert}")), code, "{table}");
        exec_ok(&mut s, &format!("INSERT IGNORE {insert}"));
        assert_eq!(warnings(&s), [warning], "{table}");
        let update = format!("UPDATE {table} SET v = '7x'");
        assert_eq!(errno(&mut s, &update), code, "{table}");
        exec_ok(&mut s, &format!("UPDATE {table} SET v = '7'"));
        exec_ok(&mut s, "SET sql_mode = ''");
        exec_ok(
            &mut s,
            &format!("INSERT INTO {table} (id, v) VALUES (3, '6x')"),
        );
        assert_eq!(warnings(&s), [warning], "{table}");
        exec_ok(&mut s, "SET sql_mode = DEFAULT");
    }
    // The row that is there does not stop a change of another column.
    exec_ok(&mut s, "UPDATE a SET x = 1");
    assert_eq!(rows(&mut s, "SELECT * FROM a"), ["2|7|1|7", "3|6x|1|6"]);
    assert_eq!(
        rows(&mut s, "SELECT * FROM b"),
        ["2|7|NULL|7", "3|6x|NULL|6"]
    );
    assert_eq!(
        one(&mut s, "SELECT id FROM k WHERE CAST(v AS SIGNED) = 6"),
        "3"
    );
    exec_ok(&mut s, "DELETE FROM k WHERE id = 3");
    assert_eq!(rows(&mut s, "SELECT id FROM k"), ["2"]);

    // A new row fails also when the value is NULL, and `ALTER TABLE` leaves virtual columns alone.
    exec_ok(
        &mut s,
        "CREATE TABLE d (id INT PRIMARY KEY, v VARCHAR(20), g DATE AS (DATE(v)) STORED)",
    );
    assert_eq!(
        errno(&mut s, "INSERT INTO d (id, v) VALUES (1, 'abc')"),
        1292
    );
    exec_ok(&mut s, "INSERT IGNORE INTO d (id, v) VALUES (1, 'abc')");
    assert_eq!(warnings(&s), ["1292 Incorrect datetime value: 'abc'"]);
    exec_ok(&mut s, "ALTER TABLE a ADD COLUMN h INT AS (v + 0) VIRTUAL");
    let stored = "ALTER TABLE a ADD COLUMN i INT AS (CAST(v AS SIGNED)) STORED";
    assert_eq!(errno(&mut s, stored), 1292);
    assert_eq!(rows(&mut s, "SELECT * FROM a"), ["2|7|1|7|7", "3|6x|1|6|6"]);

    // `IGNORE` stores the nearest value in a generated column too.
    assert_eq!(errno(&mut s, "INSERT INTO o (id, v) VALUES (1, 50)"), 1264);
    exec_ok(
        &mut s,
        "INSERT IGNORE INTO o (id, v) VALUES (1, 50), (2, 1)",
    );
    assert_eq!(
        warnings(&s),
        ["1264 Out of range value for column 'g' at row 1"]
    );
    exec_ok(&mut s, "UPDATE IGNORE o SET v = -60 WHERE id = 2");
    assert_eq!(rows(&mut s, "SELECT * FROM o"), ["1|50|127", "2|-60|-128"]);
    exec_ok(&mut s, "INSERT IGNORE INTO n (id, v) VALUES (1, '3bcd')");
    assert_eq!(
        warnings(&s),
        ["1265 Data truncated for column 'g' at row 1"]
    );
    exec_ok(&mut s, "INSERT IGNORE INTO n (id, v) VALUES (2, NULL)");
    assert_eq!(warnings(&s), ["1048 Column 'g' cannot be null"]);
    assert_eq!(rows(&mut s, "SELECT * FROM n"), ["1|3bcd|3", "2|NULL|0"]);
}
