#![forbid(unsafe_code)]

//! Built-in functions return what MySQL 8.4.9 returns. Every expected value here was taken from a
//! MySQL 8.4.9 server.

use rustsql::types::{ColumnMeta, ColumnType};
use rustsql::{QueryOutput, Session, Value};

fn exec_ok(session: &mut Session, sql: &str) {
    session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"));
}

fn query(session: &mut Session, sql: &str) -> (Vec<ColumnMeta>, Vec<Vec<Value>>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows } => (columns, rows),
        QueryOutput::Exec { .. } => panic!("expected rows for: {sql}"),
    }
}

/// The value as the text protocol sends it; a binary string shows as `x` and hex digits.
fn text(value: &Value) -> String {
    match value {
        Value::Bytes(b) => format!(
            "x{}",
            b.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        v => v.to_string(),
    }
}

/// Runs a query and joins the values with `|` and the rows with `;`, or gives `E<errno>`.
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

/// Every case is `(SQL after SELECT, expected)`.
fn check(session: &mut Session, cases: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (expr, expected) in cases {
        let sql = format!("SELECT {expr}");
        let got = run(session, &sql);
        if got != *expected {
            failures.push(format!(
                "{sql}\n    expected {expected}\n    got      {got}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn warning_codes(session: &Session) -> Vec<u16> {
    session.last_warnings().iter().map(|w| w.code).collect()
}

#[test]
fn math_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("ACOS(0.5)", "1.0471975511965979"),
            ("ACOS(2)", "NULL"),
            ("ASIN(-2)", "NULL"),
            ("ATAN(1)", "0.7853981633974483"),
            ("ATAN(1,-1)", "2.356194490192345"),
            ("ATAN2(1,-1)", "2.356194490192345"),
            ("ATAN2(1,NULL)", "NULL"),
            ("COT(1)", "0.6420926159343306"),
            ("COT(0)", "E1690"),
            ("TAN(1)", "1.5574077246549023"),
            ("SIN('')", "0"),
            ("COS(NULL)", "NULL"),
            ("DEGREES(1e308)", "E1690"),
            ("RADIANS(180)", "3.141592653589793"),
            ("EXP(1000)", "E1690"),
            ("EXP(0)", "1"),
            ("LN(0)", "NULL"),
            ("LN(1)", "0"),
            ("LOG(2,8)", "3"),
            ("LOG(-2,8)", "NULL"),
            ("LOG(2,-1)", "NULL"),
            ("LOG(1,8)", "NULL"),
            ("LOG10(1000)", "3"),
            ("LOG2(8)", "3"),
            ("SQRT(16)", "4"),
            ("SQRT(-1)", "NULL"),
            ("POW(2,10)", "1024"),
            ("POWER('2',3)", "8"),
            ("POW(10,400)", "E1690"),
            ("POW(-8,1/3)", "E1690"),
            ("POW(0,-1)", "E1690"),
            ("SIGN(-3.5)", "-1"),
            ("SIGN(0)", "0"),
            ("SIGN('7')", "1"),
            ("SIGN(NULL)", "NULL"),
            ("PI()", "3.141592653589793"),
            ("CRC32('MySQL')", "3259397556"),
            ("CRC32('')", "0"),
            ("CRC32(123)", "2286445522"),
            ("CRC32(1.50)", "3756579112"),
            ("CRC32('héllo')", "2654700086"),
            ("CRC32(0x00ff)", "1826356594"),
            ("BIT_COUNT(29)", "4"),
            ("BIT_COUNT(-1)", "64"),
            ("BIT_COUNT('7')", "3"),
            ("BIT_COUNT(2.6)", "2"),
            ("BIT_COUNT(_binary'ab')", "6"),
            ("BIT_COUNT(0xFFFFFFFFFFFFFFFFFF)", "0"),
            ("BIT_COUNT(NULL)", "NULL"),
        ],
    );
    assert_eq!(run(&mut s, "SELECT LN(-1)"), "NULL");
    assert_eq!(warning_codes(&s), [3020]);
    assert_eq!(run(&mut s, "SELECT SIN('1.5abc')>0"), "1");
    assert_eq!(warning_codes(&s), [1292]);
}

#[test]
fn base_conversion() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("CONV('a',16,2)", "1010"),
            ("CONV('6E',18,8)", "172"),
            ("CONV(-17,10,-18)", "-H"),
            ("CONV(-17,10,18)", "2D3FGB0B9CG4BD1H"),
            ("CONV('zzz',10,2)", "0"),
            ("CONV('a',1,2)", "NULL"),
            ("CONV('a',16,37)", "NULL"),
            ("CONV('',10,2)", "NULL"),
            ("CONV(NULL,10,2)", "NULL"),
            ("CONV('18446744073709551616',10,16)", "FFFFFFFFFFFFFFFF"),
            ("CONV('-1',10,16)", "FFFFFFFFFFFFFFFF"),
            ("CONV('-1',-10,-16)", "-1"),
            ("CONV(1.9,10,2)", "1"),
            ("CONV(' 12 ',10,2)", "1100"),
            ("CONV('12abc',10,2)", "1100"),
            ("CONV(0x41,16,10)", "65"),
            ("CONV(b'101',10,2)", "101"),
            ("CONV(12,10,-10)", "12"),
            ("CONV('+5',10,2)", "101"),
            (
                "CONV('-9223372036854775809',-10,-10)",
                "-9223372036854775808",
            ),
            (
                "BIN(-1)",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
            ("BIN(12)", "1100"),
            ("BIN('abc')", "0"),
            ("BIN('')", "NULL"),
            ("OCT(12)", "14"),
            ("OCT(NULL)", "NULL"),
        ],
    );
}

#[test]
fn truncate_function() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("TRUNCATE(1.999,1)", "1.9"),
            ("TRUNCATE(-1.999,1)", "-1.9"),
            ("TRUNCATE(122,-2)", "100"),
            ("TRUNCATE(10.28*100,0)", "1028"),
            ("TRUNCATE(1.5e0,0)", "1"),
            ("TRUNCATE('1.999',2)", "1.99"),
            ("TRUNCATE(NULL,1)", "NULL"),
            ("TRUNCATE(1,NULL)", "NULL"),
            ("TRUNCATE(18446744073709551615,-19)", "10000000000000000000"),
            ("TRUNCATE(-9223372036854775808,-2)", "-9223372036854775800"),
            ("TRUNCATE(1.23456,10)", "1.23456"),
            ("TRUNCATE(123456.789,-3)", "123000"),
            ("TRUNCATE(1.234e300,2)", "1.234e300"),
            ("TRUNCATE(-1e0,-400)", "0"),
        ],
    );
}

#[test]
fn seeded_rand_follows_mysql() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("RAND(1)", "0.40540353712197724"),
            ("RAND(2)", "0.6555866465490187"),
            ("RAND(0)", "0.15522042769493574"),
            ("RAND(NULL)", "0.15522042769493574"),
            ("RAND(-1)", "0.9050373219931845"),
            ("RAND(1.7)", "0.6555866465490187"),
            ("RAND('3')", "0.9057697559760601"),
            ("RAND(4294967297)", "0.40540353712197724"),
        ],
    );
    exec_ok(&mut s, "CREATE TABLE r (a INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO r VALUES (1), (2), (3)");
    let three = "0.40540353712197724;0.8716141803857071;0.1418603212962489";
    assert_eq!(run(&mut s, "SELECT RAND(1) FROM r"), three);
    // The sequence starts again with each statement.
    assert_eq!(run(&mut s, "SELECT RAND(1) FROM r"), three);
    // A seed that comes from the row seeds each row anew.
    assert_eq!(
        run(&mut s, "SELECT RAND(a) FROM r"),
        "0.40540353712197724;0.6555866465490187;0.9057697559760601"
    );
}

#[test]
fn rand_is_evaluated_for_each_row() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
    let values: Vec<String> = (1..=200).map(|i| format!("({i})")).collect();
    exec_ok(
        &mut s,
        &format!("INSERT INTO t VALUES {}", values.join(",")),
    );
    let distinct = |s: &mut Session, sql: &str| {
        let mut rows = query(s, sql)
            .1
            .iter()
            .map(|r| text(&r[0]))
            .collect::<Vec<_>>();
        rows.sort();
        rows.dedup();
        rows.len()
    };
    assert_eq!(distinct(&mut s, "SELECT RAND() FROM t"), 200);
    let filtered = query(&mut s, "SELECT id FROM t WHERE RAND() < 0.5").1.len();
    assert!((50..150).contains(&filtered), "{filtered}");
    // Not used as one value for an index bound.
    let by_key = query(
        &mut s,
        "SELECT id FROM t WHERE id = FLOOR(1 + RAND() * 200)",
    )
    .1;
    let again = query(
        &mut s,
        "SELECT id FROM t WHERE id > FLOOR(1 + RAND() * 200)",
    )
    .1;
    assert!(by_key.len() < 20, "{}", by_key.len());
    assert!(again.len() < 200);
    let first = run(&mut s, "SELECT id FROM t ORDER BY RAND() LIMIT 10");
    let second = run(&mut s, "SELECT id FROM t ORDER BY RAND() LIMIT 10");
    assert_ne!(first, second);
    // Not cached as the result of an uncorrelated subquery.
    assert_eq!(distinct(&mut s, "SELECT (SELECT RAND()) FROM t"), 200);
    assert_eq!(
        run(&mut s, "CREATE TABLE c (a INT, CHECK (a > RAND()))"),
        "E3814"
    );
}

#[test]
fn numeric_column_types() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE n (i INT, u INT UNSIGNED, d DECIMAL(8,3), f DOUBLE, s VARCHAR(10))",
    );
    let (cols, _) = query(
        &mut s,
        "SELECT PI(), SIN(i), SIGN(d), TRUNCATE(i,-1), TRUNCATE(d,1), TRUNCATE(f,1), CRC32(s), \
         CONV(i,10,2) FROM n",
    );
    let types: Vec<ColumnType> = cols.iter().map(|c| c.col_type).collect();
    assert_eq!(
        types,
        [
            ColumnType::Double,
            ColumnType::Double,
            ColumnType::BigInt,
            ColumnType::BigInt,
            ColumnType::Decimal {
                precision: 6,
                scale: 1
            },
            ColumnType::Double,
            ColumnType::BigIntUnsigned,
            ColumnType::Varchar(65),
        ]
    );
    assert_eq!((cols[0].length, cols[0].decimals), (Some(8), 6));
    assert_eq!(cols[3].length, Some(11));
}

#[test]
fn abs_ceil_floor_round_read_strings_as_doubles() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("ABS('-1.5')", "1.5"),
            ("ABS('2abc')", "2"),
            ("ABS('')", "0"),
            ("ABS(0x10)", "16"),
            ("CEIL('1.5')", "2"),
            ("CEIL('x')", "0"),
            ("CEILING('')", "0"),
            ("FLOOR('-1.5abc')", "-2"),
            ("FLOOR('x')", "0"),
            ("ROUND('2.567',1)", "2.6"),
            ("ROUND('abc')", "0"),
            ("ROUND('2.5')", "2"),
            ("ROUND('-3.5e0')", "-4"),
            (
                "ROUND(CAST('2024-01-01 10:00:00.7' AS DATETIME(1)))",
                "20240101100001",
            ),
            ("FLOOR(CAST('10:00:00' AS TIME))", "100000"),
        ],
    );
    assert_eq!(run(&mut s, "SELECT ABS('2abc')"), "2");
    assert_eq!(warning_codes(&s), [1292]);
}

#[test]
fn comparison_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("GREATEST(1,5,3)", "5"),
            ("LEAST(1,5,3)", "1"),
            ("GREATEST(1,NULL,3)", "NULL"),
            ("GREATEST('a' COLLATE utf8mb4_0900_ai_ci,'B')", "B"),
            ("GREATEST(1,2.5)", "2.5"),
            ("LEAST(1,2.5e0)", "1"),
            ("GREATEST('10',9)", "9"),
            ("LEAST('10',9)", "10"),
            ("GREATEST(1,18446744073709551615)", "18446744073709551615"),
            ("GREATEST(1.50,1.5,2)", "2.00"),
            ("GREATEST('abc',_binary'ABD')", "x616263"),
            (
                "GREATEST(CAST('2024-01-01' AS DATE),CAST('2023-01-01' AS DATE))",
                "2024-01-01",
            ),
            (
                "LEAST(CAST('2024-01-01' AS DATE),'2023-01-01')",
                "2023-01-01",
            ),
            (
                "GREATEST(CAST('2024-01-01' AS DATETIME),CAST('2024-01-02' AS DATE))",
                "2024-01-02 00:00:00",
            ),
            ("GREATEST(CAST('2024-01-01' AS DATE),20250101)", "20250101"),
            ("GREATEST(1)", "E1582"),
            ("INTERVAL(23,1,15,17,30)", "3"),
            ("INTERVAL(10,1,10,100,1000)", "2"),
            ("INTERVAL(22,23,30,44,200)", "0"),
            ("INTERVAL(NULL,1)", "-1"),
            ("INTERVAL(5,1,NULL,10)", "2"),
            ("INTERVAL(2.5,1,2,3)", "2"),
            ("INTERVAL('3',1,2,4)", "2"),
            ("ISNULL(1/0)", "1"),
            ("ISNULL(NULL)", "1"),
            ("ISNULL(0)", "0"),
        ],
    );
}
