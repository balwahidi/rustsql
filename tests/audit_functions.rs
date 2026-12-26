#![forbid(unsafe_code)]

//! Built-in functions return what MySQL 8.4.9 returns. Every expected value here was taken from a
//! MySQL 8.4.9 server.

use rustsql::session::SessionConfig;
use rustsql::types::{ColumnMeta, ColumnType};
use rustsql::{QueryOutput, Session, SharedCatalog, Value};

#[path = "support/waits.rs"]
mod waits;
use waits::wait_until;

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
            (
                "GREATEST(CAST('2024-01-01' AS DATE),20250101)",
                "2025-01-01",
            ),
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

#[test]
fn string_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("ASCII('a')", "97"),
            ("ASCII('')", "0"),
            ("ASCII('€')", "226"),
            ("ASCII(12)", "49"),
            ("ORD('€')", "14844588"),
            ("ORD(0xE282AC)", "226"),
            ("ORD(_binary'€')", "226"),
            ("ORD('')", "0"),
            ("ORD(NULL)", "NULL"),
            ("CHAR(77,121)", "x4d79"),
            ("CHAR(77,121,'83',NULL,81.4)", "x4d795351"),
            ("CHAR(NULL)", "x"),
            ("CHAR(256)", "x0100"),
            ("CHAR(0)", "x00"),
            ("CHAR(-1)", "xffffffff"),
            (
                "CHAR(65536,16777216,4294967295,4294967296)",
                "x01000001000000ffffffff00",
            ),
            ("CHAR(72,105 USING utf8mb4)", "Hi"),
            ("CHAR(0xff USING utf8mb4)", "NULL"),
            ("ELT(2,'a','b','c')", "b"),
            ("ELT(1.6,'a','b')", "b"),
            ("ELT(0,'a')", "NULL"),
            ("ELT(NULL,'a')", "NULL"),
            ("ELT(-1,'a')", "NULL"),
            ("ELT(5,'a')", "NULL"),
            ("EXPORT_SET(5,'Y','N',',',4)", "Y,N,Y,N"),
            ("EXPORT_SET(6,'1','0','',10)", "0110000000"),
            ("EXPORT_SET(6,'1','0','',0)", ""),
            ("EXPORT_SET(6,NULL,'0')", "NULL"),
            ("MAKE_SET(5,'a','b','c')", "a,c"),
            ("MAKE_SET(7,'a',NULL,'c')", "a,c"),
            ("MAKE_SET(0,'a')", ""),
            ("MAKE_SET(NULL,'a')", "NULL"),
            ("MAKE_SET(-1,'a','b')", "a,b"),
            ("INSERT('Quadratic',3,4,'What')", "QuWhattic"),
            ("INSERT('Quadratic',-1,4,'What')", "Quadratic"),
            ("INSERT('Quadratic',3,100,'What')", "QuWhat"),
            ("INSERT('ax',2,-1,'x')", "ax"),
            ("INSERT(123456,2,2,7)", "17456"),
            ("INSERT('abc',2,1,NULL)", "NULL"),
            ("MID('Quadratically',5,6)", "ratica"),
            ("MID('abc' FROM 2 FOR 1)", "b"),
            ("SUBSTRING('abc' FROM -2)", "bc"),
            ("SUBSTR('abcdef' FROM 2 FOR 1)", "b"),
            ("POSITION('b' IN 'abc')", "2"),
            ("POSITION('' IN 'abc')", "1"),
            ("POSITION(NULL IN 'abc')", "NULL"),
            ("TRIM(LEADING 'x' FROM 'xxbarxx')", "barxx"),
            ("TRIM(TRAILING 'xyz' FROM 'barxxyz')", "barx"),
            ("TRIM(BOTH 'ab' FROM 'abababa')", "a"),
            ("TRIM('x' FROM 'xxbarxx')", "bar"),
            ("TRIM(LEADING FROM '  a ')", "a "),
            ("TRIM(LEADING NULL FROM 'a')", "NULL"),
            ("TRIM(BOTH '' FROM 'a')", "a"),
            ("TRIM(123 FROM 1231230)", "0"),
            ("TRIM('  a  ')", "a"),
            ("REPEAT('My',3)", "MyMyMy"),
            ("REPEAT('a',-1)", ""),
            ("REPEAT('a',NULL)", "NULL"),
            ("REPEAT('ab',1.5)", "abab"),
            ("REPEAT('',18446744073709551615)", ""),
            ("REPEAT('a',18446744073709551615)", "NULL"),
            ("SPACE(3)", "   "),
            ("SPACE(-1)", ""),
            ("SPACE(2.5)", "   "),
            ("SPACE(18446744073709551615)", "NULL"),
            ("QUOTE('Don\\'t!')", "'Don\\'t!'"),
            ("QUOTE(NULL)", "NULL"),
            ("QUOTE('a\\nb')", "'a\nb'"),
            ("QUOTE('a\\\\b')", "'a\\\\b'"),
            ("QUOTE(12.5)", "'12.5'"),
            ("SOUNDEX('Hello')", "H400"),
            ("SOUNDEX('Quadratically')", "Q36324"),
            ("SOUNDEX('')", ""),
            ("SOUNDEX('123')", ""),
            ("SOUNDEX('Robert')", "R163"),
            ("SOUNDEX('Tymczak')", "T520"),
            ("SOUNDEX('Pfister')", "P236"),
            ("SOUNDEX('Ashcraft')", "A2613"),
            ("SOUNDEX(' hello')", "H400"),
            ("SOUNDEX('é')", "é000"),
            ("SOUNDEX('abc123def')", "A1231"),
            ("SOUNDEX('Müller')", "M460"),
            ("TO_BASE64('abc')", "YWJj"),
            ("TO_BASE64(0x00ff)", "AP8="),
            ("TO_BASE64('')", ""),
            ("TO_BASE64(1.5)", "MS41"),
            ("FROM_BASE64('YWJj')", "x616263"),
            ("FROM_BASE64(' YWJj \\n')", "x616263"),
            ("FROM_BASE64('Y Q = =')", "x61"),
            ("FROM_BASE64('')", "x"),
            ("FROM_BASE64('YWJ')", "NULL"),
            ("FROM_BASE64('!!!!')", "NULL"),
            ("FROM_BASE64('YQ==YQ==')", "NULL"),
            ("FROM_BASE64('YWJjZA')", "NULL"),
            ("FORMAT('1234567.891',2)", "1,234,567.89"),
            ("FORMAT(12332.123456,4)", "12,332.1235"),
            ("FORMAT(12332.1,4)", "12,332.1000"),
            ("FORMAT(12332.2,0)", "12,332"),
            ("FORMAT(-0.001,2)", "0.00"),
            ("FORMAT(NULL,2)", "NULL"),
            ("FORMAT(1,NULL)", "NULL"),
            ("FORMAT(12.5,-1)", "13"),
            ("FORMAT(1234.5,2,'de_DE')", "1.234,50"),
            ("FORMAT('abc',2)", "0.00"),
            ("FORMAT(1e20,2)", "100,000,000,000,000,000,000.00"),
            ("FORMAT(1234567,2,'en_IN')", "12,34,567.00"),
            ("FORMAT(2.5,0)", "3"),
            ("FORMAT(2.5e0,0)", "2"),
            ("FORMAT(3.5e0,0)", "4"),
            ("FORMAT(-1234567.5e0,1)", "-1,234,567.5"),
            ("FORMAT(1234567.5,2,'ru_RU')", "1 234 567,50"),
            ("FORMAT(1234567.5,2,'fr_FR')", "1234567,50"),
            ("LOAD_FILE('/etc/passwd')", "NULL"),
            ("WEIGHT_STRING('AB' COLLATE utf8mb4_bin)", "x000041000042"),
            ("WEIGHT_STRING(_binary'ab')", "x6162"),
            ("WEIGHT_STRING('a' COLLATE utf8mb4_general_ci)", "x0041"),
            ("WEIGHT_STRING(NULL)", "NULL"),
            ("WEIGHT_STRING(1)", "x8000000000000001"),
        ],
    );
}

#[test]
fn string_results_past_max_allowed_packet_are_null_with_a_warning() {
    let mut s = Session::new();
    for sql in ["SELECT REPEAT('a', 100000000)", "SELECT SPACE(100000000)"] {
        assert_eq!(run(&mut s, sql), "NULL", "{sql}");
        assert_eq!(warning_codes(&s), [1301], "{sql}");
    }
}

#[test]
fn growing_strings_stop_at_max_allowed_packet() {
    let mut s = Session::with_config(SessionConfig {
        max_packet_bytes: 1 << 20,
        ..SessionConfig::default()
    });
    for sql in [
        "SELECT CONCAT(REPEAT('a', 600000), REPEAT('a', 600000))",
        "SELECT CONCAT_WS(',', REPEAT('a', 600000), REPEAT('a', 600000))",
        "SELECT REPLACE(REPEAT('a', 10000), 'a', REPEAT('b', 10000))",
    ] {
        assert_eq!(run(&mut s, sql), "NULL", "{sql}");
        assert_eq!(warning_codes(&s), [1301], "{sql}");
    }
}

#[test]
fn regexp_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("REGEXP_REPLACE('a b c','b','X')", "a X c"),
            ("REGEXP_REPLACE('abc ghi','[a-z]+','X',1,2)", "abc X"),
            ("REGEXP_REPLACE('aaa','a','b',2)", "abb"),
            ("REGEXP_REPLACE('ab','(a)(b)','$2$1')", "ba"),
            (
                "REGEXP_REPLACE('ABC' COLLATE utf8mb4_0900_ai_ci,'b','x')",
                "AxC",
            ),
            ("REGEXP_REPLACE('ABC','b','x',1,0,'c')", "ABC"),
            ("REGEXP_REPLACE('abc','b','\\\\$0')", "a$0c"),
            ("REGEXP_REPLACE('abc','b','$0$0')", "abbc"),
            ("REGEXP_REPLACE('abc','z*','-')", "-a-b-c-"),
            ("REGEXP_REPLACE('aaa','a*','-')", "--"),
            ("REGEXP_REPLACE('aaaa','a','b',1,3)", "aaba"),
            ("REGEXP_REPLACE('aaa','a','b',1,-1)", "baa"),
            ("REGEXP_REPLACE('','a','b')", ""),
            ("REGEXP_REPLACE('abc','b','x',4)", "abc"),
            ("REGEXP_REPLACE('abc','b','x',5)", "E3686"),
            ("REGEXP_REPLACE('abc','(b)','$2')", "E3686"),
            ("REGEXP_REPLACE('abc','(b)','$x')", "E3887"),
            ("REGEXP_REPLACE('abc','(b)','$10|\\\\$')", "ab0|$c"),
            ("REGEXP_REPLACE('a','a',NULL)", "NULL"),
            ("REGEXP_REPLACE('abcabc','^a','X',4)", "abcabc"),
            ("REGEXP_INSTR('dog cat dog','dog',2)", "9"),
            ("REGEXP_INSTR('dog cat dog','dog',1,2)", "9"),
            ("REGEXP_INSTR('dog cat dog','dog',1,1,1)", "4"),
            ("REGEXP_INSTR('abc','x')", "0"),
            ("REGEXP_INSTR(NULL,'a')", "NULL"),
            ("REGEXP_INSTR('héllo','l')", "3"),
            ("REGEXP_INSTR('','a',2)", "0"),
            ("REGEXP_INSTR('abc','b',0)", "E3686"),
            ("REGEXP_INSTR('abc','c',4)", "E3686"),
            ("REGEXP_INSTR('abc','b',1,1,2)", "E1210"),
            ("REGEXP_INSTR('abc','^b',2)", "2"),
            ("REGEXP_SUBSTR('abc def','[a-z]+',1,2)", "def"),
            ("REGEXP_SUBSTR('abc def','x')", "NULL"),
            ("REGEXP_SUBSTR('abc def','[a-z]+',4)", "def"),
            ("REGEXP_SUBSTR('abc','a',1,0)", "a"),
            ("REGEXP_SUBSTR('abc','b',4)", "NULL"),
            ("REGEXP_SUBSTR(123456,'3.')", "34"),
            ("REGEXP_SUBSTR('aaa','a*?')", ""),
            ("REGEXP_SUBSTR(_binary'a',_binary'a')", "x61"),
            ("REGEXP_SUBSTR(_binary'a','a')", "E3995"),
            ("REGEXP_SUBSTR('abc','b',1,1,'x')", "E1210"),
            ("REGEXP_SUBSTR('abc','')", "E3685"),
            ("REGEXP_SUBSTR('abc','(')", "E3691"),
            ("REGEXP_REPLACE('ab\\nc','^c','X')", "ab\nc"),
            ("REGEXP_REPLACE('ab\\nc','^c','X',1,0,'m')", "ab\nX"),
            ("REGEXP_INSTR('a\\nb','a.b')", "0"),
            ("REGEXP_INSTR('a\\nb','a.b',1,1,0,'n')", "1"),
        ],
    );
}

#[test]
fn hash_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("MD5('testing')", "ae2b1fca515949e5d54fb22b8ed95575"),
            ("MD5('')", "d41d8cd98f00b204e9800998ecf8427e"),
            ("MD5(123)", "202cb962ac59075b964b07152d234b70"),
            ("MD5(1.50)", "a6acbd7fe3dcc4f4328712278f6da218"),
            ("MD5(_binary'x')", "9dd4e461268c8034f5c8564e155c67a6"),
            ("MD5(NULL)", "NULL"),
            ("SHA1('abc')", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            ("SHA('abc')", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "SHA1(REPEAT('a', 1000))",
                "291e9a6c66994949b57ba5e650361e98fc36b1ba",
            ),
            ("MD5(REPEAT('a', 1000))", "cabe45dcc9ae5b66ba86600cca6b8ba8"),
            (
                "SHA2('abc',256)",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "SHA2('abc',0)",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "SHA2('abc',224)",
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            ("SHA2('abc',100)", "NULL"),
            ("SHA2(NULL,256)", "NULL"),
            ("SHA2('abc',NULL)", "NULL"),
            ("LENGTH(SHA2('abc',512))", "128"),
            ("LENGTH(SHA2('abc',384))", "96"),
            ("LENGTH(RANDOM_BYTES(16))", "16"),
            ("RANDOM_BYTES(NULL)", "NULL"),
            ("RANDOM_BYTES(0)", "E1690"),
            ("RANDOM_BYTES(1025)", "E1690"),
        ],
    );
    assert_ne!(
        run(&mut s, "SELECT RANDOM_BYTES(16)"),
        run(&mut s, "SELECT RANDOM_BYTES(16)")
    );
}

#[test]
fn information_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("USER()", "root@127.0.0.1"),
            ("SESSION_USER()", "root@127.0.0.1"),
            ("SYSTEM_USER()", "root@127.0.0.1"),
            ("CURRENT_ROLE()", "NONE"),
            ("CHARSET(USER())", "utf8mb3"),
            ("COLLATION(USER())", "utf8mb3_general_ci"),
            ("COERCIBILITY(USER())", "3"),
            ("CHARSET('a')", "utf8mb4"),
            ("CHARSET(1)", "binary"),
            ("CHARSET(NULL)", "binary"),
            ("CHARSET(_binary'a')", "binary"),
            ("CHARSET(CONCAT('a',1))", "utf8mb4"),
            ("CHARSET(LEFT('abc',1))", "utf8mb4"),
            ("COLLATION(1)", "binary"),
            ("COERCIBILITY('a')", "4"),
            ("COERCIBILITY(1)", "5"),
            ("COERCIBILITY(NULL)", "6"),
            ("COERCIBILITY('a' COLLATE utf8mb4_bin)", "0"),
            ("COERCIBILITY(MD5('a'))", "4"),
            ("BENCHMARK(10,1)", "0"),
            ("BENCHMARK(NULL,1)", "NULL"),
            ("BENCHMARK(-1,1)", "NULL"),
        ],
    );
}

#[test]
fn row_count_found_rows_and_last_insert_id() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE d (id INT AUTO_INCREMENT PRIMARY KEY, n INT)",
    );
    assert_eq!(run(&mut s, "SELECT ROW_COUNT()"), "0");
    exec_ok(&mut s, "INSERT INTO d (n) VALUES (1), (2), (3)");
    assert_eq!(run(&mut s, "SELECT ROW_COUNT()"), "3");
    // A result set leaves -1.
    assert_eq!(run(&mut s, "SELECT ROW_COUNT()"), "-1");
    exec_ok(&mut s, "UPDATE d SET n = n + 1 WHERE id = 1");
    assert_eq!(run(&mut s, "SELECT ROW_COUNT(), ROW_COUNT()"), "1|1");
    let _ = s.execute_one("SELECT nothing FROM d");
    assert_eq!(run(&mut s, "SELECT ROW_COUNT()"), "-1");

    run(&mut s, "SELECT * FROM d");
    assert_eq!(run(&mut s, "SELECT FOUND_ROWS()"), "3");
    run(&mut s, "SELECT * FROM d LIMIT 2");
    run(&mut s, "SHOW WARNINGS");
    assert_eq!(run(&mut s, "SELECT FOUND_ROWS()"), "2");

    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID()"), "1");
    assert_eq!(
        run(&mut s, "SELECT LAST_INSERT_ID(7), LAST_INSERT_ID()"),
        "7|7"
    );
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID()"), "7");
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID(NULL)"), "NULL");
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID()"), "0");
    assert_eq!(
        run(&mut s, "SELECT LAST_INSERT_ID(-1)"),
        "18446744073709551615"
    );
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID(2.6)"), "3");
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID(1,2)"), "E1582");
    exec_ok(
        &mut s,
        "UPDATE d SET n = LAST_INSERT_ID(n + 10) WHERE id = 1",
    );
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID()"), "12");
    // A generated id wins.
    exec_ok(&mut s, "INSERT INTO d (n) VALUES (LAST_INSERT_ID(55))");
    assert_eq!(run(&mut s, "SELECT LAST_INSERT_ID()"), "4");
}

#[test]
fn uuid_and_address_functions() {
    let mut s = Session::new();
    let uuid = "'6ccd780c-baba-1026-9564-5b8c656024db'";
    check(
        &mut s,
        &[
            ("LENGTH(UUID())", "36"),
            ("IS_UUID(UUID())", "1"),
            ("CHARSET(UUID())", "utf8mb3"),
            ("UUID() = UUID()", "0"),
            ("UUID_SHORT() = UUID_SHORT()", "0"),
            (
                &format!("UUID_TO_BIN({uuid})"),
                "x6ccd780cbaba102695645b8c656024db",
            ),
            (
                &format!("UUID_TO_BIN({uuid},1)"),
                "x1026baba6ccd780c95645b8c656024db",
            ),
            (
                "UUID_TO_BIN('{6ccd780c-baba-1026-9564-5b8c656024db}')",
                "x6ccd780cbaba102695645b8c656024db",
            ),
            (
                "BIN_TO_UUID(UUID_TO_BIN('6CCD780CBABA102695645B8C656024DB'))",
                "6ccd780c-baba-1026-9564-5b8c656024db",
            ),
            (
                &format!("BIN_TO_UUID(UUID_TO_BIN({uuid},1),1)"),
                "6ccd780c-baba-1026-9564-5b8c656024db",
            ),
            ("UUID_TO_BIN(NULL)", "NULL"),
            ("UUID_TO_BIN('abc')", "E1411"),
            ("BIN_TO_UUID('abc')", "E1411"),
            ("IS_UUID('6ccd780c-baba-1026-9564-5b8c656024d')", "0"),
            ("IS_UUID(NULL)", "NULL"),
            ("INET_ATON('10.0.5.9')", "167773449"),
            ("INET_ATON('127.1')", "2130706433"),
            ("INET_ATON('127.0.1')", "2130706433"),
            ("INET_ATON('1')", "1"),
            ("INET_ATON('.1')", "1"),
            ("INET_ATON(5)", "5"),
            ("INET_ATON('256.0.0.1')", "NULL"),
            ("INET_ATON('1.')", "NULL"),
            ("INET_NTOA(167773449)", "10.0.5.9"),
            ("INET_NTOA('5')", "0.0.0.5"),
            ("INET_NTOA(1.6)", "0.0.0.2"),
            ("INET_NTOA(4294967296)", "NULL"),
            ("INET_NTOA(-1)", "NULL"),
            ("LENGTH(INET6_ATON('::1'))", "16"),
            ("INET6_ATON('10.0.5.9')", "x0a000509"),
            ("INET6_ATON('1.2.3')", "NULL"),
            ("INET6_ATON('fe80::1%eth0')", "NULL"),
            ("INET6_NTOA(INET6_ATON('::1'))", "::1"),
            ("INET6_NTOA(INET6_ATON('::10.0.5.9'))", "::10.0.5.9"),
            (
                "INET6_NTOA(INET6_ATON('::ffff:10.0.5.9'))",
                "::ffff:10.0.5.9",
            ),
            ("INET6_NTOA(INET6_ATON('10.0.5.9'))", "10.0.5.9"),
            ("INET6_NTOA(INET6_ATON('1:0:0:2::3'))", "1:0:0:2::3"),
            ("INET6_NTOA(INET6_ATON('1::2:3:4:5:6:7'))", "1::2:3:4:5:6:7"),
            ("INET6_NTOA(INET6_ATON('::'))", "::"),
            ("INET6_NTOA(INET6_ATON('::2'))", "::2"),
            ("INET6_NTOA(INET6_ATON('::ffff:0.0.0.0'))", "::ffff:0.0.0.0"),
            ("INET6_NTOA(_binary'abc')", "NULL"),
            ("IS_IPV4('1.2.3')", "0"),
            ("IS_IPV4('001.002.003.004')", "1"),
            ("IS_IPV4(NULL)", "NULL"),
            ("IS_IPV6('::1')", "1"),
            ("IS_IPV6('10.0.5.9')", "0"),
            ("IS_IPV4_COMPAT(INET6_ATON('::10.0.5.9'))", "1"),
            ("IS_IPV4_COMPAT(INET6_ATON('::'))", "0"),
            ("IS_IPV4_COMPAT(INET6_ATON('::1'))", "0"),
            ("IS_IPV4_MAPPED(INET6_ATON('::ffff:10.0.5.9'))", "1"),
            ("IS_IPV4_MAPPED('abc')", "0"),
        ],
    );
}

#[test]
fn misc_functions() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("NAME_CONST('n',14)", "14"),
            ("NAME_CONST('n',1+1)", "E1210"),
            ("SLEEP(0)", "0"),
            ("SLEEP(0.01)", "0"),
            ("SLEEP('a')", "0"),
            ("SLEEP(-1)", "E1210"),
            ("SLEEP(NULL)", "E1210"),
            ("VALUES(1)", "NULL"),
            ("FORMAT_BYTES(512)", " 512 bytes"),
            ("FORMAT_BYTES(18446744073709551615)", "16.00 EiB"),
            ("FORMAT_BYTES(1024)", "1.00 KiB"),
            ("FORMAT_BYTES(NULL)", "NULL"),
            ("FORMAT_BYTES(-2000)", "-1.95 KiB"),
            ("FORMAT_BYTES(1e30)", "8.67e+11 EiB"),
            ("FORMAT_BYTES(1500000)", "1.43 MiB"),
            ("FORMAT_BYTES(5000)", "4.88 KiB"),
            ("FORMAT_BYTES(0)", "   0 bytes"),
            ("FORMAT_PICO_TIME(3501)", "3.50 ns"),
            ("FORMAT_PICO_TIME(188732396662000)", "3.15 min"),
            ("FORMAT_PICO_TIME(0)", "  0 ps"),
            ("FORMAT_PICO_TIME(999)", "999 ps"),
            ("FORMAT_PICO_TIME(1e20)", "1157.41 d"),
            ("FORMAT_PICO_TIME(-5000)", "-5.00 ns"),
            ("FORMAT_PICO_TIME(6e13)", "1.00 min"),
            ("FORMAT_PICO_TIME(3.6e15)", "1.00 h"),
            ("FORMAT_PICO_TIME(8.64e16)", "1.00 d"),
            ("FORMAT_PICO_TIME(1.5)", "  1 ps"),
        ],
    );
    let (cols, _) = query(&mut s, "SELECT NAME_CONST('total', 14)");
    assert_eq!(cols[0].name, "total");
}

#[test]
fn default_of_a_column() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE d (id INT AUTO_INCREMENT PRIMARY KEY, i INT DEFAULT 5, \
         s VARCHAR(10) DEFAULT 'ab', n INT, nn INT NOT NULL, \
         t TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    );
    exec_ok(&mut s, "INSERT INTO d (i, nn) VALUES (1, 1)");
    assert_eq!(
        run(
            &mut s,
            "SELECT DEFAULT(id), DEFAULT(i), DEFAULT(s), DEFAULT(n), DEFAULT(t) FROM d"
        ),
        "0|5|ab|NULL|NULL"
    );
    assert_eq!(run(&mut s, "SELECT DEFAULT(nn) FROM d"), "E1364");
    assert_eq!(run(&mut s, "SELECT DEFAULT(nope) FROM d"), "E1054");
    assert_eq!(run(&mut s, "SELECT DEFAULT(1) FROM d"), "E1064");
    exec_ok(&mut s, "UPDATE d SET i = DEFAULT(i) + 1");
    assert_eq!(run(&mut s, "SELECT i FROM d"), "6");
}

#[test]
fn sleep_and_uuid_are_evaluated_for_each_row() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO t VALUES (1), (2), (3)");
    let started = std::time::Instant::now();
    assert_eq!(run(&mut s, "SELECT SLEEP(0.05) FROM t"), "0;0;0");
    assert!(started.elapsed().as_millis() >= 150);
    let mut ids = query(&mut s, "SELECT UUID_SHORT() FROM t")
        .1
        .iter()
        .map(|r| text(&r[0]))
        .collect::<Vec<_>>();
    ids.dedup();
    assert_eq!(ids.len(), 3);
    for check in [
        "UUID() <> ''",
        "SLEEP(0) = 0",
        "USER() <> ''",
        "UUID_SHORT() > 0",
    ] {
        assert_eq!(
            run(&mut s, &format!("CREATE TABLE c (a INT, CHECK ({check}))")),
            "E3814",
            "{check}"
        );
    }
}

fn connect(catalog: &SharedCatalog, connection_id: u32) -> Session {
    let config = SessionConfig {
        connection_id,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, catalog.clone())
}

#[test]
fn user_locks_belong_to_a_session() {
    let catalog = SharedCatalog::new();
    let mut a = connect(&catalog, 11);
    let mut b = connect(&catalog, 12);
    let long = "x".repeat(65);
    check(
        &mut a,
        &[
            ("GET_LOCK('a',0)", "1"),
            ("GET_LOCK('A',0)", "1"),
            ("GET_LOCK('b',NULL)", "1"),
            ("IS_USED_LOCK('a')", "11"),
            ("IS_FREE_LOCK('a')", "0"),
            ("IS_FREE_LOCK('nope')", "1"),
            ("IS_USED_LOCK('nope')", "NULL"),
            ("RELEASE_LOCK('nope')", "NULL"),
            ("GET_LOCK(NULL,0)", "E3057"),
            ("GET_LOCK('',0)", "E3057"),
            (&format!("GET_LOCK('{long}',0)"), "E4163"),
            (&format!("GET_LOCK('{}',0)", "é".repeat(64)), "1"),
        ],
    );
    check(
        &mut b,
        &[
            ("GET_LOCK('a',0)", "0"),
            ("RELEASE_LOCK('a')", "0"),
            ("IS_USED_LOCK('a')", "11"),
            ("RELEASE_ALL_LOCKS()", "0"),
        ],
    );
    let started = std::time::Instant::now();
    assert_eq!(run(&mut b, "SELECT GET_LOCK('a',0.1)"), "0");
    assert!(started.elapsed().as_millis() >= 100);
    // Taken twice, so held until released twice.
    assert_eq!(run(&mut a, "SELECT RELEASE_LOCK('a')"), "1");
    assert_eq!(run(&mut b, "SELECT GET_LOCK('a',0)"), "0");
    assert_eq!(run(&mut a, "SELECT RELEASE_LOCK('a')"), "1");
    assert_eq!(run(&mut b, "SELECT GET_LOCK('a',0)"), "1");
    assert_eq!(run(&mut a, "SELECT RELEASE_ALL_LOCKS()"), "2");
    // A session that ends gives its locks up.
    drop(b);
    assert_eq!(run(&mut a, "SELECT IS_FREE_LOCK('a')"), "1");
}

#[test]
fn a_waiting_get_lock_is_woken_and_detects_deadlocks() {
    let catalog = SharedCatalog::new();
    let mut a = connect(&catalog, 21);
    let mut b = connect(&catalog, 22);
    assert_eq!(run(&mut a, "SELECT GET_LOCK('one',0)"), "1");
    assert_eq!(run(&mut b, "SELECT GET_LOCK('two',0)"), "1");
    let waiter = std::thread::spawn(move || {
        let got = run(&mut b, "SELECT GET_LOCK('one',20)");
        (got, run(&mut b, "SELECT RELEASE_ALL_LOCKS()"))
    });
    // Waits for the other session to wait for 'one'.
    wait_until("the other session waits for 'one'", || {
        catalog.user_lock_waiters() > 0
    });
    assert_eq!(run(&mut a, "SELECT GET_LOCK('two',20)"), "E3058");
    assert_eq!(run(&mut a, "SELECT RELEASE_LOCK('one')"), "1");
    assert_eq!(waiter.join().unwrap(), ("1".to_owned(), "2".to_owned()));
}

#[test]
fn strings_made_of_numbers_are_text() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("SUBSTRING(12345,2,2)", "23"),
            ("MID('abcdef',2,3)", "bcd"),
            ("LEFT(12345,2)", "12"),
            ("LOWER(123)", "123"),
            ("CONCAT(1,2.50)", "12.50"),
            ("LPAD(7,3,'0')", "007"),
        ],
    );
}

/// A subquery with a random function runs again for each row, so the rows it matches vary.
#[test]
fn a_volatile_subquery_condition_is_not_answered_from_one_run() {
    let mut s = Session::new();
    s.execute_one("CREATE TABLE n (id INT PRIMARY KEY)")
        .unwrap();
    let ids: Vec<String> = (0..400).map(|i| format!("({i})")).collect();
    s.execute_one(&format!("INSERT INTO n VALUES {}", ids.join(",")))
        .unwrap();
    for condition in [
        "id IN (SELECT FLOOR(RAND() * 400))",
        "id = ANY (SELECT FLOOR(RAND() * 400) FROM n WHERE id = 1)",
        "id = (SELECT FLOOR(RAND() * 400))",
        "id = FLOOR(RAND() * 400)",
    ] {
        for from in ["n", "n x JOIN n USING (id)"] {
            let sql = format!("SELECT COUNT(*) FROM {from} WHERE {condition}");
            let mut counts = std::collections::BTreeSet::new();
            for _ in 0..30 {
                match s.execute_one(&sql).unwrap() {
                    QueryOutput::Rows { rows, .. } => counts.insert(rows[0][0].to_string()),
                    other => panic!("{sql}: {other:?}"),
                };
            }
            // One run for all rows would match exactly one row every time.
            assert!(counts.len() > 1, "{sql}: always {counts:?}");
        }
    }
}

/// Every case is `(SQL, expected, the different codes of its warnings)`; the warnings of a
/// statement that fails are not compared.
fn check_with_warnings(session: &mut Session, cases: &[(&str, &str, &[u16])]) {
    let mut failures = Vec::new();
    for (sql, expected, codes) in cases {
        let got = run(session, sql);
        let mut warned = warning_codes(session);
        warned.dedup();
        if got != *expected || (!got.starts_with('E') && warned != *codes) {
            failures.push(format!(
                "{sql}\n    expected {expected} {codes:?}\n    got      {got} {warned:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn arguments_and_casts_read_the_number_at_the_start_of_a_string() {
    check_with_warnings(
        &mut Session::new(),
        &[
            ("SELECT SUBSTRING('abcd', '2x')", "bcd", &[1292]),
            ("SELECT SUBSTRING('abcd', 1.5)", "bcd", &[]),
            ("SELECT SUBSTRING('abcd', '-2', '1.9')", "c", &[1292]),
            ("SELECT LEFT('abcd', '1.9')", "a", &[1292]),
            ("SELECT LEFT('abcd', 2.5e0)", "ab", &[]),
            ("SELECT RIGHT('abcd', ' 2')", "cd", &[]),
            ("SELECT LPAD('a', '3', '-')", "--a", &[]),
            ("SELECT RPAD('a', 'x', '-')", "", &[1292]),
            ("SELECT REPEAT('ab', '2')", "abab", &[]),
            ("SELECT LOCATE('a', 'aaa', '2x')", "2", &[1292]),
            ("SELECT SUBSTRING_INDEX('a,b,c', ',', '2x')", "a,b", &[1292]),
            ("SELECT INSERT('abc', '2', '1x', 'Z')", "aZc", &[1292]),
            ("SELECT ROUND(1.25, '1x')", "1.3", &[1292]),
            ("SELECT '6x' & 3", "2", &[1292]),
            ("SELECT '1x' << 2", "4", &[1292]),
            ("SELECT ~'0'", "18446744073709551615", &[]),
            ("SELECT '' | 1", "1", &[1292]),
            ("SELECT '7x' DIV 2", "3", &[1292]),
            ("SELECT '1x' XOR 0", "1", &[1292]),
            ("SELECT 'x' IS TRUE", "0", &[1292]),
            ("SELECT NULL XOR '1x'", "NULL", &[]),
            ("SELECT IF('1x', 1, 2)", "1", &[1292]),
            ("SELECT CASE WHEN '0x' THEN 1 ELSE 2 END", "2", &[1292]),
            ("SELECT HEX(UNHEX('zz'))", "NULL", &[1411]),
            ("SELECT CONV('9z', 10, 16)", "9", &[]),
            ("SELECT CONV('z', 10, 16)", "0", &[1292]),
            ("SELECT CAST('abc' AS CHAR(2))", "ab", &[1292]),
            ("SELECT CAST(12345 AS CHAR(3))", "123", &[1292]),
            ("SELECT HEX(CAST('abc' AS BINARY(2)))", "6162", &[1292]),
            ("SELECT HEX(CAST('ab' AS BINARY(3)))", "616200", &[]),
            ("SELECT CAST('24' AS YEAR)", "2024", &[]),
            ("SELECT CAST('0024' AS YEAR)", "2024", &[]),
            ("SELECT CAST(0 AS YEAR)", "0", &[]),
            ("SELECT CAST('0' AS YEAR)", "2000", &[]),
            ("SELECT CAST(70 AS YEAR)", "1970", &[]),
            ("SELECT CAST('2155' AS YEAR)", "2155", &[]),
            ("SELECT CAST(24.5 AS YEAR)", "2025", &[]),
            ("SELECT CAST(DATE'1999-01-01' AS YEAR)", "1999", &[]),
            ("SELECT CAST('2024-05-05' AS YEAR)", "2024", &[1292]),
            ("SELECT CAST('24x' AS YEAR)", "2024", &[1292]),
            ("SELECT CAST('2156' AS YEAR)", "NULL", &[1292]),
            ("SELECT CAST(100 AS YEAR)", "NULL", &[1292]),
            ("SELECT CAST('x' AS YEAR)", "NULL", &[1525]),
            ("SELECT CAST('' AS YEAR)", "NULL", &[1525]),
            ("SELECT CAST(-5 AS YEAR)", "NULL", &[1292]),
            ("SELECT CAST(TRUE AS YEAR)", "2001", &[]),
            ("SELECT CAST(NULL AS YEAR)", "NULL", &[]),
        ],
    );
}

#[test]
fn a_time_with_a_fraction_is_no_date() {
    // A `Value` prints a fraction with six digits.
    check_with_warnings(
        &mut Session::new(),
        &[
            ("SELECT TIME('10:11:12.123456')", "10:11:12.123456", &[]),
            ("SELECT HOUR('10:11:12.12')", "10", &[]),
            ("SELECT MINUTE('10:11:12.123')", "11", &[]),
            ("SELECT TIME_TO_SEC('123:11:12.1234')", "443472", &[]),
            (
                "SELECT CAST('10:11:12.5000' AS TIME(1))",
                "10:11:12.500000",
                &[],
            ),
            (
                "SELECT TIMEDIFF('10:11:12.5000', '10:11:11.0000')",
                "00:00:01.500000",
                &[],
            ),
            (
                "SELECT ADDTIME('10:11:12.5000', '0:0:1.123456')",
                "10:11:13.623456",
                &[],
            ),
            (
                "SELECT SUBTIME('2024-01-01 10:00:00', '00:00:00.500000')",
                "2024-01-01 09:59:59.500000",
                &[],
            ),
            (
                "SELECT TIMESTAMP('2024-01-01', '10:11:12.123456')",
                "2024-01-01 10:11:12.123456",
                &[],
            ),
            (
                "SELECT TIME_FORMAT('10:11:12.123456', '%H:%i:%s.%f')",
                "10:11:12.123456",
                &[],
            ),
            (
                "SELECT TIME('2024-02-28 10:11:12.5')",
                "10:11:12.500000",
                &[],
            ),
            ("SELECT TIME('0000-00-00 10:11:12')", "10:11:12", &[]),
            ("SELECT TIME('2024-02-00 10:11:12')", "10:11:12", &[]),
            (
                "SELECT TIMEDIFF('20240228101112', '20240228101100')",
                "00:00:12",
                &[],
            ),
            ("SELECT TIME('2024-02-30 10:00:00')", "NULL", &[1292]),
            ("SELECT HOUR('2024-02-28 25:00:00')", "NULL", &[1292]),
            (
                "SELECT TIMEDIFF('2024-02-30 10:00:00', '10:00:00')",
                "NULL",
                &[1292],
            ),
        ],
    );
}

#[test]
fn a_bad_argument_fails_a_statement_that_writes_in_strict_mode() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE x (id INT PRIMARY KEY AUTO_INCREMENT, d DATE, t TIME, n INT, s VARCHAR(20))",
    );
    exec_ok(&mut s, "INSERT INTO x (id, n) VALUES (1000, 1)");
    check_with_warnings(
        &mut s,
        &[
            ("INSERT INTO x (d) VALUES (DATE('abc'))", "E1292", &[]),
            (
                "INSERT INTO x (d) VALUES (DATE('2024-01-01 junk'))",
                "E1292",
                &[],
            ),
            ("INSERT INTO x (n) VALUES (YEAR('abc'))", "E1292", &[]),
            (
                "INSERT INTO x (d) VALUES (DATE_ADD('abc', INTERVAL 1 DAY))",
                "E1292",
                &[],
            ),
            (
                "INSERT INTO x (d) VALUES (DATE_ADD('9999-12-31', INTERVAL 1 DAY))",
                "E1441",
                &[],
            ),
            (
                "INSERT INTO x (d) VALUES (STR_TO_DATE('abc', '%Y-%m-%d'))",
                "E1411",
                &[],
            ),
            ("INSERT INTO x (t) VALUES (TIME('abc'))", "E1292", &[]),
            ("INSERT INTO x (n) VALUES (LOG(0))", "E3020", &[]),
            (
                "INSERT INTO x (n) VALUES (LENGTH(SUBSTRING('abc', '1x')))",
                "E1292",
                &[],
            ),
            ("INSERT INTO x (n) VALUES (IF('1x', 1, 0))", "E1292", &[]),
            ("INSERT INTO x (n) VALUES ('1x' & 1)", "E1292", &[]),
            ("INSERT INTO x (n) VALUES ('1x' DIV 1)", "E1292", &[]),
            (
                "INSERT INTO x (n) VALUES (LENGTH(UNHEX('zz')))",
                "E1411",
                &[],
            ),
            (
                "INSERT INTO x (n) VALUES (LENGTH(REPEAT('a', 100000000)))",
                "E1301",
                &[],
            ),
            (
                "INSERT INTO x (n) VALUES (CAST('24x' AS YEAR))",
                "E1292",
                &[],
            ),
            (
                "INSERT INTO x (s) VALUES (CAST('abc' AS CHAR(2)))",
                "E1292",
                &[],
            ),
            ("INSERT INTO x (n) SELECT YEAR('abc')", "E1292", &[]),
            (
                "INSERT INTO x (s) SELECT GROUP_CONCAT(YEAR('abc'))",
                "E1292",
                &[],
            ),
            ("REPLACE INTO x (n) VALUES (YEAR('abc'))", "E1292", &[]),
            (
                "INSERT INTO x (id, n) VALUES (1000, 1) ON DUPLICATE KEY UPDATE n = YEAR('abc')",
                "E1292",
                &[],
            ),
            ("UPDATE x SET n = 5 WHERE DATE('abc') IS NULL", "E1292", &[]),
            ("DELETE FROM x WHERE YEAR('abc') IS NULL", "E1292", &[]),
            ("CREATE TABLE y AS SELECT YEAR('abc') AS a", "E1292", &[]),
            (
                "CREATE TABLE y AS SELECT CAST('5x' AS SIGNED) AS a",
                "E1292",
                &[],
            ),
            ("INSERT INTO x (n) VALUES (1/0)", "OK 1", &[]),
            (
                "INSERT INTO x (n) VALUES (INET_ATON('1.2.3.x'))",
                "E1411",
                &[],
            ),
            (
                "INSERT INTO x (n) VALUES (LENGTH(FROM_BASE64('?')))",
                "OK 1",
                &[],
            ),
            (
                "INSERT INTO x (n) VALUES (LENGTH(UNCOMPRESS('abc')))",
                "OK 1",
                &[1259],
            ),
            ("SET @a = YEAR('abc')", "OK 0", &[1292]),
            (
                "INSERT IGNORE INTO x (n) VALUES (YEAR('abc'))",
                "OK 1",
                &[1292],
            ),
            (
                "UPDATE IGNORE x SET n = 5 WHERE id = 1000 AND YEAR('abc') IS NULL",
                "OK 1",
                &[1292],
            ),
            ("SELECT COUNT(*), SUM(n) FROM x", "5|5", &[]),
        ],
    );
    exec_ok(&mut s, "SET sql_mode = ''");
    check_with_warnings(
        &mut s,
        &[
            ("INSERT INTO x (n) VALUES (YEAR('abc'))", "OK 1", &[1292]),
            (
                "CREATE TABLE y AS SELECT CAST('5x' AS SIGNED) AS a",
                "OK 1",
                &[1292],
            ),
            ("SELECT a FROM y", "5", &[]),
        ],
    );
}

#[test]
fn json_and_time_values_as_conditions() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE j (id INT PRIMARY KEY, j JSON, t TIME)",
    );
    exec_ok(
        &mut s,
        r#"INSERT INTO j VALUES (1, 'true', '00:00:00'), (2, 'false', '00:00:01'), (3, '0', NULL),
           (4, '1', NULL), (5, '0.0', NULL), (6, '"0"', NULL), (7, '"x"', NULL), (8, '[]', NULL),
           (9, '{}', NULL), (10, 'null', NULL), (11, '0.5', NULL), (12, NULL, NULL)"#,
    );
    // As a condition of its own a JSON value is compared with the JSON number 0, elsewhere it is
    // read as a number.
    check(
        &mut s,
        &[
            ("id FROM j WHERE j ORDER BY id", "1;2;4;6;7;8;9;10;11"),
            ("id FROM j WHERE NOT j ORDER BY id", "3;5"),
            (
                "id FROM j WHERE JSON_EXTRACT(j, '$') ORDER BY id",
                "1;2;4;6;7;8;9;10;11",
            ),
            (
                "id FROM j WHERE j->'$' AND id < 20 ORDER BY id",
                "1;2;4;6;7;8;9;10;11",
            ),
            (
                "id FROM j a WHERE EXISTS (SELECT 1 FROM j b WHERE b.id = a.id AND b.j) ORDER BY id",
                "1;2;4;6;7;8;9;10;11",
            ),
            (
                "a.id FROM j a JOIN j b ON a.id = b.id AND b.j ORDER BY a.id",
                "1;2;4;6;7;8;9;10;11",
            ),
            (
                "GROUP_CONCAT(IF(j, 1, 2) ORDER BY id) FROM j",
                "1,2,2,1,2,2,2,2,2,2,1,2",
            ),
            (
                "GROUP_CONCAT(CASE WHEN j THEN 1 ELSE 2 END ORDER BY id) FROM j",
                "1,2,2,1,2,2,2,2,2,2,1,2",
            ),
            (
                "GROUP_CONCAT(CASE WHEN JSON_EXTRACT(j, '$') THEN 1 ELSE 2 END ORDER BY id) FROM j",
                "1,2,2,1,2,2,2,2,2,2,1,2",
            ),
            (
                "j + 0, -j, ABS(j), j * 1.5 FROM j WHERE id < 4 ORDER BY id",
                "1|-1|1|1.5;0|0|0|0;0|0|0|0",
            ),
            ("SUM(j) FROM j WHERE id < 6", "2"),
            ("id FROM j WHERE t ORDER BY id", "2"),
            (
                "IF(t, 1, 2), CASE WHEN t THEN 1 ELSE 2 END, NOT t, t IS TRUE FROM j WHERE id < 4 ORDER BY id",
                "2|2|1|0;1|1|0|1;2|2|NULL|0",
            ),
        ],
    );
}
