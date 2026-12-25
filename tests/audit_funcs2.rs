#![forbid(unsafe_code)]

//! Date and time, JSON, aggregate, window, string and encryption functions return what MySQL
//! 8.4.9 returns. Every expected value here was taken from a MySQL 8.4.9 server.

use rustsql::{QueryOutput, Session, Value};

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

/// Every case is `(SQL, expected)`; SQL that does not start a statement follows `SELECT`.
fn check(session: &mut Session, cases: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (expr, expected) in cases {
        let sql = match expr.split_whitespace().next() {
            Some("SELECT" | "WITH" | "INSERT" | "CREATE" | "UPDATE" | "SET") => (*expr).to_owned(),
            _ => format!("SELECT {expr}"),
        };
        let got = run(session, &sql);
        if got != *expected {
            failures.push(format!(
                "{sql}\n    expected {expected}\n    got      {got}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn parts_of_dates_and_times() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "DATE('2024-1-2'), DATE(20240102), DATE('24.1.2'), DATE(240102)",
                "2024-01-02|2024-01-02|2024-01-02|2024-01-02",
            ),
            ("DATE('2024-02-30'), DATE('abc')", "NULL|NULL"),
            (
                "YEAR('2024-03-15'), MONTH(20240315), DAY('abc'), QUARTER('2024-11-15')",
                "2024|3|NULL|4",
            ),
            (
                "HOUR('272:59:59'), MINUTE('13:45:30'), SECOND('13:45:30.5'), HOUR('2024-03-15')",
                "272|45|30|0",
            ),
            (
                "DAYNAME('2024-03-15'), MONTHNAME('2024-03-15'), DAYOFWEEK('2024-03-15')",
                "Friday|March|6",
            ),
            (
                "WEEKDAY('2024-03-15'), DAYOFYEAR('2024-03-15'), LAST_DAY('2024-02-10')",
                "4|75|2024-02-29",
            ),
            (
                "WEEK('2024-01-01', 0), WEEK('2024-01-01', 1), WEEK('2024-01-01', 2), \
                 WEEK('2024-01-01', 3), WEEK('2024-01-01', 4), WEEK('2024-01-01', 7)",
                "0|1|53|1|1|1",
            ),
            (
                "YEARWEEK('2024-12-31'), YEARWEEK('2024-12-31', 1), YEARWEEK('1987-01-01'), \
                 WEEKOFYEAR('2024-12-31')",
                "202452|202501|198652|1",
            ),
            (
                "TO_DAYS('2024-01-01'), TO_SECONDS('2024-01-01 01:00:00'), FROM_DAYS(739251)",
                "739251|63871290000|2024-01-01",
            ),
            (
                "EXTRACT(YEAR_MONTH FROM '2024-03-15 13:45:30.123456'), \
                 EXTRACT(DAY_MICROSECOND FROM '2024-03-15 13:45:30.123456'), \
                 EXTRACT(WEEK FROM '2024-03-15'), EXTRACT(DAY_MINUTE FROM TIME '-26:01:02')",
                "202403|15134530123456|10|-2601",
            ),
            (
                "PERIOD_ADD(202401, 2), PERIOD_DIFF(202403, 202401)",
                "202403|2",
            ),
            ("PERIOD_ADD(202413, 1)", "E1210"),
        ],
    );
}

#[test]
fn building_and_converting_dates_and_times() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "MAKEDATE(2024, 60), MAKEDATE(2024, 0), MAKETIME(12, 15, 30), MAKETIME(1, 60, 0)",
                "2024-02-29|NULL|12:15:30|NULL",
            ),
            (
                "SEC_TO_TIME(4000000), TIME_TO_SEC('-00:01:00'), TIME('1 2:3:4')",
                "838:59:59|-60|26:03:04",
            ),
            ("TIMESTAMP('2024-01-01', '12:30:00')", "2024-01-01 12:30:00"),
            (
                "UNIX_TIMESTAMP('2024-01-01 00:00:00'), UNIX_TIMESTAMP('1969-01-01')",
                "1704067200|0",
            ),
            (
                "FROM_UNIXTIME(1700000000), FROM_UNIXTIME(-1), FROM_UNIXTIME(1700000000, '%Y %D')",
                "2023-11-14 22:13:20|NULL|2023 14th",
            ),
            (
                "CONVERT_TZ('2024-01-01 12:00:00', '+00:00', '+10:00'), \
                 CONVERT_TZ('2024-01-01', 'UTC', '+01:00')",
                "2024-01-01 22:00:00|NULL",
            ),
            (
                "DATEDIFF('2024-03-01', '2024-01-01'), TIMEDIFF('10:00:00', '11:30:00')",
                "60|-01:30:00",
            ),
            (
                "ADDTIME('01:00:00', '2:00:00.5'), SUBTIME('2024-01-01 00:00:00', '00:00:01')",
                "03:00:00.500000|2023-12-31 23:59:59",
            ),
            (
                "TIMESTAMPADD(MONTH, 1, '2024-01-31'), TIMESTAMPADD(SQL_TSI_DAY, 1, '2024-01-31')",
                "2024-02-29|2024-02-01",
            ),
            (
                "TIMESTAMPDIFF(YEAR, '2020-02-29', '2021-02-28'), \
                 TIMESTAMPDIFF(QUARTER, '2024-01-01', '2023-01-01'), \
                 TIMESTAMPDIFF(DAY, '2024-01-01 12:00', '2024-01-02 11:00')",
                "0|-4|0",
            ),
            (
                "CAST('2024-1-2 3' AS DATETIME), CAST('10:20:30.456' AS TIME(2)), CAST('' AS DATE)",
                "2024-01-02 03:00:00|10:20:30.460000|NULL",
            ),
            (
                "LENGTH(NOW(3)), LENGTH(CURDATE()), LENGTH(CURTIME()), LENGTH(UTC_TIMESTAMP)",
                "23|10|8|19",
            ),
            (
                "LENGTH(LOCALTIME), LENGTH(SYSDATE(2)), LENGTH(UTC_TIME(1))",
                "19|22|10",
            ),
            (
                "DATE '2024-01-02' = '2024-1-2', DATE '2024-01-02' = '20240102'",
                "1|1",
            ),
        ],
    );
}

#[test]
fn interval_arithmetic() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "DATE_ADD('2024-01-01', INTERVAL '1:30' HOUR_MINUTE)",
                "2024-01-01 01:30:00",
            ),
            (
                "DATE_ADD('2024-01-01', INTERVAL '-1 10' DAY_HOUR)",
                "2023-12-30 14:00:00",
            ),
            (
                "DATE_ADD('2024-01-01', INTERVAL '2' YEAR_MONTH), \
                 DATE_ADD('2024-01-01', INTERVAL 1.5 SECOND)",
                "2024-03-01|2024-01-01 00:00:01.500000",
            ),
            (
                "DATE_ADD('2024-01-01', INTERVAL 1.5 DAY), \
                 DATE_ADD('2024-01-01', INTERVAL '1.5' DAY)",
                "2024-01-03|2024-01-02",
            ),
            (
                "INTERVAL 1 DAY + '2024-01-01', '2024-01-01' - INTERVAL 1 SECOND",
                "2024-01-02|2023-12-31 23:59:59",
            ),
            (
                "DATE_ADD(20240101, INTERVAL 1 DAY), DATE_ADD('9999-12-31', INTERVAL 1 DAY)",
                "2024-01-02|NULL",
            ),
            (
                "DATE_ADD(TIME '10:00:00', INTERVAL '1:1' MINUTE_SECOND)",
                "10:01:01",
            ),
        ],
    );
    check(
        &mut s,
        &[
            ("CREATE TABLE d (id INT PRIMARY KEY, d DATE)", "OK 0"),
            (
                "INSERT INTO d VALUES (1, '2024-1-2'), (2, '20240105'), (3, NULL)",
                "OK 3",
            ),
            (
                "SELECT id FROM d WHERE d < DATE_ADD('2024-1-1', INTERVAL 2 DAY)",
                "1",
            ),
            (
                "SELECT SUM(id) OVER (ORDER BY d RANGE BETWEEN INTERVAL '3 0' DAY_HOUR PRECEDING \
                 AND CURRENT ROW) FROM d WHERE d IS NOT NULL ORDER BY id",
                "1;3",
            ),
        ],
    );
}

#[test]
fn date_formats() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "DATE_FORMAT('2024-03-05 07:08:09.000010', \
                 '%a %b %c %D %d %e %f %H %h %I %i %j %k %l %M %m %p')",
                "Tue Mar 3 5th 05 5 000010 07 07 07 08 065 7 7 March 03 AM",
            ),
            (
                "DATE_FORMAT('2024-03-05 07:08:09', '%r|%S|%s|%T|%W|%w|%Y|%y|%%|%q|%')",
                "07:08:09 AM|09|09|07:08:09|Tuesday|2|2024|24|%|q|%",
            ),
            (
                "DATE_FORMAT('2024-12-31', '%U %u %V %v %X %x'), DATE_FORMAT('abc', '%Y')",
                "52 53 52 01 2024 2025|NULL",
            ),
            (
                "TIME_FORMAT('100:00:00', '%H %k %h %I %l'), TIME_FORMAT('13:45:30', '%W')",
                "100 100 04 04 4|NULL",
            ),
            (
                "GET_FORMAT(DATE, 'USA'), GET_FORMAT(DATETIME, 'INTERNAL')",
                "%m.%d.%Y|%Y%m%d%H%i%s",
            ),
            (
                "STR_TO_DATE('15/03/2024', '%d/%m/%Y'), STR_TO_DATE('March 5, 2024', '%M %e, %Y')",
                "2024-03-15|2024-03-05",
            ),
            (
                "STR_TO_DATE('10:11:12', '%H:%i:%s'), STR_TO_DATE('5 PM', '%l %p'), \
                 STR_TO_DATE('200442 Monday', '%X%V %W')",
                "10:11:12|17:00:00|2004-10-18",
            ),
            (
                "STR_TO_DATE('2024', '%Y'), STR_TO_DATE('13:00', '%h:%i'), \
                 STR_TO_DATE('2024-02-30', '%Y-%m-%d')",
                "2024-00-00|NULL|NULL",
            ),
        ],
    );
}

#[test]
fn json_search_merge_and_membership() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                r#"JSON_SEARCH('{"a":"abc","b":["x","abc"]}', 'all', 'abc')"#,
                r#"["$.a", "$.b[1]"]"#,
            ),
            (r#"JSON_SEARCH('["10%"]', 'one', '10!%', '!')"#, r#""$[0]""#),
            (r#"JSON_SEARCH('["abc"]', 'one', 'ABC')"#, "NULL"),
            (r#"JSON_SEARCH('[1]', 'two', 'x')"#, "E3154"),
            (
                r#"JSON_VALUE('{"a":1.50}', '$.a'), JSON_VALUE('{"a":"12"}', '$.a' RETURNING SIGNED)"#,
                "1.5|12",
            ),
            (
                r#"JSON_VALUE('{}', '$.a' DEFAULT 'no' ON EMPTY), JSON_VALUE('{"a":"x"}', '$.a' RETURNING SIGNED DEFAULT 0 ON ERROR)"#,
                "no|0",
            ),
            (r#"JSON_VALUE('{}', '$.a' ERROR ON EMPTY)"#, "E3966"),
            (
                r#"JSON_MERGE_PATCH('{"a":1,"b":2}', '{"b":null,"c":3}'), JSON_MERGE_PATCH(NULL, '[1]')"#,
                r#"{"a": 1, "c": 3}|[1]"#,
            ),
            (
                r#"JSON_MERGE_PRESERVE('{"a":1}', '{"a":[2]}'), JSON_MERGE_PRESERVE('1', '{"a":1}')"#,
                r#"{"a": [1, 2]}|[1, {"a": 1}]"#,
            ),
            (
                r#"2 MEMBER OF('[1,2]'), '2' MEMBER OF('[1,2]'), JSON_OVERLAPS('[1,3]', '[2,3]'), JSON_OVERLAPS('[[1,2]]', '[1]')"#,
                "1|0|1|0",
            ),
            (
                r#"JSON_DEPTH('[1,[2]]'), JSON_STORAGE_SIZE('{"a":1,"b":"xyz"}'), JSON_STORAGE_SIZE('[100000, 3.14, 12345678901]'), JSON_LENGTH('[1,[2]]', '$[*]')"#,
                "3|25|34|2",
            ),
            (
                r#"JSON_PRETTY('{"a":[1,{}]}')"#,
                "{\n  \"a\": [\n    1,\n    {}\n  ]\n}",
            ),
            ("JSON_QUOTE('null')", r#""null""#),
            ("JSON_QUOTE(1)", "E3064"),
            (
                r#"JSON_ARRAY_APPEND('[1,[2]]', '$[1]', 3, '$[0]', 4), JSON_ARRAY_INSERT('[1,3]', '$[1]', 2)"#,
                "[[1, 4], [2, 3]]|[1, 2, 3]",
            ),
            ("JSON_ARRAY_INSERT('[1]', '$', 2)", "E3165"),
            (
                "JSON_ARRAY(1, 2.50, TIME '01:02:03', x'41')",
                r#"[1, 2.50, "01:02:03.000000", "base64:type15:QQ=="]"#,
            ),
            (
                r#"JSON_SCHEMA_VALID('{"type":"object","required":["a"]}', '{}')"#,
                "0",
            ),
            (
                r#"JSON_SCHEMA_VALIDATION_REPORT('{"properties":{"a":{"maximum":5}}}', '{"a":6}')"#,
                r##"{"valid": false, "reason": "The JSON document location '#/a' failed requirement 'maximum' at JSON Schema location '#/properties/a'", "schema-location": "#/properties/a", "document-location": "#/a", "schema-failed-keyword": "maximum"}"##,
            ),
        ],
    );
}

#[test]
fn json_table() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            ("CREATE TABLE jt (id INT PRIMARY KEY, doc JSON)", "OK 0"),
            (
                r#"INSERT INTO jt VALUES (1, '{"items":[{"n":"a","q":1,"tags":["x","y"]},{"n":"b","q":"zz"}]}'), (2, '{"items":[]}'), (3, NULL)"#,
                "OK 3",
            ),
            (
                "SELECT jt.id, t.* FROM jt, JSON_TABLE(jt.doc, '$.items[*]' COLUMNS (\
                 ord FOR ORDINALITY, n VARCHAR(5) PATH '$.n', \
                 q INT PATH '$.q' DEFAULT '-1' ON ERROR, has INT EXISTS PATH '$.tags', \
                 NESTED PATH '$.tags[*]' COLUMNS (tag CHAR(3) PATH '$'))) AS t \
                 ORDER BY jt.id, t.ord, t.tag",
                "1|1|a|1|1|x;1|1|a|1|1|y;1|2|b|-1|0|NULL",
            ),
            (
                "SELECT jt.id, t.n FROM jt LEFT JOIN JSON_TABLE(jt.doc, '$.items[*]' \
                 COLUMNS (n VARCHAR(5) PATH '$.n')) t ON TRUE ORDER BY jt.id, t.n",
                "1|a;1|b;2|NULL;3|NULL",
            ),
            (
                "SELECT * FROM JSON_TABLE('{\"x\":[1,2],\"y\":[3]}', '$' COLUMNS (\
                 NESTED PATH '$.x[*]' COLUMNS (x INT PATH '$'), \
                 NESTED PATH '$.y[*]' COLUMNS (y INT PATH '$'))) t",
                "1|NULL;2|NULL;NULL|3",
            ),
            (
                "SELECT * FROM JSON_TABLE('[{}]', '$[*]' COLUMNS (v INT PATH '$.a' ERROR ON EMPTY)) t",
                "E3665",
            ),
        ],
    );
}

fn aggregate_table(s: &mut Session) {
    check(
        s,
        &[
            (
                "CREATE TABLE ag (id INT PRIMARY KEY, g INT, x INT, dt DATE, b VARBINARY(4))",
                "OK 0",
            ),
            (
                "INSERT INTO ag VALUES (1,1,10,'2024-01-01',x'0f0f'), (2,1,20,'2024-02-01',x'ff00'), \
                 (3,1,20,NULL,NULL), (4,2,7,'2023-01-01',x'0101'), (5,3,NULL,NULL,NULL)",
                "OK 5",
            ),
        ],
    );
}

#[test]
fn statistical_and_bit_aggregates() {
    let mut s = Session::new();
    aggregate_table(&mut s);
    check(
        &mut s,
        &[
            (
                "SELECT STD(x), STDDEV_SAMP(x), VARIANCE(x), VAR_SAMP(x), BIT_AND(x), BIT_OR(x), BIT_XOR(x) FROM ag",
                "5.84700778176325|6.751543033509698|34.1875|45.583333333333336|0|31|13",
            ),
            (
                "SELECT g, BIT_XOR(b), VAR_POP(x) > 0 FROM ag GROUP BY g ORDER BY g",
                "1|xf00f|1;2|x0101|0;3|x00000000|NULL",
            ),
            (
                "SELECT STD(x), VAR_SAMP(x), BIT_AND(x), BIT_OR(x) FROM ag WHERE id > 100",
                "NULL|NULL|18446744073709551615|0",
            ),
            ("SELECT g FROM ag GROUP BY g HAVING VARIANCE(x) > 1", "1"),
            (
                "SELECT ANY_VALUE(g), AVG(dt), SUM(dt) FROM ag WHERE id = 1",
                "1|20240101.0000|20240101",
            ),
        ],
    );
}

#[test]
fn window_functions() {
    let mut s = Session::new();
    aggregate_table(&mut s);
    check(
        &mut s,
        &[
            (
                "SELECT id, PERCENT_RANK() OVER w, CUME_DIST() OVER w, NTILE(3) OVER w, \
                 NTH_VALUE(x, 2) OVER w FROM ag WINDOW w AS (ORDER BY x) ORDER BY id",
                "1|0.5|0.6|2|7;2|0.75|1|2|7;3|0.75|1|3|7;4|0.25|0.4|1|7;5|0|0.2|1|NULL",
            ),
            (
                "SELECT id, STD(x) OVER w, BIT_OR(x) OVER w, JSON_ARRAYAGG(x) OVER w FROM ag \
                 WINDOW w AS (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) ORDER BY id",
                "1|0|10|[10];2|5|30|[10, 20];3|0|20|[20, 20];4|6.5|23|[20, 7];5|0|7|[7, null]",
            ),
            (
                "SELECT LEAD(id, 1, 0) RESPECT NULLS OVER (ORDER BY id) FROM ag WHERE id > 3",
                "5;0",
            ),
            ("SELECT NTILE(0) OVER () FROM ag", "E1210"),
            ("SELECT NTH_VALUE(x, 0) OVER () FROM ag", "E1210"),
            ("SELECT LAG(x) IGNORE NULLS OVER () FROM ag", "E1235"),
            ("SELECT GROUP_CONCAT(x) OVER () FROM ag", "E1235"),
        ],
    );
}

#[test]
fn a_large_moving_frame_is_not_quadratic() {
    let mut s = Session::new();
    check(
        &mut s,
        &[("CREATE TABLE big (id INT PRIMARY KEY, x INT)", "OK 0")],
    );
    let rows: Vec<String> = (0..100_000).map(|i| format!("({i},{})", i % 97)).collect();
    for chunk in rows.chunks(1000) {
        let sql = format!("INSERT INTO big VALUES {}", chunk.join(","));
        assert_eq!(run(&mut s, &sql), "OK 1000");
    }
    let start = std::time::Instant::now();
    let got = run(
        &mut s,
        "SELECT MAX(v), MAX(o) FROM (SELECT VARIANCE(x) OVER w AS v, BIT_OR(x) OVER w AS o \
         FROM big WINDOW w AS (ORDER BY id ROWS BETWEEN 50000 PRECEDING AND CURRENT ROW)) t",
    );
    assert!(got.ends_with("|127"), "{got}");
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}

#[test]
fn encryption_compression_and_strings() {
    let mut s = Session::new();
    check(
        &mut s,
        &[
            (
                "HEX(AES_ENCRYPT('text','key')), AES_DECRYPT(AES_ENCRYPT('text','key'),'key') = 'text'",
                "15E36637363712FC2E699B9C95B75393|1",
            ),
            (
                "HEX(AES_ENCRYPT('a long secret value that spans blocks','a key that is longer than sixteen bytes'))",
                "5335E719F0E7FD8120265851DF00D34412F37C2B66B2AFF29F7210218F0DDFD80589792136DEF33FFD233733FBB40A56",
            ),
            ("AES_DECRYPT('abc','k'), AES_ENCRYPT(NULL,'k')", "NULL|NULL"),
            (
                "HEX(COMPRESS('hello')), HEX(COMPRESS(REPEAT('a',100)))",
                "05000000789CCB48CDC9C90700062C0215|64000000789C4B4CA43D00007A4725E5",
            ),
            (
                "UNCOMPRESS(COMPRESS(REPEAT('ab',20))) = REPEAT('ab',20), UNCOMPRESSED_LENGTH(COMPRESS('abc')), LENGTH(COMPRESS(''))",
                "1|3|0",
            ),
            ("UNCOMPRESS('garbage')", "NULL"),
            (
                "HEX(WEIGHT_STRING('ab' COLLATE utf8mb4_bin AS CHAR(4))), HEX(WEIGHT_STRING('ab' AS BINARY(4)))",
                "000061000062000020000020|61620000",
            ),
            (
                "CONVERT('abc' USING latin1), CONVERT('é€' USING ascii), CHAR(77,121 USING latin1)",
                "abc|??|My",
            ),
            (
                "UPPER('àbçß'), LOWER('İ'), 'Robert' SOUNDS LIKE 'Rupert', INTERVAL(23,1,15,17,30)",
                "ÀBÇß|i|1|3",
            ),
            (
                "CAST(-1 AS UNSIGNED), VALIDATE_PASSWORD_STRENGTH('abc')",
                "18446744073709551615|0",
            ),
        ],
    );
}

/// Drivers send a whole number as a double or a string.
#[test]
fn whole_numbers_of_windows_as_parameters() {
    let mut s = Session::new();
    for sql in [
        "CREATE TABLE w (x INT PRIMARY KEY)",
        "INSERT INTO w VALUES (1),(2),(4)",
    ] {
        s.execute_one(sql).unwrap();
    }
    let rows = "SELECT SUM(x) OVER (ORDER BY x ROWS ? PRECEDING) FROM w";
    let tile = "SELECT NTILE(?) OVER (ORDER BY x) FROM w";
    let text = || Value::Text("2".into());
    for (sql, param) in [(rows, Value::Float(1.0)), (tile, text())] {
        s.execute_with_params(sql, &[param])
            .unwrap_or_else(|e| panic!("{sql}: {}", e.message));
    }
    let e = s
        .execute_with_params(tile, &[Value::Float(1.5)])
        .unwrap_err();
    assert_eq!(e.errno, 1210);
}
