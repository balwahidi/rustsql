//! Date parts and JSON paths have a direct form for columns. It must give what the general form
//! gives, which these tests reach by hiding the column in an expression.

use rustsql::{QueryOutput, Session};

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<String>> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| row.iter().map(ToString::to_string).collect())
            .collect(),
        QueryOutput::Exec { .. } => Vec::new(),
    }
}

#[test]
fn date_parts_of_columns_equal_those_of_text() {
    // A session time zone needs a data directory.
    let dir = std::env::temp_dir().join(format!("rustsql_fast_fn_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = Session::open(&dir).unwrap();
    rows(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, d DATE, dt DATETIME(6), ts TIMESTAMP(3) NULL)",
    );
    for (id, day) in [
        "0001-01-01",
        "0004-02-29",
        "1900-02-28",
        "1969-12-31",
        "1970-01-01",
        "1999-12-31",
        "2000-02-29",
        "2023-01-01",
        "2024-02-29",
        "2024-12-30",
        "2024-12-31",
        "9999-12-31",
    ]
    .iter()
    .enumerate()
    {
        // TIMESTAMP holds 1970 to 2038.
        let ts = if day.starts_with("20") {
            format!("'{day} 23:59:58.123'")
        } else {
            "NULL".to_owned()
        };
        rows(
            &mut s,
            &format!("INSERT INTO t VALUES ({id}, '{day}', '{day} 13:07:59.999999', {ts})"),
        );
    }
    rows(&mut s, "INSERT INTO t VALUES (99, NULL, NULL, NULL)");
    rows(&mut s, "SET time_zone = '+05:30'");
    for column in ["d", "dt", "ts"] {
        for function in [
            "YEAR({})",
            "month({})",
            "DAY({})",
            "DAYOFMONTH({})",
            "QUARTER({})",
            "DAYOFYEAR({})",
            "DAYOFWEEK({})",
            "WEEKDAY({})",
            "TO_DAYS({})",
            "HOUR({})",
            "MINUTE({})",
            "SECOND({})",
            "EXTRACT(YEAR FROM {})",
            "EXTRACT(MONTH FROM {})",
            "EXTRACT(DAY FROM {})",
            "EXTRACT(QUARTER FROM {})",
            "EXTRACT(HOUR FROM {})",
            "EXTRACT(MINUTE FROM {})",
            "EXTRACT(SECOND FROM {})",
            "EXTRACT(YEAR_MONTH FROM {})",
            "YEAR({}) * 100 + MONTH({})",
        ] {
            let direct = function.replace("{}", column);
            // `CONCAT` gives text, which only the general form reads. HOUR and the like read the
            // text of a date without a time as a time.
            let text = if column == "d" {
                "CONCAT(d, ' 00:00:00')".to_owned()
            } else {
                format!("CONCAT({column})")
            };
            let general = function.replace("{}", &text);
            let sql = format!("SELECT id, {direct}, {general} FROM t ORDER BY id");
            for row in rows(&mut s, &sql) {
                assert_eq!(row[1], row[2], "{direct} of row {}", row[0]);
            }
            let count = |s: &mut Session, value: &str| {
                rows(
                    s,
                    &format!("SELECT {value} v, COUNT(*) FROM t GROUP BY v ORDER BY v"),
                )
            };
            assert_eq!(count(&mut s, &direct), count(&mut s, &general), "{direct}");
            let found = |s: &mut Session, value: &str| {
                rows(
                    s,
                    &format!("SELECT id FROM t WHERE {value} > 6 ORDER BY id"),
                )
            };
            assert_eq!(found(&mut s, &direct), found(&mut s, &general), "{direct}");
        }
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn paths_in_json_columns() {
    let mut s = Session::new();
    rows(&mut s, "CREATE TABLE j (id INT PRIMARY KEY, doc JSON)");
    for (id, doc) in [
        r#"{"a": {"b": 5}, "s": "plain", "e": "q\"uo\\te\n", "l": [1, [2, 3], {"b": null}]}"#,
        r#"{ "s" : "" , "a":{"b":1.50} , "a":{"b":"5"}, "l":[] }"#,
        r#"[1, {"a": {"b": true}}]"#,
        "5",
        "null",
    ]
    .iter()
    .enumerate()
    {
        let doc = doc.replace('\\', "\\\\");
        rows(&mut s, &format!("INSERT INTO j VALUES ({id}, '{doc}')"));
    }
    rows(&mut s, "INSERT INTO j VALUES (9, NULL)");
    // The results are those of MySQL 8.4.10.
    for (value, expected) in [
        (
            "JSON_EXTRACT(doc, '$.a.b')",
            ["5", "\"5\"", "NULL", "NULL", "NULL", "NULL"],
        ),
        ("doc->>'$.a.b'", ["5", "5", "NULL", "NULL", "NULL", "NULL"]),
        ("doc->>'$.s'", ["plain", "", "NULL", "NULL", "NULL", "NULL"]),
        (
            "doc->>'$.e'",
            ["q\"uo\\te\n", "NULL", "NULL", "NULL", "NULL", "NULL"],
        ),
        (
            "doc->'$.l[1]'",
            ["[2, 3]", "NULL", "NULL", "NULL", "NULL", "NULL"],
        ),
        (
            "doc->'$.l[last].b'",
            ["null", "NULL", "NULL", "NULL", "NULL", "NULL"],
        ),
        (
            "doc->'$[1].a'",
            ["NULL", "NULL", "{\"b\": true}", "NULL", "NULL", "NULL"],
        ),
        (
            "doc->'$[0]'",
            [
                r#"{"a": {"b": 5}, "e": "q\"uo\\te\n", "l": [1, [2, 3], {"b": null}], "s": "plain"}"#,
                r#"{"a": {"b": "5"}, "l": [], "s": ""}"#,
                "1",
                "5",
                "null",
                "NULL",
            ],
        ),
        (
            "doc->'$.*.b'",
            ["[5]", "[\"5\"]", "NULL", "NULL", "NULL", "NULL"],
        ),
        (
            "JSON_EXTRACT(doc, '$.a.b', '$.s')",
            [
                "[5, \"plain\"]",
                "[\"5\", \"\"]",
                "NULL",
                "NULL",
                "NULL",
                "NULL",
            ],
        ),
    ] {
        let got: Vec<String> = rows(&mut s, &format!("SELECT {value} FROM j ORDER BY id"))
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(got, expected, "{value}");
    }
    assert_eq!(
        rows(
            &mut s,
            "SELECT id FROM j WHERE JSON_EXTRACT(doc, '$.a.b') = 5"
        ),
        [["0"]]
    );
    let bad = s.execute_one("SELECT JSON_EXTRACT(doc, '$.a..b') FROM j");
    assert_eq!(bad.unwrap_err().errno, 3143);
}

#[test]
fn not_in_and_not_between_over_values_of_another_kind() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, d DATE, v VARCHAR(12), n INT)",
    );
    rows(
        &mut s,
        "INSERT INTO t VALUES (1, '2024-01-01', '2024-1-1', 5), (2, '2024-02-29', '7', 7), (3, NULL, NULL, NULL)",
    );
    // `COALESCE` hides the column's type until a row is read. The results are those of MySQL 8.4.10.
    for (condition, expected) in [
        (
            "COALESCE(d, d) IN ('2024-02-29', '2023-12-31')",
            ["0", "1", "NULL"],
        ),
        (
            "COALESCE(d, d) NOT IN ('2024-02-29', '2023-12-31')",
            ["1", "0", "NULL"],
        ),
        (
            "NOT (COALESCE(d, d) NOT IN ('2024-02-29', '2023-12-31'))",
            ["0", "1", "NULL"],
        ),
        (
            "COALESCE(d, d) BETWEEN '2024-02-01' AND '2024-03-01'",
            ["0", "1", "NULL"],
        ),
        (
            "COALESCE(d, d) NOT BETWEEN '2024-02-01' AND '2024-03-01'",
            ["1", "0", "NULL"],
        ),
        ("COALESCE(n, n) NOT IN ('7', '8')", ["1", "0", "NULL"]),
        ("COALESCE(n, n) NOT BETWEEN '6' AND '8'", ["1", "0", "NULL"]),
        ("COALESCE(v, v) NOT BETWEEN 6 AND 8", ["1", "0", "NULL"]),
    ] {
        let sql = format!("SELECT {condition} FROM t ORDER BY id");
        assert_eq!(rows(&mut s, &sql).concat(), expected, "{condition}");
        let kept: Vec<String> =
            rows(&mut s, &format!("SELECT id FROM t WHERE {condition}")).concat();
        let wanted: Vec<&str> = ["1", "2", "3"]
            .into_iter()
            .zip(expected)
            .filter_map(|(id, value)| (value == "1").then_some(id))
            .collect();
        assert_eq!(kept, wanted, "WHERE {condition}");
    }
}

#[test]
fn locate_follows_the_searched_string() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE t (cs VARCHAR(9) COLLATE utf8mb4_0900_as_cs, gen VARCHAR(9) COLLATE utf8mb4_general_ci, ci VARCHAR(9) COLLATE utf8mb4_0900_ai_ci)",
    );
    rows(&mut s, "INSERT INTO t VALUES ('q', 'aQ', 'aQ')");
    // The results are those of MySQL 8.4.10.
    assert_eq!(
        rows(
            &mut s,
            "SELECT LOCATE(cs, gen), LOCATE(cs, ci), INSTR(gen, cs), LOCATE('Q', cs), \
             LOCATE('q' COLLATE utf8mb4_bin, gen), INSTR(cs, 'Q' COLLATE utf8mb4_0900_ai_ci), \
             POSITION(gen IN cs) FROM t"
        ),
        [["2", "2", "2", "0", "2", "0", "0"]]
    );
}

/// What a statement gives: the types of its first `width` columns and their values, or an error;
/// and its warnings.
fn outcome(s: &mut Session, sql: &str, width: usize) -> (String, Vec<Vec<String>>) {
    let result = match s.execute_one(sql) {
        Ok(QueryOutput::Rows { columns, rows }) => {
            let rows: Vec<String> = rows
                .iter()
                .map(|row| {
                    let values: Vec<String> =
                        row[..width].iter().map(ToString::to_string).collect();
                    format!("{values:?}")
                })
                .collect();
            let types: Vec<String> = columns[..width].iter().map(|c| format!("{c:?}")).collect();
            format!("{}\n{}", types.join("\n"), rows.join("\n"))
        }
        Ok(QueryOutput::Exec { .. }) => String::new(),
        Err(e) => format!("{} {}", e.errno, e.message),
    };
    (result, rows(s, "SHOW WARNINGS"))
}

/// Compares the one-pass scan with the general evaluator, which an assignment in the select list
/// turns on.
fn assert_same_as_general(s: &mut Session, value: &str) {
    let fast = outcome(s, &format!("SELECT id, {value} v FROM t"), 2);
    let general = outcome(s, &format!("SELECT id, {value} v, @g := 1 FROM t"), 2);
    assert_eq!(fast, general, "SELECT {value}");
    let fast = outcome(s, &format!("SELECT id FROM t WHERE {value}"), 1);
    let general = outcome(s, &format!("SELECT id, @g := 1 FROM t WHERE {value}"), 1);
    assert_eq!(fast, general, "WHERE {value}");
}

fn varied_rows(s: &mut Session) {
    rows(
        s,
        "CREATE TABLE t (id INT PRIMARY KEY, n INT, b BIGINT, u BIGINT UNSIGNED, p DECIMAL(10,2), \
         f DOUBLE, r FLOAT, s VARCHAR(40), x VARBINARY(20), e ENUM('one','Two'), d DATE, \
         dt DATETIME(3), tm TIME(2), y YEAR, j JSON)",
    );
    rows(
        s,
        "INSERT INTO t VALUES \
         (1, 7, -9223372036854775808, 18446744073709551615, 12.50, 1.5, 0.1, 'Straße é', x'4142', 'one', '2024-05-17', '2024-05-17 10:11:12.345', '-01:02:03.45', 2024, '{\"a\": 1}'), \
         (2, -7, 9223372036854775807, 0, -12.49, -0.0, 3e10, '', x'', 'Two', '2023-12-31', '2024-06-01 00:00:00', '100:00:00', 1901, '\"text\"'), \
         (3, 0, 0, 5, 0.00, 1e300, 0, '05/17/2024 10:11:12', x'3132', 'Two', '0001-01-01', '9999-12-31 23:59:59.999', '00:00:00', 0, 'null'), \
         (4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), \
         (5, 2147483647, 12, 12, 99999999.99, 2.5, 2.5, '2024-05-17', x'FF00', 'one', '2024-06-01', '2024-05-17 00:00:00', '10:11:12', 2000, '[1, 2]')",
    );
}

const COLUMNS: [&str; 14] = [
    "n", "b", "u", "p", "f", "r", "s", "x", "e", "d", "dt", "tm", "y", "j",
];

#[test]
fn common_functions_equal_the_general_form() {
    let mut s = Session::new();
    varied_rows(&mut s);
    for column in COLUMNS {
        for form in [
            "LENGTH({})",
            "CHAR_LENGTH({})",
            "ABS({})",
            "MOD({}, 3)",
            "MOD({}, 0)",
            "{} % -1",
            "MOD(10, {})",
            "ABS(id - {}) + 1",
            "ROUND({})",
            "ROUND({}, 1)",
            "ROUND({}, -1)",
            "ROUND({}, id)",
            "UPPER({})",
            "LOWER({})",
            "CONCAT({})",
            "CONCAT(UPPER({}), '-', {}, LOWER({}))",
            "CONCAT(UPPER(CONCAT({}, 'ä')), 1.50, 2, 1e0 / 3)",
            "CONCAT_WS(',', {}, 'x', {})",
            "SUBSTRING({}, 2)",
            "SUBSTRING({}, 3, 4)",
            "SUBSTRING({}, -3, 2)",
            "SUBSTRING({}, 0)",
            "SUBSTRING({}, 2, NULL)",
            "SUBSTRING({}, 2, -1)",
            "SUBSTRING({}, id, 2.6)",
            "STR_TO_DATE({}, '%Y-%m-%d')",
            "STR_TO_DATE({}, '%Y-%m-%d %H:%i:%s.%f')",
            "STR_TO_DATE({}, '%H:%i:%s')",
            "STR_TO_DATE({}, 'S%#x%.')",
            "STR_TO_DATE({}, '%')",
            "STR_TO_DATE({}, NULL)",
            "IF(id > 2, {}, 0)",
            "IF(id > 2, {}, '')",
            "IF(id > 2 AND n IS NOT NULL, 1.5, {})",
            "IF({}, 'yes', 'no')",
            "IF({} > 1, {}, NULL)",
            "IF(id MOD 2, {}, id)",
            "COALESCE({}, 0)",
            "COALESCE({}, '')",
            "COALESCE(NULL, {}, 1.500)",
            "COALESCE({}, s, id)",
            "IFNULL({}, 'none')",
            "IFNULL({}, 0.123)",
            "IFNULL({}, f) / 3",
            "COALESCE({}, '') <> ''",
            "COALESCE({}, '') = 'TWO'",
            "COALESCE({}, '') COLLATE utf8mb4_0900_ai_ci = 'TWO  '",
            "COALESCE({}, 'x') COLLATE utf8mb4_general_ci <=> 'TWO  '",
            "CONCAT({}) COLLATE utf8mb4_0900_as_cs >= 'two'",
            "UPPER({}) <> LOWER({})",
            "LENGTH(COALESCE({}, 'abc'))",
        ] {
            assert_same_as_general(&mut s, &form.replace("{}", column));
        }
    }
}

#[test]
fn comparisons_with_computed_operands_equal_the_general_form() {
    let mut s = Session::new();
    varied_rows(&mut s);
    let operands = [
        "DATE(dt)",
        "LAST_DAY(d)",
        "TIME(dt)",
        "STR_TO_DATE(s, '%m/%d/%Y %H:%i:%s')",
        "STR_TO_DATE(s, '%Y-%m-%d')",
        "COALESCE(y, y)",
        "COALESCE(x, x)",
        "CONCAT(s, '')",
        "n + 1",
    ];
    let constants = [
        "'2024-05-17'",
        "'2024-05-17 10:11:12'",
        "'2024-05-17x'",
        "'x'",
        "'10:11:12'",
        "20240517",
        "2024",
        "'24'",
        "x'3132'",
        "DATE'2024-05-17'",
        "NULL",
        "d",
        "s",
        "CONCAT(d, '')",
    ];
    for mode in ["", "STRICT_TRANS_TABLES"] {
        rows(&mut s, &format!("SET sql_mode = '{mode}'"));
        for value in operands {
            for constant in constants {
                for form in [
                    "{v} = {c}",
                    "{v} <=> {c}",
                    "{v} < {c}",
                    "{c} <= {v}",
                    "{v} <> {c}",
                    "{v} BETWEEN {c} AND '2024-05-31'",
                    "{v} NOT BETWEEN '2024-01-01' AND {c}",
                    "{c} BETWEEN {v} AND '2025-01-01'",
                    "{c} BETWEEN '2024-05-17' AND {v}",
                    "d NOT BETWEEN {v} AND {c}",
                    "{v} IN ({c})",
                    "{v} IN ({c}, '2023-12-31')",
                    "{v} NOT IN ('2023-12-31', '2024-05-17', {c})",
                ] {
                    let condition = form.replace("{v}", value).replace("{c}", constant);
                    assert_same_as_general(&mut s, &condition);
                }
            }
        }
    }
}

#[test]
fn in_stops_at_the_first_equal_item() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, n INT, s VARCHAR(9))",
    );
    rows(
        &mut s,
        "INSERT INTO t VALUES (1, 2, '1'), (2, 2, 'x'), (3, NULL, NULL)",
    );
    // The results are those of MySQL 8.4.10. The items after an equal one are not even evaluated.
    for (sql, expected, not_numbers) in [
        ("id IN (id, EXP(id + 1000)) FROM t", "1 1 1", ""),
        (
            "n NOT IN (id, 2, EXP(id + 1000)) FROM t WHERE id < 3",
            "0 0",
            "",
        ),
        ("1 IN (id, (SELECT id FROM t)) FROM t WHERE id = 1", "1", ""),
        ("id IN (NULL, id, 'y') FROM t", "1 1 1", ""),
        ("CONCAT(s) IN ('1', 5) FROM t", "1 0 NULL", "x"),
        ("CONCAT(s) IN (5, '1') FROM t", "1 0 NULL", "x"),
    ] {
        for general in ["", "@g := 1, "] {
            let found = rows(&mut s, &format!("SELECT {general}{sql}"));
            let found: Vec<&str> = found
                .iter()
                .map(|row| row[row.len() - 1].as_str())
                .collect();
            assert_eq!(found.join(" "), expected, "{general}{sql}");
            let warnings = rows(&mut s, "SHOW WARNINGS");
            let message = |text: &str| format!("Truncated incorrect DOUBLE value: '{text}'");
            let found: Vec<&str> = warnings.iter().map(|w| w[2].as_str()).collect();
            let wanted: Vec<String> = not_numbers.split_whitespace().map(message).collect();
            assert_eq!(found, wanted, "{general}{sql}");
        }
    }
    let late = s.execute_one("SELECT n IN (EXP(id + 1000), 2) FROM t");
    assert_eq!(late.unwrap_err().errno, 1690);
}

#[test]
fn str_to_date_reads_what_mysql_reads() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(40), f VARCHAR(40), dt DATETIME, d DATE)",
    );
    rows(
        &mut s,
        "INSERT INTO t VALUES (1, '05/17/2024 10:11:12', '%m/%d/%Y %H:%i:%s', '2024-05-17 10:11:12', '2024-05-17'), \
         (2, '  5/7/24', '%m/%d/%y', '2024-05-07', '2024-05-07'), (3, 'x', '%m', '2020-01-01', '2020-01-01'), \
         (4, NULL, NULL, NULL, NULL), (5, '2024-02-30', '%Y-%m-%d', NULL, NULL), \
         (6, '1st Jan 2023', '%D %b %Y', '2023-01-01', '2023-01-01'), \
         (9, 'Wednesday 23 October 2013', '%W %d %M %Y', '2013-10-23', '2013-10-23'), \
         (10, '2013 42 Mon', '%x %v %a', NULL, NULL)",
    );
    // The results are those of MySQL 8.4.10.
    let invalid = |text: &str| {
        let message = format!("Incorrect datetime value: '{text}' for function str_to_date");
        vec!["Warning".to_owned(), "1411".to_owned(), message]
    };
    assert_eq!(
        rows(&mut s, "SELECT STR_TO_DATE(v, f) FROM t").concat(),
        [
            "2024-05-17 10:11:12",
            "2024-05-07 00:00:00",
            "NULL",
            "NULL",
            "NULL",
            "2023-01-01 00:00:00",
            "2013-10-23 00:00:00",
            "2013-10-14 00:00:00"
        ]
    );
    assert_eq!(
        rows(&mut s, "SHOW WARNINGS"),
        [invalid("x"), invalid("2024-02-30")]
    );
    let format = "STR_TO_DATE(v, '%m/%d/%Y %H:%i:%s')";
    assert_eq!(
        rows(
            &mut s,
            &format!("SELECT id FROM t WHERE {format} < '2024-06-01'")
        ),
        [["1"], ["2"]]
    );
    assert_eq!(
        rows(&mut s, "SHOW WARNINGS"),
        [
            "x",
            "2024-02-30",
            "1st Jan 2023",
            "Wednesday 23 October 2013",
            "2013 42 Mon"
        ]
        .map(invalid)
    );
    for (condition, expected) in [
        ("STR_TO_DATE(v, f) = dt", "1 2 6 9"),
        ("STR_TO_DATE(v, f) = d", "2 6 9"),
        ("DATE(dt) BETWEEN '2023-01-01' AND '2024-05-07'", "2 6"),
        ("'2023-01-02' BETWEEN DATE(dt) AND '2024-01-01'", "3 6 9"),
        ("DATE(dt) IN ('2023-01-01', '2024-05-07 00:00:00')", "2 6"),
        ("DATE(dt) = 20230101", "6"),
        ("DATE(dt) <=> '2023-01-01'", "6"),
        // What the date is next to a year does not matter next to the other date.
        ("d BETWEEN COALESCE(YEAR(d)) AND DATE'2023-01-01'", "3 6 9"),
    ] {
        let found = rows(&mut s, &format!("SELECT id FROM t WHERE {condition}")).concat();
        assert_eq!(found.join(" "), expected, "{condition}");
    }
    let bad = s.execute_one("SELECT id FROM t WHERE DATE(dt) < 'x'");
    assert_eq!(bad.unwrap_err().errno, 1525);
}

#[test]
fn json_table_values_and_errors() {
    let mut s = Session::new();
    // The results are those of MySQL 8.4.10.
    let table = |doc: &str, columns: &str| {
        format!("SELECT * FROM JSON_TABLE('{doc}', '$[*]' COLUMNS({columns})) t")
    };
    let all = table(
        r#"[1.50, 2.5, 1e3, true, "7", "  7", "x", null, [1], -3, "2.5", ""]"#,
        "a VARCHAR(9) PATH '$', b INT PATH '$', c DECIMAL(6,1) PATH '$', d DOUBLE PATH '$', \
         e BIGINT UNSIGNED PATH '$' DEFAULT '7' ON ERROR, o FOR ORDINALITY, x INT EXISTS PATH '$[0]'",
    );
    assert_eq!(
        rows(&mut s, &all),
        [
            ["1.5", "2", "1.5", "1.5", "2", "1", "1"],
            ["2.5", "2", "2.5", "2.5", "2", "2", "1"],
            ["1000.0", "1000", "1000.0", "1000", "1000", "3", "1"],
            ["true", "1", "1.0", "1", "1", "4", "1"],
            ["7", "7", "7.0", "7", "7", "5", "1"],
            ["  7", "7", "7.0", "7", "7", "6", "1"],
            ["x", "NULL", "NULL", "NULL", "7", "7", "1"],
            ["NULL", "NULL", "NULL", "NULL", "NULL", "8", "1"],
            ["NULL", "NULL", "NULL", "NULL", "7", "9", "1"],
            ["-3", "-3", "-3.0", "-3", "7", "10", "1"],
            ["2.5", "NULL", "2.5", "2.5", "7", "11", "1"],
            ["", "NULL", "NULL", "0", "7", "12", "1"],
        ]
    );
    assert_eq!(
        rows(
            &mut s,
            &table(
                r#"["2024-01-05 03:04:05.678", "2024-01-05 03:04:05.4567", "x"]"#,
                "a DATETIME PATH '$', b DATE PATH '$', c TIME(2) PATH '$', d DATETIME(3) PATH '$'"
            )
        ),
        [
            [
                "2024-01-05 03:04:06",
                "2024-01-05",
                "03:04:05.680000",
                "2024-01-05 03:04:05.678000"
            ],
            [
                "2024-01-05 03:04:05",
                "2024-01-05",
                "03:04:05.460000",
                "2024-01-05 03:04:05.457000"
            ],
            ["NULL", "NULL", "NULL", "NULL"],
        ]
    );
    let cast = |kind: &str| format!("Invalid JSON value for CAST to {kind} from column x at row 1");
    let range = "Value is out of range for JSON_TABLE's column 'x'".to_owned();
    for (doc, column, errno, message) in [
        (
            r#"[1, "x"]"#,
            "INT PATH '$' ERROR ON ERROR",
            3156,
            cast("INTEGER"),
        ),
        (
            r#"["x"]"#,
            "DOUBLE PATH '$' ERROR ON ERROR",
            3156,
            cast("DOUBLE"),
        ),
        (
            r#"["x"]"#,
            "DECIMAL(5,1) PATH '$' ERROR ON ERROR",
            3156,
            cast("DECIMAL"),
        ),
        (
            "[1e30]",
            "INT PATH '$' ERROR ON ERROR",
            3155,
            "Out of range JSON value for CAST to INTEGER from column x at row 1".to_owned(),
        ),
        (
            "[300]",
            "TINYINT PATH '$' ERROR ON ERROR",
            3669,
            range.clone(),
        ),
        (
            r#"["abcdef"]"#,
            "VARCHAR(3) PATH '$' ERROR ON ERROR",
            3669,
            range.clone(),
        ),
        (r#"["x"]"#, "DATE PATH '$' ERROR ON ERROR", 3669, range),
        (
            "[[1, 2]]",
            "INT PATH '$[*]' ERROR ON ERROR",
            3666,
            "Can't store an array or an object in the scalar JSON_TABLE column 'x'".to_owned(),
        ),
        (
            "[{}]",
            "INT PATH '$.a' ERROR ON EMPTY",
            3665,
            "Missing value for JSON_TABLE column 'x'".to_owned(),
        ),
        (
            "[1]",
            "INT PATH '$' DEFAULT '\"abc\"' ON EMPTY",
            3156,
            cast("INTEGER"),
        ),
    ] {
        let sql = table(doc, &format!("x {column}"));
        let error = s.execute_one(&sql).unwrap_err();
        assert_eq!((error.errno, error.message), (errno, message), "{sql}");
    }
    // What is wrong in the statement does not depend on the document.
    for (sql, errno) in [
        ("JSON_TABLE(NULL, 'bad' COLUMNS(a INT PATH '$'))", 3143),
        ("JSON_TABLE(NULL, '$' COLUMNS(a INT PATH 'x'))", 3143),
        (
            "JSON_TABLE('[1]', '$[*]' COLUMNS(a INT PATH '$' DEFAULT 'zz' ON EMPTY))",
            3141,
        ),
    ] {
        let error = s.execute_one(&format!("SELECT * FROM {sql} t"));
        assert_eq!(error.unwrap_err().errno, errno, "{sql}");
    }
}

#[test]
fn json_table_reads_columns_as_it_reads_text() {
    let mut s = Session::new();
    rows(&mut s, "CREATE TABLE d (id INT PRIMARY KEY, doc JSON)");
    for (id, doc) in [
        r#"{"items": [{"sku": "a", "n": 1, "t": [1, 2]}, {"n": "7", "sku": "q\"uo\\te\n é"}, 5, null, [], {"t": {"k": 1.5}}]}"#,
        r#"[{"sku": {"x": [1, {"y": "]"}]}, "n": 18446744073709551615}, "[", "}", {"n": -1.25e10, "t": [[], {}, [true, false]]}]"#,
        r#"{"items": {"sku": "alone", "n": true}, "a": {"items": [1, 2, 3]}}"#,
        "\"text\"",
        "null",
        "[]",
    ]
    .iter()
    .enumerate()
    {
        let doc = doc.replace('\\', "\\\\");
        rows(&mut s, &format!("INSERT INTO d VALUES ({id}, '{doc}')"));
    }
    rows(&mut s, "INSERT INTO d VALUES (9, NULL)");
    let columns = "o FOR ORDINALITY, sku VARCHAR(20) PATH '$.sku', n BIGINT UNSIGNED PATH '$.n' \
                   DEFAULT '5' ON EMPTY, d DOUBLE PATH '$.n', j JSON PATH '$', many JSON PATH '$.*', \
                   e INT EXISTS PATH '$.t[last]', NESTED PATH '$.t[*]' COLUMNS (t JSON PATH '$', \
                   o2 FOR ORDINALITY)";
    let mut seen = 0;
    for path in [
        "$",
        "$[*]",
        "$.items[*]",
        "$.items",
        "$.*",
        "$.*.*",
        "$**.items",
        "$[0]",
        "$[last]",
        "$[1 to 3]",
        "$[last-1 to last]",
        "$.items[1 to 9].t",
        "$.items[*].t[*]",
        "$[*].sku.x[*].y",
        "$.none[*]",
    ] {
        let from = |doc: &str| {
            format!(
                "SELECT d.id, t.* FROM d, JSON_TABLE({doc}, '{path}' COLUMNS ({columns})) t \
                 ORDER BY id, o, o2"
            )
        };
        let expected = outcome(&mut s, &from("CONCAT(doc)"), 10);
        seen += expected.0.len();
        for doc in ["doc", "d.doc", "JSON_EXTRACT(doc, '$')", "(SELECT doc)"] {
            assert_eq!(outcome(&mut s, &from(doc), 10), expected, "{doc} {path}");
        }
        let left = from("doc").replace("FROM d,", "FROM d LEFT JOIN");
        let left = left.replace(" t ORDER", " t ON TRUE ORDER");
        let expected = left.replace("(doc,", "(CONCAT(doc),");
        let expected = outcome(&mut s, &expected, 10);
        assert_eq!(outcome(&mut s, &left, 10), expected, "{path}");
    }
    assert!(seen > 10_000, "{seen}");
}

#[test]
fn long_arrays_in_json_paths() {
    let mut s = Session::new();
    let doc = "CONCAT('[', REPEAT('1,', 70000), '1]')";
    assert_eq!(
        rows(
            &mut s,
            &format!(
                "SELECT COUNT(*), SUM(x) FROM JSON_TABLE({doc}, '$[*]' COLUMNS(x INT PATH '$')) t"
            )
        ),
        [["70001", "70001"]]
    );
    assert_eq!(
        rows(
            &mut s,
            &format!("SELECT JSON_LENGTH(JSON_EXTRACT({doc}, '$[*]'))")
        ),
        [["70001"]]
    );
}

#[test]
fn string_functions_keep_the_bytes_of_binary_strings() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, x VARBINARY(20), s VARCHAR(20), n INT)",
    );
    rows(
        &mut s,
        "INSERT INTO t VALUES (1, x'FF00', 'Aé', 7), (2, x'4162', 'bÉ', -1), (3, x'C3A941', 'x', 0), (4, NULL, NULL, NULL)",
    );
    // The results are those of MySQL 8.4.10.
    for (value, expected) in [
        ("CONCAT(x)", "FF00 4162 C3A941 NULL"),
        ("CONCAT(x, s)", "FF0041C3A9 416262C389 C3A94178 NULL"),
        (
            "CONCAT(s, x, n)",
            "41C3A9FF0037 62C38941622D31 78C3A94130 NULL",
        ),
        ("CONCAT(x'FF', 'é')", "FFC3A9 FFC3A9 FFC3A9 FFC3A9"),
        ("CONCAT(x'C3', x'A9')", "C3A9 C3A9 C3A9 C3A9"),
        (
            "CONCAT_WS(',', x, 'x', s)",
            "FF002C782C41C3A9 41622C782C62C389 C3A9412C782C78 78",
        ),
        ("CONCAT_WS(x'FE', 'a', 'b')", "61FE62 61FE62 61FE62 61FE62"),
        ("UPPER(x)", "FF00 4162 C3A941 NULL"),
        ("LOWER(x)", "FF00 4162 C3A941 NULL"),
        ("UPPER(x'6162')", "6162 6162 6162 6162"),
        (
            "CONCAT(UPPER(x), LOWER(s))",
            "FF0061C3A9 416262C3A9 C3A94178 NULL",
        ),
        ("SUBSTRING(x, 1, 1)", "FF 41 C3 NULL"),
        ("SUBSTRING(x, 2)", "00 62 A941 NULL"),
        ("SUBSTRING(x'C3A9', 2)", "A9 A9 A9 A9"),
        ("LEFT(x, 1)", "FF 41 C3 NULL"),
        ("RIGHT(x, 1)", "00 62 41 NULL"),
        ("TRIM(x)", "FF00 4162 C3A941 NULL"),
        ("RTRIM(CONCAT(x, ' '))", "FF00 4162 C3A941 NULL"),
        ("REVERSE(x)", "00FF 6241 41A9C3 NULL"),
        ("REPLACE(x, x'00', x'01')", "FF01 4162 C3A941 NULL"),
        ("REPLACE(x, 'b', 'é')", "FF00 41C3A9 C3A941 NULL"),
        ("LPAD(x, 4, x'FE')", "FEFEFF00 FEFE4162 FEC3A941 NULL"),
        ("RPAD(x, 4, 'z')", "FF007A7A 41627A7A C3A9417A NULL"),
        ("LPAD(x, 1, 'z')", "FF 41 C3 NULL"),
    ] {
        for general in ["", ", @g := 1"] {
            let sql = format!("SELECT HEX({value}){general} FROM t ORDER BY id");
            let found: Vec<String> = rows(&mut s, &sql)
                .into_iter()
                .map(|mut row| std::mem::take(&mut row[0]))
                .map(|hex| if hex.is_empty() { "-".to_owned() } else { hex })
                .collect();
            assert_eq!(found.join(" "), expected, "{sql}");
        }
        // The general form evaluates a condition without columns for each row, and so gives more
        // warnings than the scan and MySQL.
        let is_constant = value.contains("x'") && !value.contains("(x,");
        if !is_constant {
            assert_same_as_general(&mut s, value);
        }
    }
    for (condition, expected) in [
        ("CONCAT(x, '') = x'FF00'", "1"),
        ("UPPER(x) = 'AB'", ""),
        // Text that is made from a binary string is a number as other text is.
        ("CONCAT(x'3132', '') + id = 14", "2"),
        // So is what cannot be text.
        ("CONCAT(x)", ""),
        ("CONCAT(x'31FF', '') + id = 3", "2"),
        ("IF(CONCAT(x'30FF', x), 1, 2) = id", "2"),
    ] {
        let found = rows(&mut s, &format!("SELECT id FROM t WHERE {condition}")).concat();
        assert_eq!(found.join(" "), expected, "{condition}");
    }
    rows(&mut s, "SET sql_mode = ''");
    assert_eq!(
        rows(&mut s, "SELECT CAST(REVERSE(x'FF32') AS SIGNED)"),
        [["2"]]
    );
}

/// `CREATE TABLE ... SELECT` keeps the bytes and the length of computed strings, as MySQL 8.4.10.
#[test]
fn tables_made_from_computed_strings() {
    let mut s = Session::new();
    rows(
        &mut s,
        "CREATE TABLE b (id INT PRIMARY KEY, x VARBINARY(300), s VARCHAR(300))",
    );
    rows(
        &mut s,
        "INSERT INTO b VALUES (1, x'FF00', 'a'), (2, REPEAT(x'FE', 300), REPEAT('é', 300))",
    );
    rows(
        &mut s,
        "CREATE TABLE c AS SELECT id, UPPER(x) u, CONCAT(x, s) c, CONCAT(s, s) d FROM b",
    );
    assert_eq!(
        rows(
            &mut s,
            "SELECT HEX(LEFT(u, 2)), LENGTH(u), LENGTH(c), CHAR_LENGTH(d) FROM c ORDER BY id"
        ),
        [["FF00", "2", "3", "2"], ["FEFE", "300", "900", "600"]]
    );
    let types = rows(&mut s, "DESCRIBE c");
    assert_eq!(types[1][1], "varbinary(300)");
    assert_eq!(types[3][1], "varchar(600)");
}

#[test]
fn searches_compare_as_many_bytes_as_the_needle_has() {
    let mut s = Session::new();
    // The results are those of MySQL 8.4.10.
    let mut check = |collation: &str, cases: &[(&str, &str, &str)]| {
        for (text, needle, expected) in cases {
            let sql = format!(
                "SELECT LOCATE('{needle}', '{text}' COLLATE {collation}), \
                 INSTR('{text}' COLLATE {collation}, '{needle}'), \
                 POSITION('{needle}' IN '{text}' COLLATE {collation})"
            );
            assert_eq!(rows(&mut s, &sql), [[*expected; 3]], "{sql}");
        }
    };
    check(
        "utf8mb4_0900_ai_ci",
        &[
            ("aE", "é", "0"),
            ("aÉ", "e", "0"),
            ("aé", "É", "2"),
            ("Eé", "é", "1"),
            ("aeé", "é", "2"),
            ("Café", "FE", "0"),
            ("aß", "ss", "2"),
            ("ass", "ß", "2"),
            ("Straße", "SS", "5"),
            ("xæ", "ae", "2"),
            ("xeaa", "éa", "0"),
            ("xaéB", "éb", "3"),
            ("xeyéX", "éx", "4"),
            ("ae\u{301}", "é", "2"),
            ("ae\u{301}", "\u{301}", "3"),
            ("abc", "\u{301}", "0"),
            ("xae\u{301}y", "aé", "2"),
            ("xaéy", "ae\u{301}", "0"),
        ],
    );
    check(
        "utf8mb4_0900_as_cs",
        &[
            ("aeé", "é", "3"),
            ("ae\u{301}", "é", "0"),
            ("aeE", "E", "3"),
            ("aß", "ss", "0"),
            ("eaéa", "éa", "3"),
            ("e\u{301}e", "e", "1"),
        ],
    );
    check(
        "utf8mb4_unicode_ci",
        &[
            ("aeé", "é", "2"),
            ("aß", "ss", "2"),
            ("xa", "a ", "0"),
            ("xA y", "a ", "2"),
        ],
    );
    check(
        "utf8mb4_general_ci",
        &[("aeé", "é", "3"), ("aé", "e", "0"), ("aß", "s", "0")],
    );
    assert_eq!(
        rows(
            &mut s,
            "SELECT LOCATE('é', 'éaE' COLLATE utf8mb4_0900_ai_ci, 2), \
             LOCATE('e', 'aéE' COLLATE utf8mb4_0900_ai_ci), \
             LOCATE('e', CAST('straße' AS BINARY)), LOCATE('ß', CAST('straße' AS BINARY)), \
             REPLACE('aß' COLLATE utf8mb4_0900_ai_ci, 'ss', 'x'), \
             SUBSTRING_INDEX('aéb' COLLATE utf8mb4_0900_ai_ci, 'e', 1)"
        ),
        [["0", "3", "7", "5", "aß", "aéb"]]
    );
}

#[test]
fn like_and_find_in_set_do_not_expand_characters() {
    let mut s = Session::new();
    // The results are those of MySQL 8.4.10.
    let mut check = |collation: &str, cases: &[(&str, &str, &str)]| {
        for (text, pattern, expected) in cases {
            let sql = format!("SELECT '{text}' LIKE '{pattern}' COLLATE {collation}");
            assert_eq!(rows(&mut s, &sql), [[*expected]], "{sql}");
        }
    };
    check(
        "utf8mb4_0900_ai_ci",
        &[
            ("Café Latte", "%fe%", "1"),
            ("Straße", "%ss%", "0"),
            ("ass", "%ß%", "0"),
            ("aß", "a_", "1"),
            ("aß", "a__", "0"),
            ("ß", "ẞ", "1"),
            ("æ", "ae", "0"),
            ("æ", "Æ", "1"),
            ("é", "e", "1"),
            ("é", "e\u{301}", "0"),
            ("e\u{301}", "é", "0"),
            ("e\u{301}", "_", "0"),
            ("e\u{301}", "__", "1"),
            ("e\u{301}", "e", "0"),
            ("e\u{301}", "e%", "1"),
            ("x", "x\u{301}", "0"),
        ],
    );
    check(
        "utf8mb4_0900_as_cs",
        &[
            ("café", "cafe\u{301}", "0"),
            ("cafe\u{301}", "caf_", "0"),
            ("cafe\u{301}", "caf__", "1"),
            ("café", "cafe", "0"),
            ("ß", "ss", "0"),
        ],
    );
    check("utf8mb4_unicode_ci", &[("ß", "ss", "0"), ("ß", "ß", "1")]);
    check("utf8mb4_general_ci", &[("ß", "s", "1")]);
    assert_eq!(
        rows(
            &mut s,
            "SELECT FIND_IN_SET(n, l COLLATE utf8mb4_0900_ai_ci) FROM (VALUES ROW(1, 'é', 'e'), \
             ROW(2, 'é', 'x,e'), ROW(3, 'ß', 'ss'), ROW(4, 'ß', 's,ss'), ROW(5, 'a ', 'x,a'), \
             ROW(6, '', 'a,'), ROW(7, '', ',a'), ROW(8, 'a', ',a'), ROW(9, '', ''), \
             ROW(10, '\u{301}', 'né,')) v(id, n, l) ORDER BY id"
        )
        .concat(),
        ["0", "2", "1", "2", "0", "2", "1", "2", "0", "0"]
    );
}

/// `STR_TO_DATE` takes a whole word for the name of a month or day, and the start of a name if no
/// other name starts so. The expected values are those of MySQL 8.4.10.
#[test]
fn str_to_date_reads_whole_words_as_names() {
    let mut s = Session::new();
    s.execute_one("CREATE TABLE n (id INT PRIMARY KEY, t VARCHAR(20), u VARCHAR(20))")
        .unwrap();
    s.execute_one(
        "INSERT INTO n VALUES (1, 'March', 'Monday'), (2, 'Mar', 'Mon'), (3, 'Marx', 'Mondays'), \
         (4, 'may', 'S'), (5, 'Maybe', 'F'), (6, 'F', 'T'), (7, 'Ma', 'th'), (8, 'Sept', 'wED'), \
         (9, 'Maré', 'Moné'), (10, 'Mar_', 'Mon_'), (11, 'J', ''), (12, 'dec', '-')",
    )
    .unwrap();
    let mut read = |text: &str, format: &str| -> Vec<String> {
        let sql = format!("SELECT STR_TO_DATE({text}, '{format}') FROM n ORDER BY id");
        rows(&mut s, &sql).concat()
    };
    let months = |found: [u32; 12]| {
        found
            .map(|m| match m {
                0 => "NULL".to_owned(),
                m => format!("2024-{m:02}-04"),
            })
            .to_vec()
    };
    for text in [
        "CONCAT('4 ', t, ' 2024')",
        "CONCAT('4 ', SUBSTRING(t, 1), ' 2024')",
    ] {
        assert_eq!(
            read(text, "%d %M %Y"),
            months([3, 3, 0, 5, 0, 2, 0, 9, 0, 0, 0, 12])
        );
        assert_eq!(
            read(text, "%d %b %Y"),
            months([0, 3, 0, 5, 0, 2, 0, 0, 0, 0, 0, 12])
        );
    }
    let day = "CONCAT(u, ' 4 3 2024')";
    assert_eq!(
        read(day, "%W %d %m %Y"),
        months([3, 3, 0, 0, 3, 0, 3, 3, 0, 0, 0, 0])
    );
    assert_eq!(
        read(day, "%a %d %m %Y"),
        months([0, 3, 0, 0, 3, 0, 3, 3, 0, 0, 0, 0])
    );
}
