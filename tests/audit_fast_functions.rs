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
