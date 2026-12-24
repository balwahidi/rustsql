//! The one result type of `COALESCE`, `IFNULL`, `IF` and `CASE`, and outer joins on conditions with
//! subqueries. The expected results come from MySQL 8.4.

use rustsql::session::WireQueryOutput;
use rustsql::{QueryOutput, Session, SessionConfig, Value};

fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| {
                let row: Vec<String> = row
                    .iter()
                    .map(|v| match v {
                        Value::Null => "NULL".to_owned(),
                        v => v.to_string(),
                    })
                    .collect();
                row.join("|")
            })
            .collect(),
        other => panic!("{sql}: expected rows, got {other:?}"),
    }
}

fn session(setup: &[&str]) -> Session {
    let mut s = Session::with_config(SessionConfig::default());
    for sql in setup {
        s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    s
}

fn check(s: &mut Session, cases: &[(&str, &[&str])]) {
    for (sql, expected) in cases {
        assert_eq!(rows(s, sql), *expected, "{sql}");
    }
}

#[test]
fn branches_are_converted_to_their_common_type() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, a INT, d DECIMAL(5,2), z DECIMAL(5,2), f DOUBLE, \
         g FLOAT, da DATE, dt DATETIME)",
        "INSERT INTO t VALUES (1, 1, 2, NULL, 3, 1.1, '2024-01-02', '2024-01-02 03:04:05'), \
         (2, NULL, NULL, NULL, NULL, NULL, NULL, NULL), \
         (3, 4, 1.25, NULL, 0.5, 2, '2024-05-06', NULL)",
    ]);
    check(
        &mut s,
        &[
            // An integer next to a DOUBLE is a DOUBLE, whichever branch is taken.
            (
                "SELECT COALESCE(a, f) / 3, IFNULL(a, f) / 3, IF(a, a, f) / 3, \
                 CASE WHEN a THEN a ELSE f END / 3 FROM t WHERE id = 1",
                &["0.3333333333333333|0.3333333333333333|0.3333333333333333|0.3333333333333333"],
            ),
            ("SELECT COALESCE(1, 1e2) / 3", &["0.3333333333333333"]),
            (
                "SELECT COALESCE(g, f), IF(a, g, f) FROM t WHERE id = 1",
                &["1.100000023841858|1.100000023841858"],
            ),
            // A DATE next to a DATETIME is a DATETIME.
            (
                "SELECT COALESCE(da, dt), IFNULL(da, dt), IF(1, da, dt), \
                 CASE WHEN 1 THEN da ELSE dt END FROM t WHERE id = 3",
                &[
                    "2024-05-06 00:00:00|2024-05-06 00:00:00|2024-05-06 00:00:00|2024-05-06 00:00:00",
                ],
            ),
            // A DECIMAL has the most fraction digits of any branch.
            (
                "SELECT COALESCE(a, d), IFNULL(a, d), COALESCE(z, a, 1.5), COALESCE(d, 1.5555) \
                 FROM t ORDER BY id",
                &[
                    "1.00|1.00|1.00|2.0000",
                    "NULL|NULL|1.50|1.5555",
                    "4.00|4.00|4.00|1.2500",
                ],
            ),
            (
                "SELECT CONCAT(COALESCE(a, d)), LENGTH(IFNULL(a, d)), -IFNULL(a, d) FROM t WHERE id = 1",
                &["1.00|4|-1.00"],
            ),
            (
                "SELECT id FROM t WHERE CONCAT(COALESCE(a, d)) = '1.00'",
                &["1"],
            ),
            (
                "SELECT COALESCE(MAX(a), MAX(d)), IFNULL(SUM(a), 1.55) FROM t",
                &["4.00|5.00"],
            ),
            ("SELECT COALESCE((SELECT MAX(a) FROM t), 1.55)", &["4.00"]),
            // Strings are not touched.
            (
                "SELECT COALESCE(a, 'x'), IFNULL(z, 'x') FROM t WHERE id = 1",
                &["1|x"],
            ),
        ],
    );
}

/// `IF` and `CASE` print the digits of the branch, but calculate with those of the type, and a
/// temporary table keeps the latter.
#[test]
fn if_and_case_print_the_digits_of_the_branch() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, a INT, d DECIMAL(5,2))",
        "INSERT INTO t VALUES (1, 1, 2), (3, 4, 1.25)",
    ]);
    check(
        &mut s,
        &[
            (
                "SELECT IF(a, a, d), CASE WHEN a THEN a ELSE d END, CONCAT(IF(a, a, d)) FROM t \
                 ORDER BY id",
                &["1|1|1", "4|4|4"],
            ),
            (
                "SELECT IF(a, a, d) / 3, IF(a, a, d) + 1, IF(a, a, d) * 1.0 FROM t ORDER BY id",
                &["0.333333|2.00|1.000", "1.333333|5.00|4.000"],
            ),
            (
                "SELECT DISTINCT IF(a, a, d) x FROM t ORDER BY x",
                &["1.00", "4.00"],
            ),
            (
                "SELECT IF(a, a, d) x, COUNT(*) FROM t GROUP BY x ORDER BY x",
                &["1.00|1", "4.00|1"],
            ),
            (
                "SELECT MAX(IF(a, a, d)), MIN(IF(a, a, d)), SUM(IF(a, a, d)), AVG(IF(a, a, d)) \
                 FROM t",
                &["4.00|1.00|5.00|2.500000"],
            ),
        ],
    );
}

/// JSON takes the digits of the branch.
#[test]
fn json_gets_the_digits_of_the_branch() {
    let mut s = session(&[
        "CREATE TABLE t (a INT, d DECIMAL(5,2), z DECIMAL(5,2))",
        "INSERT INTO t VALUES (1, 2, NULL)",
    ]);
    check(
        &mut s,
        &[
            (
                "SELECT JSON_ARRAY(IFNULL(z, 0), COALESCE(z, d), COALESCE(a, d)) FROM t",
                &["[0, 2.00, 1]"],
            ),
            ("SELECT JSON_ARRAY(IFNULL(SUM(z), 0)) FROM t", &["[0]"]),
            ("SELECT JSON_ARRAYAGG(IFNULL(z, 0)) FROM t", &["[0]"]),
        ],
    );
}

/// The random comparison with MySQL reported these as wrong. MySQL 8.4.2 is: its rewrite of the
/// subquery to a semi-join forgets the condition. With `optimizer_switch='semijoin=off'` it gives
/// the rows below, which also follow from the definition of the join.
#[test]
fn right_join_on_a_subquery_that_matches_nothing_extends_every_row() {
    let mut s = session(&[
        "CREATE TABLE b (id INT PRIMARY KEY, x INT, y INT, KEY (x))",
        "INSERT INTO b VALUES (2, NULL, 3), (3, 12, 2), (6, -1, 1), (7, 1, 6), (8, 5, 5)",
        "CREATE TABLE c (id INT PRIMARY KEY, x INT NOT NULL)",
        "INSERT INTO c VALUES (0, -1)",
    ]);
    check(
        &mut s,
        &[
            ("SELECT z.y FROM b z WHERE z.y + z.id = 1", &[]),
            (
                "SELECT t0.x, t1.id FROM c t0 RIGHT JOIN b t1 \
                 ON t1.x IN (SELECT z.y FROM b z WHERE z.y + z.id = 1) ORDER BY t1.id",
                &["NULL|2", "NULL|3", "NULL|6", "NULL|7", "NULL|8"],
            ),
            (
                "SELECT t0.x, t1.id FROM b t1 LEFT JOIN c t0 \
                 ON t1.x IN (SELECT z.y FROM b z WHERE z.y + z.id = 1) ORDER BY t1.id",
                &["NULL|2", "NULL|3", "NULL|6", "NULL|7", "NULL|8"],
            ),
            // `(a.x * b.y) IN (SELECT ...)`: -1 * 1 and -1 * 5 are x of some row, -1 * 6 is not.
            (
                "SELECT t0.x, t1.id FROM c t0 RIGHT JOIN b t1 \
                 ON (t0.x * t1.y) IN (SELECT -z.x FROM b z) ORDER BY t1.id",
                &["NULL|2", "NULL|3", "-1|6", "NULL|7", "-1|8"],
            ),
        ],
    );
}

/// `YEAR()` is announced as a `YEAR`, for which a prepared statement sends two bytes. It sent eight, so
/// clients read the columns after it from the wrong place.
#[test]
fn prepared_statements_send_a_year_in_two_bytes() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, d DATE, y YEAR)",
        "INSERT INTO t VALUES (1, '2024-03-05', 1999)",
    ]);
    let sql = "SELECT YEAR(d), id, y, YEAR(NULL), MONTH(d) FROM t";
    let (_, columns) = s.prepare_statement(sql).unwrap();
    let QueryOutput::Rows { rows, .. } = s.execute_one(sql).unwrap() else {
        panic!("no rows");
    };
    let sent = rustsql::binary_proto::encode_binary_row(&columns, &rows[0]);
    let mut expected = vec![0, 1 << 5]; // the header, and one NULL
    expected.extend(2024u16.to_le_bytes());
    expected.extend(1i32.to_le_bytes());
    expected.extend(1999u16.to_le_bytes());
    assert_eq!(sent[..expected.len()], expected);
    assert_eq!(sent[expected.len()], 3, "the month");
}

/// Rows written as text in UTF-8 cannot go to a client that wants another character set.
#[test]
fn rows_for_another_character_set_are_left_to_be_converted() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, b VARCHAR(9))",
        "INSERT INTO t VALUES (1, 'é')",
    ]);
    let sql = "SELECT b FROM t";
    let sent = s.execute_one_wire(sql).unwrap();
    assert!(matches!(sent, WireQueryOutput::WireTextRows { .. }));
    s.execute_one("SET character_set_results = latin1").unwrap();
    let sent = s.execute_one_wire(sql).unwrap();
    assert!(matches!(sent, WireQueryOutput::Rows { .. }));
}

#[test]
fn lag_and_lead_with_a_default_have_one_type() {
    // The results are those of MySQL 8.4.10.
    let mut s = session(&[
        "CREATE TABLE w (id INT PRIMARY KEY, i INT, d DECIMAL(10,2), f DOUBLE, s VARCHAR(5), \
         dt DATE, dt3 DATETIME(3), t2 TIME(2))",
        "INSERT INTO w VALUES (1, 1, 1.50, 0.5, 'q', '2024-01-01', '2024-01-01 10:00:00.123', \
         '10:00:00.25'), (2, 2, 2.50, 1.5, 'r', '2024-02-01', '2024-02-01 10:00:00.456', \
         '11:00:00'), (3, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
    ]);
    let cases: &[(&str, &[&str])] = &[
        ("LAG(i, 1, 1.5)", &["1.5", "1.0", "2.0"]),
        ("LAG(i + 1, 1, 1.5)", &["1.5", "2.0", "3.0"]),
        ("LEAD(d, 2, 0)", &["NULL", "0.00", "0.00"]),
        ("LAG(d, 1, 1.23456)", &["1.23456", "1.50000", "2.50000"]),
        (
            "CONCAT(LAG(d, 1, 0) OVER (ORDER BY id))",
            &["0.00", "1.50", "2.50"],
        ),
        (
            "LAG(i, 1, 1.5) OVER (ORDER BY id) + 1",
            &["2.5", "2.0", "3.0"],
        ),
        ("LAG(i, 1, NULL)", &["NULL", "1", "2"]),
        ("LAG(i, 1, 'q')", &["q", "1", "2"]),
        ("LAG(d, 1, f)", &["0.5", "1.5", "2.5"]),
        ("LAG(COUNT(*), 1, 0.5)", &["0.5", "1.0", "1.0"]),
    ];
    for (expr, expected) in cases {
        let over = if expr.contains("OVER") {
            String::new()
        } else {
            " OVER (ORDER BY id)".to_owned()
        };
        let group = if expr.contains("COUNT") {
            " GROUP BY id"
        } else {
            ""
        };
        let sql = format!("SELECT {expr}{over} FROM w{group} ORDER BY id");
        check(&mut s, &[(&sql, expected)]);
    }
    // The fraction digits a client gets.
    for (expr, decimals) in [
        ("LAG(dt, 1, dt3)", 3),
        ("FIRST_VALUE(t2)", 2),
        ("MAX(t2)", 2),
        ("LAG(t2)", 2),
    ] {
        let sql = format!("SELECT {expr} OVER (ORDER BY id) FROM w");
        let QueryOutput::Rows { columns, .. } = s.execute_one(&sql).unwrap() else {
            panic!("{sql}: expected rows");
        };
        assert_eq!(columns[0].decimals, decimals, "{sql}");
    }
    s.execute_one(
        "CREATE TABLE cc AS SELECT id, LAG(d, 1, 0) OVER (ORDER BY id) a, \
         LAG(i, 1, 1.5) OVER (ORDER BY id) b, FIRST_VALUE(t2) OVER (ORDER BY id) c, \
         LAG(dt, 1, dt3) OVER (ORDER BY id) e, COALESCE(d, 1000000000000) f FROM w",
    )
    .unwrap();
    check(
        &mut s,
        &[
            (
                "SELECT column_type FROM information_schema.columns WHERE table_name = 'cc' \
                 ORDER BY ordinal_position",
                &[
                    "int",
                    "decimal(10,2)",
                    "decimal(11,1)",
                    "time(2)",
                    "datetime(3)",
                    "decimal(15,2)",
                ],
            ),
            (
                "SELECT id, a, b, f FROM cc WHERE id = 2",
                &["2|1.50|1.0|2.50"],
            ),
        ],
    );
}

#[test]
fn a_time_is_a_string_with_all_fraction_digits_of_its_type() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, d3 DATETIME(3), d0 DATETIME, t2 TIME(2), n INT)",
        "INSERT INTO t VALUES \
         (1, '2024-01-02 03:04:05.120', '2024-01-02 03:04:05', '-10:11:12.5', 1), \
         (2, '2024-01-02 03:04:05', '2024-01-02 03:04:05', '10:11:12', 1), \
         (3, NULL, NULL, NULL, 1)",
        "CREATE VIEW v AS SELECT id, d3 x, CAST(d3 AS CHAR) y FROM t",
        "CREATE TABLE log (a VARCHAR(60))",
        "CREATE TRIGGER tr AFTER DELETE ON t FOR EACH ROW INSERT INTO log VALUES (CONCAT(OLD.d3))",
    ]);
    let cases: &[(&str, &[&str])] = &[
        (
            "SELECT CONCAT(d3), CONCAT_WS('/', t2, d0), CAST(d3 AS CHAR), CAST(d3 AS CHAR(21)) \
             FROM t WHERE id < 3",
            &[
                "2024-01-02 03:04:05.120|-10:11:12.50/2024-01-02 03:04:05\
                 |2024-01-02 03:04:05.120|2024-01-02 03:04:05.1",
                "2024-01-02 03:04:05.000|10:11:12.00/2024-01-02 03:04:05\
                 |2024-01-02 03:04:05.000|2024-01-02 03:04:05.0",
            ],
        ),
        (
            "SELECT LENGTH(d3), RIGHT(d3, 4), LPAD(t2, 12, '*'), REPLACE(d3, '.', ','), \
             SUBSTRING_INDEX(d3, '.', -1), LOCATE('.', d3), REPEAT(t2, 2), LENGTH(NOW(2)) \
             FROM t WHERE id = 2",
            &["23|.000|*10:11:12.00|2024-01-02 03:04:05,000|000|20|10:11:12.0010:11:12.00|22"],
        ),
        (
            "SELECT GROUP_CONCAT(d3 ORDER BY id), GROUP_CONCAT(DISTINCT t2 ORDER BY id) FROM t",
            &["2024-01-02 03:04:05.120,2024-01-02 03:04:05.000|-10:11:12.50,10:11:12.00"],
        ),
        ("SELECT id FROM t WHERE d3 LIKE '%.120'", &["1"]),
        ("SELECT id FROM t WHERE d3 LIKE '%.000'", &["2"]),
        ("SELECT id FROM t WHERE d3 LIKE '%:05'", &[]),
        ("SELECT id FROM t WHERE d3 REGEXP '[.]0+$'", &["2"]),
        (
            "SELECT id FROM t WHERE CAST(d3 AS CHAR) IN ('2024-01-02 03:04:05.120')",
            &["1"],
        ),
        (
            "SELECT IFNULL(d3, 'none'), COALESCE(d3, 'x'), IF(id < 9, t2, 'x'), \
             CASE id WHEN 1 THEN d3 WHEN 2 THEN d0 ELSE 'x' END FROM t",
            &[
                "2024-01-02 03:04:05.120|2024-01-02 03:04:05.120|-10:11:12.50\
                 |2024-01-02 03:04:05.120",
                "2024-01-02 03:04:05.000|2024-01-02 03:04:05.000|10:11:12.00|2024-01-02 03:04:05",
                "none|x|NULL|x",
            ],
        ),
        (
            "SELECT id FROM t WHERE CASE WHEN n = 1 THEN d3 ELSE 'x' END LIKE '%.000'",
            &["2"],
        ),
        (
            "SELECT id FROM t WHERE IFNULL(d3, 'none') = '2024-01-02 03:04:05.000'",
            &["2"],
        ),
        (
            "SELECT LAG(d3, 1, 'x') OVER (ORDER BY id) FROM t",
            &["x", "2024-01-02 03:04:05.120", "2024-01-02 03:04:05.000"],
        ),
        (
            "SELECT CONCAT(GREATEST(d3, d0)), CONCAT(NULLIF(d0, d3)), CONCAT(MAX(d3)), \
             CONCAT(d3 + INTERVAL 1 DAY), CONCAT(TIME(d3)) FROM t WHERE id = 1 GROUP BY id",
            &[
                "2024-01-02 03:04:05.120|2024-01-02 03:04:05|2024-01-02 03:04:05.120\
                 |2024-01-03 03:04:05.120|03:04:05.120",
            ],
        ),
        (
            "SELECT (SELECT CONCAT(o.d3) FROM log RIGHT JOIN (SELECT 1 a) q ON 1) FROM t o \
             WHERE id = 2",
            &["2024-01-02 03:04:05.000"],
        ),
        (
            "SELECT CONCAT(x), CONCAT(x) = y FROM v WHERE id < 3",
            &["2024-01-02 03:04:05.120|1", "2024-01-02 03:04:05.000|1"],
        ),
        (
            "SELECT d3 FROM t WHERE id < 3 UNION SELECT 'x'",
            &["2024-01-02 03:04:05.120", "2024-01-02 03:04:05.000", "x"],
        ),
        // JSON always has six digits.
        (
            "SELECT JSON_OBJECT(d3, t2) FROM t WHERE id = 2",
            &["{\"2024-01-02 03:04:05.000\": \"10:11:12.000000\"}"],
        ),
    ];
    check(&mut s, cases);
    s.execute_one("DELETE FROM t WHERE id = 2").unwrap();
    assert_eq!(
        rows(&mut s, "SELECT * FROM log"),
        ["2024-01-02 03:04:05.000"]
    );
}

/// Generated columns and index keys keep the form of older versions, so that the indexes of existing
/// databases stay valid. A query must not look for its own form in them.
#[test]
fn an_index_on_the_text_of_a_time_is_not_read() {
    let mut s = session(&[
        "CREATE TABLE t (id INT PRIMARY KEY, d DATETIME(3), s VARCHAR(40) AS (CONCAT(d)) STORED, \
         v VARCHAR(40) AS (LEFT(d, 30)) VIRTUAL, UNIQUE KEY k ((CONCAT(d))), KEY kv (v), \
         KEY kd ((DATE(d))))",
        "INSERT INTO t (id, d) VALUES (1, '2024-01-02 03:04:05.120'), (2, '2024-01-02 03:04:05')",
    ]);
    let cases: &[(&str, &[&str])] = &[
        (
            "SELECT s, v FROM t",
            &[
                "2024-01-02 03:04:05.120000|2024-01-02 03:04:05.120000",
                "2024-01-02 03:04:05|2024-01-02 03:04:05",
            ],
        ),
        (
            "SELECT id FROM t WHERE CONCAT(d) = '2024-01-02 03:04:05.120'",
            &["1"],
        ),
        (
            "SELECT id FROM t WHERE CONCAT(d) = '2024-01-02 03:04:05.120000'",
            &[],
        ),
        (
            "SELECT id FROM t WHERE CONCAT(d) IN ('2024-01-02 03:04:05.000')",
            &["2"],
        ),
        (
            "SELECT id FROM t WHERE v = '2024-01-02 03:04:05.120000'",
            &["1"],
        ),
        (
            "SELECT CONCAT(d) FROM t ORDER BY CONCAT(d) DESC",
            &["2024-01-02 03:04:05.120", "2024-01-02 03:04:05.000"],
        ),
    ];
    check(&mut s, cases);
    // The other indexes are still used.
    let plan = rows(
        &mut s,
        "EXPLAIN SELECT id FROM t WHERE DATE(d) = '2024-01-02'",
    );
    assert!(plan[0].contains("kd"), "{plan:?}");
    assert_eq!(
        s.execute_one("INSERT INTO t (id, d) VALUES (3, '2024-01-02 03:04:05')")
            .unwrap_err()
            .errno,
        1062
    );
    s.execute_one("UPDATE t SET d = '2024-01-03' WHERE id = 1")
        .unwrap();
    s.execute_one("DELETE FROM t WHERE id = 2").unwrap();
    check(
        &mut s,
        &[(
            "SELECT id, CONCAT(d) FROM t",
            &["1|2024-01-03 00:00:00.000"],
        )],
    );
}

/// Functions that are calculated without a general call give the text of the general form, and the
/// errors of a statement that writes rows.
#[test]
fn short_forms_print_times_and_report_errors_like_the_general_ones() {
    let mut s = Session::new();
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20), d DATETIME(3), t TIME(2))",
        "INSERT INTO t VALUES (1, '2024-01-02', '2024-01-02 03:04:05.1', '01:02:03.4'), \
         (2, 'bad', '2024-01-02 03:04:05', '-01:02:03')",
        "CREATE TABLE w (id INT PRIMARY KEY, v VARCHAR(60))",
    ] {
        s.execute_one(sql).expect(sql);
    }
    // All of these are what MySQL 8.4.10 answers.
    assert_eq!(
        rows(
            &mut s,
            "SELECT CONCAT(d, t), SUBSTRING(d, 18), COALESCE(d, 'x'), IF(id > 1, t, 'x'), \
             CASE WHEN id > 1 THEN 'x' ELSE t END, CONCAT(UPPER(d)) FROM t ORDER BY id"
        ),
        [
            "2024-01-02 03:04:05.10001:02:03.40|05.100|2024-01-02 03:04:05.100|x|01:02:03.40|\
             2024-01-02 03:04:05.100",
            "2024-01-02 03:04:05.000-01:02:03.00|05.000|2024-01-02 03:04:05.000|-01:02:03.00|x|\
             2024-01-02 03:04:05.000",
        ]
    );
    assert_eq!(
        rows(
            &mut s,
            "SELECT GROUP_CONCAT(d ORDER BY id), GROUP_CONCAT(DISTINCT t ORDER BY id) FROM t"
        ),
        ["2024-01-02 03:04:05.100,2024-01-02 03:04:05.000|01:02:03.40,-01:02:03.00"]
    );
    for select in [
        "SELECT id, STR_TO_DATE(s, '%Y-%m-%d') FROM t",
        "SELECT id, MAX(STR_TO_DATE(s, '%Y-%m-%d')) FROM t GROUP BY id",
        "SELECT id, IF(STR_TO_DATE(s, '%Y-%m-%d') IS NULL, 1, 2) FROM t",
    ] {
        let err = s
            .execute_one(&format!("INSERT INTO w {select}"))
            .expect_err(select);
        assert_eq!(err.errno, 1411, "{select}");
        assert_eq!(rows(&mut s, "SELECT COUNT(*) FROM w"), ["0"], "{select}");
    }
}
