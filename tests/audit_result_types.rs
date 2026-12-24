//! The one result type of `COALESCE`, `IFNULL`, `IF` and `CASE`, and outer joins on conditions with
//! subqueries. The expected results come from MySQL 8.4.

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
