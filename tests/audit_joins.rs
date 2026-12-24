//! Audit: joins must not hold every intermediate row in memory, and an outer join whose
//! `WHERE` rejects the NULL-extended rows runs as an inner join.

#![forbid(unsafe_code)]

use rustsql::server::CONNECTION_THREAD_STACK_BYTES;
use rustsql::{QueryOutput, Session, SessionConfig, Value};

fn exec_ok(s: &mut Session, sql: &str) {
    match s.execute_one(sql) {
        Ok(QueryOutput::Exec { .. }) => {}
        other => panic!("expected Exec OK for `{sql}`, got {other:?}"),
    }
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn text(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    Value::Null => "NULL".to_owned(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

/// A session whose per-query memory limit is the 16 MiB floor.
fn small_memory_session() -> Session {
    Session::with_config(SessionConfig {
        max_spill_bytes: 1 << 20,
        ..SessionConfig::default()
    })
}

/// `t(id, v, s)` with `n` rows, `v = (id - 1) % 10`.
fn load_t(s: &mut Session, n: usize) {
    exec_ok(
        s,
        "CREATE TABLE t (id INT PRIMARY KEY, v BIGINT, s VARCHAR(40))",
    );
    for chunk in (1..=n).collect::<Vec<_>>().chunks(50) {
        let vals: Vec<String> = chunk
            .iter()
            .map(|i| format!("({i}, {}, 'row-{i:04}')", (i - 1) % 10))
            .collect();
        exec_ok(s, &format!("INSERT INTO t VALUES {}", vals.join(",")));
    }
}

#[test]
fn join_result_over_the_memory_limit_fails_instead_of_growing() {
    let mut s = small_memory_session();
    load_t(&mut s, 100);
    // One million result rows of three strings each: far over 16 MiB.
    for sql in [
        "SELECT x.s, y.s, z.s FROM t x, t y, t z",
        "SELECT x.s, y.s, z.s FROM t x, t y, t z ORDER BY z.s, y.s, x.s",
        "SELECT DISTINCT x.id, y.id, z.id FROM t x, t y, t z",
        "SELECT x.id, y.id, z.id, COUNT(*) FROM t x, t y, t z GROUP BY x.id, y.id, z.id",
    ] {
        let err = match s.execute_one(sql) {
            Err(err) => err,
            Ok(QueryOutput::Rows { rows, .. }) => panic!("{sql}: returned {} rows", rows.len()),
            Ok(other) => panic!("{sql}: {other:?}"),
        };
        assert_eq!(
            (err.errno, err.sqlstate.as_ref()),
            (1038, "HY001"),
            "{sql}: {err:?}"
        );
        assert!(err.message.contains("memory"), "{sql}: {err:?}");
    }
    // The session is usable afterwards and the charge was released.
    assert_eq!(
        text(&rows(&mut s, "SELECT COUNT(*) FROM t x, t y")),
        ["10000"]
    );
}

#[test]
fn aggregates_over_a_large_join_need_memory_for_groups_only() {
    let mut s = small_memory_session();
    load_t(&mut s, 100);
    // One million joined rows do not fit in the limit; nothing but the groups is kept.
    assert_eq!(
        text(&rows(&mut s, "SELECT COUNT(*) FROM t x, t y, t z")),
        ["1000000"]
    );
    assert_eq!(
        text(&rows(
            &mut s,
            "SELECT COUNT(*) FROM t x, t y, t z WHERE x.v + y.v + z.v = 1",
        )),
        ["3000"]
    );
    assert_eq!(
        text(&rows(
            &mut s,
            "SELECT x.v, COUNT(*), SUM(y.id), MIN(z.s), MAX(z.s), AVG(y.v) = 4.5, COUNT(DISTINCT z.v) \
             FROM t x, t y, t z WHERE x.v < 2 GROUP BY x.v ORDER BY x.v",
        )),
        [
            "0|100000|5050000|row-0001|row-0100|1|10",
            "1|100000|5050000|row-0001|row-0100|1|10",
        ]
    );
    assert_eq!(
        rows(
            &mut s,
            "SELECT x.s, y.s, z.s FROM t x, t y, t z LIMIT 3 OFFSET 2"
        )
        .len(),
        3
    );
    assert_eq!(
        text(&rows(
            &mut s,
            "SELECT x.id, y.id, z.id FROM t x, t y, t z ORDER BY x.id DESC, y.id, z.id DESC LIMIT 2",
        )),
        ["100|1|100", "100|1|99"]
    );
}

#[test]
fn limit_without_order_stops_the_join_early() {
    let mut s = Session::new();
    load_t(&mut s, 20);
    // Every combination but the first overflows. Like MySQL, rows past the LIMIT are
    // never computed.
    assert_eq!(
        text(&rows(
            &mut s,
            "SELECT 9223372036854775807 + (x.id + y.id - 2) FROM t x, t y LIMIT 1",
        )),
        ["9223372036854775807"]
    );
}

fn load_chain(s: &mut Session) {
    for t in ["pa", "pb", "pc", "pd"] {
        exec_ok(s, &format!("CREATE TABLE {t} (id INT PRIMARY KEY, k INT)"));
        let vals: Vec<String> = (1..=30).map(|i| format!("({i}, {})", i % 3)).collect();
        exec_ok(s, &format!("INSERT INTO {t} VALUES {}", vals.join(",")));
    }
}

fn tree(s: &mut Session, sql: &str) -> String {
    text(&rows(s, &format!("EXPLAIN FORMAT=TREE {sql}")))
        .join("\n")
        .to_ascii_lowercase()
}

fn has_outer_join(plan: &str) -> bool {
    [
        "left join",
        "left hash join",
        "antijoin",
        "anti hash join",
        "right join",
        "right hash join",
    ]
    .iter()
    .any(|w| plan.contains(w))
}

#[test]
fn null_rejecting_predicates_turn_outer_joins_into_inner_joins() {
    let mut s = Session::new();
    load_chain(&mut s);
    let chain = "SELECT COUNT(*) FROM pd LEFT JOIN pc ON pc.k = pd.k \
                 LEFT JOIN pb ON pb.k = pc.k LEFT JOIN pa ON pa.k = pb.k";
    for (filter, expected) in [
        ("pa.id = 7", "1000"),
        ("pa.id IS NOT NULL", "30000"),
        ("pa.id IN (4, 7)", "2000"),
        ("pa.id BETWEEN 4 AND 6 AND pa.k + 1 > 0", "3000"),
        ("pa.id = 4 OR pa.k = 2", "11000"),
        ("NOT (pa.id <> 7)", "1000"),
        ("CONCAT('x', pa.id) LIKE 'x7'", "1000"),
    ] {
        let sql = format!("{chain} WHERE {filter}");
        assert!(!has_outer_join(&tree(&mut s, &sql)), "{sql}");
        assert_eq!(text(&rows(&mut s, &sql)), [expected], "{sql}");
    }
    // A later ON clause rejects the NULL rows as well.
    let sql = "SELECT COUNT(*) FROM pd LEFT JOIN pc ON pc.id = pd.id JOIN pb ON pb.id = pc.id";
    assert!(!has_outer_join(&tree(&mut s, sql)));
    assert_eq!(text(&rows(&mut s, sql)), ["30"]);
    // RIGHT JOIN: the left side is the NULL-extended one.
    let sql = "SELECT COUNT(*) FROM pd RIGHT JOIN pc ON pc.id = pd.id WHERE pd.k = 1";
    assert!(!has_outer_join(&tree(&mut s, sql)));
    assert_eq!(text(&rows(&mut s, sql)), ["10"]);

    for filter in [
        "pa.id IS NULL",
        "pa.id <=> 7",
        "COALESCE(pa.id, 0) >= 0",
        "IFNULL(pa.id, 7) = 7",
        "pa.id = 7 OR pd.id = 1",
        "NOT (pa.id <=> 7)",
        "CASE WHEN pa.id IS NULL THEN 1 ELSE 0 END = 0",
        "pa.id NOT IN (SELECT id FROM pb WHERE id > 1000)",
    ] {
        let sql = format!("{chain} WHERE {filter}");
        assert!(has_outer_join(&tree(&mut s, &sql)), "{sql}");
    }
}

#[test]
fn outer_and_comma_joins_keep_their_rows_and_order() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE a (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut s, "CREATE TABLE b (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut s, "CREATE TABLE c (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut s, "INSERT INTO a VALUES (1, 1), (2, 2)");
    exec_ok(&mut s, "INSERT INTO b VALUES (1, 1), (2, 1), (3, 3)");
    exec_ok(&mut s, "INSERT INTO c VALUES (1, 3), (2, 1), (3, 9)");
    let q = |s: &mut Session, sql: &str| text(&rows(s, sql));
    assert_eq!(
        q(
            &mut s,
            "SELECT a.id, b.id, c.id FROM a, b RIGHT JOIN c ON b.k = c.k ORDER BY a.id, c.id, b.id"
        ),
        [
            "1|3|1", "1|1|2", "1|2|2", "1|NULL|3", "2|3|1", "2|1|2", "2|2|2", "2|NULL|3"
        ]
    );
    assert_eq!(
        q(
            &mut s,
            "SELECT COUNT(*), COUNT(b.id) FROM a LEFT JOIN b ON b.k = a.k RIGHT JOIN c ON c.k = b.k"
        ),
        ["4|2"]
    );
    assert_eq!(
        q(
            &mut s,
            "SELECT a.id, b.id, c.id FROM a RIGHT JOIN b ON a.k = b.k LEFT JOIN c ON c.k = b.k ORDER BY b.id, a.id, c.id"
        ),
        ["1|1|2", "1|2|2", "NULL|3|1"]
    );
    assert_eq!(
        q(
            &mut s,
            "SELECT a.id, l.m FROM a LEFT JOIN LATERAL (SELECT MAX(b.id) AS m FROM b WHERE b.k = a.k) l ON l.m > 0 ORDER BY a.id"
        ),
        ["1|2", "2|NULL"]
    );
}

#[test]
fn a_cancelled_join_stops() {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut s = Session::new().with_cancel_flag(flag.clone());
    load_t(&mut s, 200);
    flag.store(true, std::sync::atomic::Ordering::Release);
    let err = s
        .execute_one("SELECT COUNT(*) FROM t x, t y, t z WHERE x.v + y.v + z.v < 0")
        .expect_err("cancelled");
    assert_eq!(err.errno, 1317, "{err:?}");
}

#[test]
fn reordered_joins_probe_indexes_instead_of_scanning_per_row() {
    let mut s = Session::new();
    for t in ["r1", "r2"] {
        exec_ok(
            &mut s,
            &format!("CREATE TABLE {t} (id INT PRIMARY KEY, k INT, KEY(k))"),
        );
        for chunk in (1..=4000).collect::<Vec<_>>().chunks(100) {
            let vals: Vec<String> = chunk.iter().map(|i| format!("({i}, {i})")).collect();
            exec_ok(
                &mut s,
                &format!("INSERT INTO {t} VALUES {}", vals.join(",")),
            );
        }
        rows(&mut s, &format!("ANALYZE TABLE {t}"));
    }
    // With statistics the filtered table is read first and the other one is probed by key.
    // A scan of it per row would be 16 million pairs.
    exec_ok(&mut s, "SET SESSION max_execution_time = 5000");
    for (sql, expected) in [
        (
            "SELECT COUNT(*) FROM r1 JOIN r2 ON r2.id = r1.id WHERE r2.k > 0",
            "4000",
        ),
        (
            "SELECT COUNT(*) FROM r1 JOIN r2 ON r2.k = r1.k WHERE r2.id > 0 AND r1.k <= 3000",
            "3000",
        ),
    ] {
        assert_eq!(text(&rows(&mut s, sql)), [expected], "{sql}");
    }
}

#[test]
fn join_conditions_on_one_table_and_top_rows_keep_their_results() {
    let mut s = Session::new();
    load_t(&mut s, 30);
    let q = |s: &mut Session, sql: &str| text(&rows(s, sql));
    // An ON conjunct on the inner table only narrows what can match.
    assert_eq!(
        q(
            &mut s,
            "SELECT x.id, y.id FROM t x LEFT JOIN t y ON y.v = x.v AND y.id > 25 \
             WHERE x.id IN (6, 7) ORDER BY x.id, y.id"
        ),
        ["6|26", "7|27"]
    );
    assert_eq!(
        q(
            &mut s,
            "SELECT COUNT(*), COUNT(y.id) FROM t x LEFT JOIN t y ON y.v = x.v AND y.id < 0"
        ),
        ["30|0"]
    );
    // ORDER BY with LIMIT keeps the first of equal keys and follows the direction of each.
    assert_eq!(
        q(
            &mut s,
            "SELECT x.v, x.id, y.id FROM t x JOIN t y ON y.v = x.v \
             ORDER BY x.v DESC, x.id LIMIT 4 OFFSET 2"
        ),
        ["9|10|30", "9|20|10", "9|20|20", "9|20|30"]
    );
}

#[test]
fn a_constant_key_narrows_the_other_tables_of_a_chain() {
    let mut s = Session::new();
    load_chain(&mut s);
    let sql = "SELECT COUNT(*), SUM(pd.id) FROM pd JOIN pc ON pc.k = pd.k \
               JOIN pb ON pb.k = pc.k JOIN pa ON pa.k = pb.k WHERE pa.id = 7";
    assert_eq!(text(&rows(&mut s, sql)), ["1000|14500"]);
    // The pinned table is read first.
    let plan = tree(&mut s, sql);
    assert!(plan.contains("(reordered)"), "{plan}");
    assert!(
        plan.find("on pa").unwrap() < plan.find("on pd").unwrap(),
        "{plan}"
    );
    // A number bound or written as a string is as good a key.
    let quoted = sql.replace("pa.id = 7", "pa.id = '7'");
    assert_eq!(text(&rows(&mut s, &quoted)), ["1000|14500"]);
    let plan = tree(&mut s, &quoted);
    assert!(plan.contains("(reordered)"), "{plan}");
}

#[test]
fn a_condition_that_cannot_be_evaluated_is_not_run_ahead_of_the_joins() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE a (id INT PRIMARY KEY, v VARCHAR(10) COLLATE utf8mb4_unicode_ci)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE b (id INT PRIMARY KEY, v VARCHAR(10) COLLATE utf8mb4_bin)",
    );
    exec_ok(&mut s, "CREATE TABLE c (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO a VALUES (1, 'x')");
    exec_ok(&mut s, "INSERT INTO b VALUES (1, 'x')");
    exec_ok(&mut s, "INSERT INTO c VALUES (1)");
    // RustSQL rejects this collation mix when it compares the two columns (MySQL prefers the
    // binary one). No combination reaches the comparison, which is written last, because the
    // conditions before it are never true; the step joining `b` must not run it early.
    assert_eq!(
        text(&rows(
            &mut s,
            "SELECT COUNT(*) FROM a, b, c WHERE c.id = b.id AND c.id < 0 AND a.v <= b.v",
        )),
        ["0"]
    );
}

#[test]
fn rows_that_a_statement_keeps_count_for_its_memory_limit() {
    let mut s = small_memory_session();
    load_t(&mut s, 100);
    // Rows of about 10 MiB: one lot fits in the limit of 16 MiB, two do not.
    let lot = "SELECT y.id, LPAD('x', 3000, 'x') AS b FROM t y, t z WHERE z.id <= 35";
    for sql in [
        format!("SELECT COUNT(*) FROM ({lot}) a"),
        format!("SELECT COUNT(*) FROM t x JOIN LATERAL ({lot}) a WHERE x.id <= 3"),
        format!("WITH a AS ({lot}) SELECT COUNT(*) FROM a"),
        // The first lot is gone when the second is read.
        format!("SELECT (SELECT COUNT(*) FROM ({lot}) a), (SELECT COUNT(*) FROM ({lot}) b)"),
    ] {
        rows(&mut s, &sql);
    }
    for sql in [
        format!("SELECT COUNT(*) FROM ({lot}) a JOIN ({lot}) b ON a.id = b.id"),
        format!("SELECT COUNT(*) FROM t x JOIN LATERAL ({lot}) a JOIN LATERAL ({lot}) b"),
        format!("SELECT 1 FROM t x, t y RIGHT JOIN LATERAL ({lot}) a ON TRUE, ({lot}) b"),
        format!("WITH a AS ({lot}), b AS ({lot}) SELECT COUNT(*) FROM a, b"),
        format!("{lot} UNION ALL {lot}"),
        "SELECT x.id, y.id, MAX(LPAD(z.s, 3000, 'x')) FROM t x, t y, t z WHERE z.id <= 2 \
         GROUP BY x.id, y.id"
            .to_owned(),
        "WITH RECURSIVE r AS (SELECT 1 AS n, CAST(LPAD('x', 30000, 'x') AS CHAR(30000)) AS b \
         UNION ALL SELECT n + 1, b FROM r WHERE n < 900) SELECT COUNT(*) FROM r"
            .to_owned(),
    ] {
        let err = match s.execute_one(&sql) {
            Err(err) => err,
            Ok(QueryOutput::Rows { rows, .. }) => panic!("{sql}: returned {} rows", rows.len()),
            Ok(other) => panic!("{sql}: {other:?}"),
        };
        assert_eq!(
            (err.errno, err.sqlstate.as_ref()),
            (1038, "HY001"),
            "{sql}: {err:?}"
        );
    }
    assert_eq!(text(&rows(&mut s, "SELECT COUNT(*) FROM t")), ["100"]);
}

#[test]
fn a_query_block_joins_at_most_61_tables() {
    std::thread::Builder::new()
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(|| check_table_limit(Session::new()))
        .unwrap()
        .join()
        .unwrap();
}

fn check_table_limit(mut s: Session) {
    exec_ok(&mut s, "CREATE TABLE one (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut s, "INSERT INTO one VALUES (1, 0)");
    let tables = |from: usize, to: usize| -> String {
        let names: Vec<String> = (from..=to).map(|i| format!("one t{i}")).collect();
        names.join(" JOIN ")
    };
    let most = format!("SELECT COUNT(*) FROM {}", tables(1, 61));
    assert_eq!(text(&rows(&mut s, &most)), ["1"]);
    // Tables of a subquery are not tables of the query around it.
    let nested = format!("{most} WHERE ({most}) = 1");
    assert_eq!(text(&rows(&mut s, &nested)), ["1"]);
    for sql in [
        format!("SELECT COUNT(*) FROM {}", tables(1, 62)),
        format!(
            "SELECT COUNT(*) FROM {}",
            tables(1, 62).replace(" JOIN ", ", ")
        ),
        format!(
            "SELECT COUNT(*) FROM ({}) JOIN {}",
            tables(1, 31),
            tables(32, 62)
        ),
        format!("UPDATE {} SET t1.v = 1", tables(1, 62)),
        format!("DELETE t1 FROM {}", tables(1, 62)),
    ] {
        let err = s.execute_one(&sql).expect_err(&sql);
        assert_eq!(
            (err.errno, err.sqlstate.as_ref()),
            (1116, "HY000"),
            "{sql}: {err:?}"
        );
    }
}

/// A `LIKE` over a subquery sent the condition compiler round in circles until the stack ran out,
/// which ends the server and not just the query.
#[test]
fn conditions_with_subqueries_inside_other_expressions() {
    let mut s = Session::new();
    load_t(&mut s, 12);
    let inside = "v NOT IN (SELECT id FROM t WHERE id > 2)";
    let conditions = [
        (format!("IF(y.{inside}, y.s, 'none') LIKE 'row%'"), "5"),
        (format!("IF(y.{inside}, y.s, 'none') NOT LIKE 'row%'"), "7"),
        (format!("(y.{inside}) LIKE '1'"), "5"),
        (format!("IF(y.{inside}, 1, 0) = 1"), "5"),
        (format!("IF(y.{inside}, 1, 0) IN (1, 2)"), "5"),
        (format!("IF(y.{inside}, 1, 0) BETWEEN 1 AND 2"), "5"),
        (format!("IF(y.{inside}, 1, NULL) IS NULL"), "7"),
        (format!("NOT (y.{inside})"), "7"),
        (format!("y.id < 0 OR y.{inside}"), "5"),
        (
            "y.s LIKE (SELECT MAX(s) FROM t WHERE id < 5)".to_owned(),
            "1",
        ),
    ];
    for (condition, count) in &conditions {
        for from in [
            format!("t y WHERE {condition}"),
            format!("t x JOIN t y ON x.id = y.id WHERE {condition}"),
            format!("t x RIGHT JOIN t y ON x.id = y.id WHERE {condition}"),
            format!("t x JOIN t y ON x.id = y.id AND ({condition})"),
        ] {
            let sql = format!("SELECT COUNT(*) FROM {from}");
            assert_eq!(text(&rows(&mut s, &sql)), [*count], "{sql}");
        }
    }
}
