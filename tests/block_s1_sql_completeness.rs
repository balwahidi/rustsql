//! Comprehensive integration tests for Block S1 — Remaining Core SQL Completeness:
//! 1. `INTERSECT` & `EXCEPT` (`ALL`/`DISTINCT`, precedence, parenthesized nesting, spill, CTE guard)
//! 2. Quantified comparison subqueries (`<op> ANY | SOME | ALL (subquery)`)
//! 3. `NATURAL [LEFT|RIGHT] JOIN`, `JOIN ... USING (...)`, and `RIGHT JOIN LATERAL`
//! 4. `RANGE` window frames with numeric & `INTERVAL` `PRECEDING`/`FOLLOWING` bounds
//! 5. Updatable single-table views & `WITH [LOCAL | CASCADED] CHECK OPTION` (Catalog V10)

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::auth::AccountStore;
use rustsql::{Catalog, QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rustsql_s1_{tag}_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
    // 1. InMemory Owned
    let mut s_mem = Session::new();
    f(&mut s_mem, "in_memory");

    // 2. Persistent Owned (+ verify_integrity)
    let dir_pers = temp_dir(&format!("{tag}_pers"));
    {
        let mut s_pers = Session::open(&dir_pers).unwrap();
        f(&mut s_pers, "persistent");
        s_pers.flush().unwrap();
    }
    Catalog::open(&dir_pers)
        .unwrap()
        .verify_integrity()
        .unwrap();
    let _ = fs::remove_dir_all(&dir_pers);

    // 3. Concurrent SharedCatalog (Persistent + verify_integrity)
    let dir_conc = temp_dir(&format!("{tag}_conc_pers"));
    {
        let sc = SharedCatalog::open(&dir_conc).unwrap();
        let mut s_conc = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        f(&mut s_conc, "concurrent_persistent");
        sc.lock().verify_integrity().unwrap();
    }
    let _ = fs::remove_dir_all(&dir_conc);

    // 4. Concurrent SharedCatalog (InMemory)
    {
        let sc = SharedCatalog::new();
        let mut s_conc_mem = Session::with_shared_catalog(SessionConfig::default(), sc);
        f(&mut s_conc_mem, "concurrent_in_memory");
    }
}

fn query_rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match s.execute_one(sql).unwrap() {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected rows for `{sql}`, got {other:?}"),
    }
}

fn query_cols_and_rows(s: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match s.execute_one(sql).unwrap() {
        QueryOutput::Rows { columns, rows } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        other => panic!("expected rows for `{sql}`, got {other:?}"),
    }
}

fn assert_err_code(s: &mut Session, sql: &str, expected: u16, ctx: &str) {
    let err = s
        .execute_one(sql)
        .expect_err(&format!("expected errno {expected} for `{sql}` ({ctx})"));
    assert_eq!(
        err.errno, expected,
        "unexpected errno for `{sql}` ({ctx}): got {} ({})",
        err.errno, err.message
    );
}

// ============================================================================
// 1. INTERSECT & EXCEPT
// ============================================================================

#[test]
fn s1_set_ops_intersect_except_precedence_nulls_exists_and_cte_guards() {
    run_on_all_backends("set_ops", |s, backend| {
        s.execute_one("CREATE TABLE a (v INT);").unwrap();
        s.execute_one("CREATE TABLE b (v INT);").unwrap();
        s.execute_one("CREATE TABLE c (v INT);").unwrap();
        s.execute_one("INSERT INTO a VALUES (1),(1),(2),(2),(2),(3),(NULL),(NULL);")
            .unwrap();
        s.execute_one("INSERT INTO b VALUES (1),(2),(2),(4),(NULL);")
            .unwrap();
        s.execute_one("INSERT INTO c VALUES (2),(3),(4);").unwrap();

        // Column names come from leftmost leaf SELECT
        let (cols, rows) = query_cols_and_rows(
            s,
            "SELECT v AS left_col FROM a INTERSECT SELECT v AS right_col FROM b ORDER BY left_col;",
        );
        assert_eq!(cols, vec!["left_col"], "backend={backend}");
        assert_eq!(
            rows,
            vec![vec![Value::Null], vec![Value::Int(1)], vec![Value::Int(2)],],
            "INTERSECT DISTINCT backend={backend}"
        );

        // INTERSECT ALL multiset min(left_count, right_count)
        assert_eq!(
            query_rows(
                s,
                "SELECT v FROM a INTERSECT ALL SELECT v FROM b ORDER BY v;"
            ),
            vec![
                vec![Value::Null],
                vec![Value::Int(1)],
                vec![Value::Int(2)],
                vec![Value::Int(2)],
            ],
            "INTERSECT ALL backend={backend}"
        );

        // EXCEPT DISTINCT
        assert_eq!(
            query_rows(s, "SELECT v FROM a EXCEPT SELECT v FROM b ORDER BY v;"),
            vec![vec![Value::Int(3)]],
            "EXCEPT DISTINCT backend={backend}"
        );

        // EXCEPT ALL multiset left_count.saturating_sub(right_count)
        // a has (1,1,2,2,2,3,NULL,NULL), b has (1,2,2,4,NULL) -> (NULL,1,2,3)
        assert_eq!(
            query_rows(s, "SELECT v FROM a EXCEPT ALL SELECT v FROM b ORDER BY v;"),
            vec![
                vec![Value::Null],
                vec![Value::Int(1)],
                vec![Value::Int(2)],
                vec![Value::Int(3)],
            ],
            "EXCEPT ALL backend={backend}"
        );

        // Precedence: INTERSECT binds tighter than UNION and EXCEPT:
        // a UNION b INTERSECT c === a UNION (b INTERSECT c)
        // b INTERSECT c = {2, 4}; a UNION {2, 4} = {NULL, 1, 2, 3, 4}
        assert_eq!(
            query_rows(
                s,
                "SELECT v FROM a UNION SELECT v FROM b INTERSECT SELECT v FROM c ORDER BY v;"
            ),
            vec![
                vec![Value::Null],
                vec![Value::Int(1)],
                vec![Value::Int(2)],
                vec![Value::Int(3)],
                vec![Value::Int(4)],
            ],
            "UNION/INTERSECT precedence backend={backend}"
        );

        // Parenthesized nesting overrides precedence: (a UNION b) INTERSECT c = {2, 3, 4}
        assert_eq!(
            query_rows(
                s,
                "(SELECT v FROM a UNION SELECT v FROM b) INTERSECT SELECT v FROM c ORDER BY v;"
            ),
            vec![
                vec![Value::Int(2)],
                vec![Value::Int(3)],
                vec![Value::Int(4)],
            ],
            "parenthesized set op backend={backend}"
        );

        // Deep parenthesized nesting + branch-level ORDER BY / LIMIT
        assert_eq!(
            query_rows(
                s,
                "(SELECT v FROM a ORDER BY v DESC LIMIT 5) INTERSECT ((SELECT v FROM b) EXCEPT (SELECT 1));"
            ),
            vec![vec![Value::BigInt(2)]],
            "nested INTERSECT/EXCEPT with branch LIMIT backend={backend}"
        );

        // TRAP #1 regression: EXISTS must NOT early-stop on EXCEPT/INTERSECT yielding 0 rows
        assert_eq!(
            query_rows(s, "SELECT EXISTS((SELECT 1) EXCEPT (SELECT 1));"),
            vec![vec![Value::BigInt(0)]],
            "EXISTS EXCEPT empty backend={backend}"
        );
        assert_eq!(
            query_rows(s, "SELECT EXISTS((SELECT 1) INTERSECT (SELECT 2));"),
            vec![vec![Value::BigInt(0)]],
            "EXISTS INTERSECT empty backend={backend}"
        );
        assert_eq!(
            query_rows(s, "SELECT EXISTS((SELECT 1) INTERSECT (SELECT 1));"),
            vec![vec![Value::BigInt(1)]],
            "EXISTS INTERSECT non-empty backend={backend}"
        );

        // IN subquery with set op (lparen_starts_query)
        assert_eq!(
            query_rows(
                s,
                "SELECT 2 IN ((SELECT 1) UNION (SELECT 2) INTERSECT (SELECT 2));"
            ),
            vec![vec![Value::BigInt(1)]],
            "IN with parenthesized set op backend={backend}"
        );

        // Collation-aware set operations
        s.execute_one("CREATE TABLE s1_ci (s VARCHAR(16) COLLATE utf8mb4_0900_ai_ci);")
            .unwrap();
        s.execute_one("CREATE TABLE s2_ci (s VARCHAR(16) COLLATE utf8mb4_0900_ai_ci);")
            .unwrap();
        s.execute_one("INSERT INTO s1_ci VALUES ('Alpha'), ('beta');")
            .unwrap();
        s.execute_one("INSERT INTO s2_ci VALUES ('alpha'), ('GAMMA');")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT s FROM s1_ci INTERSECT SELECT s FROM s2_ci;"),
            vec![vec![Value::Text("Alpha".into())]],
            "collation-aware INTERSECT backend={backend}"
        );

        // Column count mismatch -> 1222
        assert_err_code(s, "SELECT 1, 2 INTERSECT SELECT 1;", 1222, backend);
        assert_err_code(s, "SELECT 1 EXCEPT SELECT 1, 2;", 1222, backend);

        // TRAP #2 regression: recursive CTE rejects INTERSECT/EXCEPT with 3573
        assert_err_code(
            s,
            "WITH RECURSIVE r(n) AS (SELECT 1 INTERSECT SELECT n + 1 FROM r WHERE n < 3) SELECT * FROM r;",
            3573,
            backend,
        );
        assert_err_code(
            s,
            "WITH RECURSIVE r(n) AS (SELECT 1 EXCEPT SELECT n + 1 FROM r WHERE n < 3) SELECT * FROM r;",
            3573,
            backend,
        );
        assert_err_code(
            s,
            "WITH RECURSIVE r(n) AS ((SELECT 1 UNION SELECT 2) UNION SELECT n + 1 FROM r WHERE n < 3) SELECT * FROM r;",
            3573,
            backend,
        );

        // Spill-to-disk path (small tmp_table_size)
        s.execute_one("SET SESSION tmp_table_size = 1024;").unwrap();
        s.execute_one("CREATE TABLE big_a (k INT, pad VARCHAR(128));")
            .unwrap();
        s.execute_one("CREATE TABLE big_b (k INT, pad VARCHAR(128));")
            .unwrap();
        for batch in 0..4 {
            let mut vals = Vec::new();
            for i in 0..25 {
                let k = batch * 25 + i;
                vals.push(format!(
                    "({k}, 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')"
                ));
            }
            s.execute_one(&format!("INSERT INTO big_a VALUES {};", vals.join(",")))
                .unwrap();
            if batch < 2 {
                s.execute_one(&format!("INSERT INTO big_b VALUES {};", vals.join(",")))
                    .unwrap();
            }
        }
        let inter_cnt = query_rows(
            s,
            "SELECT COUNT(*) FROM (SELECT k, pad FROM big_a INTERSECT SELECT k, pad FROM big_b) d;",
        );
        assert_eq!(
            inter_cnt,
            vec![vec![Value::BigInt(50)]],
            "spill INTERSECT backend={backend}"
        );
        let exc_cnt = query_rows(
            s,
            "SELECT COUNT(*) FROM (SELECT k, pad FROM big_a EXCEPT SELECT k, pad FROM big_b) d;",
        );
        assert_eq!(
            exc_cnt,
            vec![vec![Value::BigInt(50)]],
            "spill EXCEPT backend={backend}"
        );
        s.execute_one("SET SESSION tmp_table_size = 16777216;")
            .unwrap();
    });
}

// ============================================================================
// 2. Quantified Comparison Subqueries (<op> ANY | SOME | ALL)
// ============================================================================

#[test]
fn s1_quantified_subqueries_truth_table_collations_and_contextual_keywords() {
    run_on_all_backends("quantified_subq", |s, backend| {
        s.execute_one("CREATE TABLE t (id INT PRIMARY KEY, x INT);")
            .unwrap();
        s.execute_one("INSERT INTO t VALUES (1, 10), (2, 20), (3, NULL);")
            .unwrap();
        s.execute_one("CREATE TABLE empty_t (x INT);").unwrap();

        // Empty set — even when lhs IS NULL!
        assert_eq!(
            query_rows(s, "SELECT NULL = ANY (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(0)]]
        );
        assert_eq!(
            query_rows(s, "SELECT NULL = SOME (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(0)]]
        );
        assert_eq!(
            query_rows(s, "SELECT NULL = ALL (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT NULL <> ALL (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 5 > ALL (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 5 < ANY (SELECT x FROM empty_t);"),
            vec![vec![Value::BigInt(0)]]
        );

        // Non-empty set with lhs IS NULL -> UNKNOWN (NULL)
        assert_eq!(
            query_rows(
                s,
                "SELECT NULL = ANY (SELECT x FROM t WHERE x IS NOT NULL);"
            ),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT NULL > ALL (SELECT x FROM t WHERE x IS NOT NULL);"
            ),
            vec![vec![Value::Null]]
        );

        // Non-empty set with NULL element inside subquery
        assert_eq!(
            query_rows(s, "SELECT 10 = ANY (SELECT x FROM t);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 99 = ANY (SELECT x FROM t);"),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(s, "SELECT 10 <> ALL (SELECT x FROM t);"),
            vec![vec![Value::BigInt(0)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 99 <> ALL (SELECT x FROM t);"),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(s, "SELECT 30 > ALL (SELECT x FROM t);"),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(s, "SELECT 15 > ALL (SELECT x FROM t);"),
            vec![vec![Value::BigInt(0)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 15 > SOME (SELECT x FROM t);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 5 >= ANY (SELECT x FROM t);"),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(s, "SELECT 10 <= ALL (SELECT x FROM t WHERE x IS NOT NULL);"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            query_rows(s, "SELECT 20 <= ALL (SELECT x FROM t WHERE x IS NOT NULL);"),
            vec![vec![Value::BigInt(0)]]
        );

        // Correlated quantified subquery
        assert_eq!(
            query_rows(
                s,
                "SELECT id FROM t t1 WHERE x >= ALL (SELECT x FROM t t2 WHERE t2.x IS NOT NULL AND t2.id <= t1.id) ORDER BY id;"
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]],
            "correlated ALL backend={backend}"
        );

        // Non-reserved contextual keywords ANY / SOME usable as column names
        s.execute_one("CREATE TABLE kw_cols (`any` INT, some INT);")
            .unwrap();
        s.execute_one("INSERT INTO kw_cols VALUES (7, 7), (8, 9);")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT any, some FROM kw_cols WHERE any = some;"),
            vec![vec![Value::Int(7), Value::Int(7)]],
            "non-reserved ANY/SOME columns backend={backend}"
        );

        // Reject <=> ANY / SOME / ALL with 1064
        assert_err_code(s, "SELECT 1 <=> ANY (SELECT 1);", 1064, backend);
        assert_err_code(s, "SELECT 1 <=> SOME (SELECT 1);", 1064, backend);
        assert_err_code(s, "SELECT 1 <=> ALL (SELECT 1);", 1064, backend);

        // Reject multi-column subquery with 1241
        assert_err_code(s, "SELECT 1 = ANY (SELECT 1, 2);", 1241, backend);
        assert_err_code(s, "SELECT 1 < ALL (SELECT 1, 2);", 1241, backend);

        // Collation mismatch checked BEFORE empty-set / NULL short-circuiting -> 1267
        s.execute_one("CREATE TABLE c_ai (v VARCHAR(16) COLLATE utf8mb4_0900_ai_ci);")
            .unwrap();
        s.execute_one("CREATE TABLE c_uni (v VARCHAR(16) COLLATE utf8mb4_unicode_ci);")
            .unwrap();
        assert_err_code(
            s,
            "SELECT (SELECT v FROM c_ai LIMIT 1) = ANY (SELECT v FROM c_uni WHERE 1 = 0);",
            1267,
            backend,
        );
        assert_err_code(
            s,
            "SELECT (_utf8mb4 'a' COLLATE utf8mb4_0900_ai_ci) = ALL (SELECT v COLLATE utf8mb4_unicode_ci FROM c_uni WHERE 1 = 0);",
            1267,
            backend,
        );
    });
}

// ============================================================================
// 3. NATURAL JOIN, JOIN ... USING (...), and RIGHT JOIN LATERAL
// ============================================================================

#[test]
fn s1_natural_using_joins_and_right_join_lateral() {
    run_on_all_backends("natural_using_lateral", |s, backend| {
        s.execute_one("CREATE TABLE l (id INT, lv VARCHAR(16), shared INT);")
            .unwrap();
        s.execute_one("CREATE TABLE r (id INT, rv VARCHAR(16), shared INT);")
            .unwrap();
        s.execute_one("CREATE TABLE r2 (id INT, r2v VARCHAR(16));")
            .unwrap();
        s.execute_one("INSERT INTO l VALUES (1, 'L1', 100), (2, 'L2', 200), (NULL, 'LN', 300);")
            .unwrap();
        s.execute_one("INSERT INTO r VALUES (1, 'R1', 100), (3, 'R3', 300), (NULL, 'RN', 300);")
            .unwrap();
        s.execute_one("INSERT INTO r2 VALUES (1, 'X1'), (3, 'X3'), (4, 'X4');")
            .unwrap();

        // NATURAL JOIN + MySQL 8.4 SELECT * column order (coalesced first, then left rem, then right rem)
        let (cols, rows) = query_cols_and_rows(s, "SELECT * FROM l NATURAL JOIN r;");
        assert_eq!(cols, vec!["id", "shared", "lv", "rv"], "backend={backend}");
        assert_eq!(
            rows,
            vec![vec![
                Value::Int(1),
                Value::Int(100),
                Value::Text("L1".into()),
                Value::Text("R1".into()),
            ]],
            "NATURAL JOIN backend={backend}"
        );

        // JOIN ... USING (id) with duplicate col name dedup, coalesced unqualified ref, and qualified refs
        let (ucols, urows) = query_cols_and_rows(
            s,
            "SELECT * FROM l RIGHT JOIN r USING (id, id) ORDER BY id;",
        );
        assert_eq!(
            ucols,
            vec!["id", "lv", "shared", "rv", "shared"],
            "backend={backend}"
        );
        assert_eq!(
            urows,
            vec![
                vec![
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Text("RN".into()),
                    Value::Int(300),
                ],
                vec![
                    Value::Int(1),
                    Value::Text("L1".into()),
                    Value::Int(100),
                    Value::Text("R1".into()),
                    Value::Int(100),
                ],
                vec![
                    Value::Int(3),
                    Value::Null,
                    Value::Null,
                    Value::Text("R3".into()),
                    Value::Int(300),
                ],
            ],
            "RIGHT JOIN USING backend={backend}"
        );

        // Chained USING: a RIGHT JOIN b USING (id) JOIN c USING (id)
        assert_eq!(
            query_rows(
                s,
                "SELECT id, l.id, r.id, r2.id FROM l RIGHT JOIN r USING (id) JOIN r2 USING (id) ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::Int(1), Value::Int(1), Value::Int(1)],
                vec![Value::Int(3), Value::Null, Value::Int(3), Value::Int(3)],
            ],
            "chained USING backend={backend}"
        );

        // Freeze view wildcards emits explicit COALESCE(...) AS col for NATURAL JOIN
        s.execute_one("CREATE VIEW v_nat AS SELECT * FROM l NATURAL JOIN r;")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT id, shared, lv, rv FROM v_nat;"),
            vec![vec![
                Value::BigInt(1),
                Value::BigInt(100),
                Value::Text("L1".into()),
                Value::Text("R1".into()),
            ]],
            "view over NATURAL JOIN backend={backend}"
        );
        // Non-coalesced duplicate column name `shared` rejects SELECT * view with 1060
        assert_err_code(
            s,
            "CREATE VIEW v_using_dup AS SELECT * FROM l RIGHT JOIN r USING (id);",
            1060,
            backend,
        );
        s.execute_one("CREATE VIEW v_using AS SELECT id, lv, rv FROM l RIGHT JOIN r USING (id);")
            .unwrap();
        let vrows = query_rows(s, "SELECT id, lv, rv FROM v_using ORDER BY id;");
        assert_eq!(vrows.len(), 3, "view over USING backend={backend}");

        // NATURAL with trailing ON or USING -> 1064
        assert_err_code(
            s,
            "SELECT * FROM l NATURAL JOIN r ON l.id = r.id;",
            1064,
            backend,
        );
        assert_err_code(
            s,
            "SELECT * FROM l NATURAL JOIN r USING (id);",
            1064,
            backend,
        );
        // USING with missing column -> 1054; ambiguous column -> 1052
        assert_err_code(s, "SELECT * FROM l JOIN r USING (nope);", 1054, backend);
        assert_err_code(
            s,
            "SELECT * FROM l JOIN r ON l.id = r.id JOIN r2 USING (id);",
            1052,
            backend,
        );

        // Collation mismatch in USING -> 1267
        s.execute_one("CREATE TABLE cu1 (k VARCHAR(8) COLLATE utf8mb4_0900_ai_ci);")
            .unwrap();
        s.execute_one("CREATE TABLE cu2 (k VARCHAR(8) COLLATE utf8mb4_unicode_ci);")
            .unwrap();
        assert_err_code(s, "SELECT * FROM cu1 JOIN cu2 USING (k);", 1267, backend);

        // NATURAL JOIN with empty intersection => Cartesian product (unconditional TRUE)
        s.execute_one("CREATE TABLE d1 (a INT);").unwrap();
        s.execute_one("CREATE TABLE d2 (b INT);").unwrap();
        s.execute_one("INSERT INTO d1 VALUES (1), (2);").unwrap();
        s.execute_one("INSERT INTO d2 VALUES (10), (20);").unwrap();
        assert_eq!(
            query_rows(s, "SELECT COUNT(*) FROM d1 NATURAL JOIN d2;"),
            vec![vec![Value::BigInt(4)]],
            "empty NATURAL intersection backend={backend}"
        );

        // RIGHT JOIN LATERAL (MySQL 8.4 §15.2.15.9):
        // Forbidden: referencing left operand of that RIGHT JOIN -> 1064
        assert_err_code(
            s,
            "SELECT * FROM l RIGHT JOIN LATERAL (SELECT l.id AS lid) d ON d.lid = l.id;",
            1064,
            backend,
        );
        // Allowed: uncorrelated LATERAL on right side of RIGHT JOIN
        assert_eq!(
            query_rows(
                s,
                "SELECT d1.a, d.x FROM d1 RIGHT JOIN LATERAL (SELECT 2 AS x UNION SELECT 3 AS x) d ON d1.a = d.x ORDER BY d.x;"
            ),
            vec![
                vec![Value::Int(2), Value::BigInt(2)],
                vec![Value::Null, Value::BigInt(3)],
            ],
            "uncorrelated RIGHT JOIN LATERAL backend={backend}"
        );
        // Allowed: referencing earlier comma-separated table (d1) before RIGHT JOIN operand (d2)
        assert_eq!(
            query_rows(
                s,
                "SELECT d1.a, d2.b, lat.x FROM d1, d2 RIGHT JOIN LATERAL (SELECT d1.a * 10 AS x) lat ON d2.b = lat.x ORDER BY d1.a;"
            ),
            vec![
                vec![Value::Int(1), Value::Int(10), Value::BigInt(10)],
                vec![Value::Int(2), Value::Int(20), Value::BigInt(20)],
            ],
            "comma-prefixed RIGHT JOIN LATERAL backend={backend}"
        );
        // Allowed: LATERAL on the LEFT side of a subsequent RIGHT JOIN
        assert_eq!(
            query_rows(
                s,
                "SELECT d1.a, lat.x, d2.b FROM d1 JOIN LATERAL (SELECT d1.a * 10 AS x) lat ON 1 = 1 RIGHT JOIN d2 ON lat.x = d2.b ORDER BY d2.b;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(10), Value::Int(10)],
                vec![Value::Int(2), Value::BigInt(20), Value::Int(20)],
            ],
            "LATERAL left of RIGHT JOIN backend={backend}"
        );
    });
}

// ============================================================================
// 4. RANGE Window Frames (Numeric & INTERVAL)
// ============================================================================

#[test]
fn s1_range_window_frames_numeric_desc_nulls_overflow_and_temporal() {
    run_on_all_backends("range_windows", |s, backend| {
        s.execute_one("CREATE TABLE w (id INT PRIMARY KEY, v INT, d DECIMAL(10,2));")
            .unwrap();
        s.execute_one(
            "INSERT INTO w VALUES \
             (1, 10, 10.00), (2, 12, 12.50), (3, 15, 15.00), (4, 15, 15.00), \
             (5, NULL, NULL), (6, NULL, NULL);",
        )
        .unwrap();

        // ASC numeric RANGE + NULL peer-group rule
        assert_eq!(
            query_rows(
                s,
                "SELECT id, COUNT(*) OVER (ORDER BY v RANGE BETWEEN 2 PRECEDING AND 3 FOLLOWING) FROM w ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(2)], // 10: [8, 13] -> {10, 12}
                vec![Value::Int(2), Value::BigInt(4)], // 12: [10, 15] -> {10, 12, 15, 15}
                vec![Value::Int(3), Value::BigInt(2)], // 15: [13, 18] -> {15, 15}
                vec![Value::Int(4), Value::BigInt(2)], // 15: [13, 18] -> {15, 15}
                vec![Value::Int(5), Value::BigInt(2)], // NULL matches NULL peer group only
                vec![Value::Int(6), Value::BigInt(2)],
            ],
            "ASC RANGE numeric + NULLs backend={backend}"
        );

        // DESC numeric RANGE (Preceding = k + d, Following = k - d)
        assert_eq!(
            query_rows(
                s,
                "SELECT id, COUNT(*) OVER (ORDER BY v DESC RANGE BETWEEN 3 PRECEDING AND 2 FOLLOWING) FROM w ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(2)], // 10: [13..8] -> {12, 10}
                vec![Value::Int(2), Value::BigInt(4)], // 12: [15..10] -> {15, 15, 12, 10}
                vec![Value::Int(3), Value::BigInt(2)], // 15: [18..13] -> {15, 15}
                vec![Value::Int(4), Value::BigInt(2)], // 15: [18..13] -> {15, 15}
                vec![Value::Int(5), Value::BigInt(2)],
                vec![Value::Int(6), Value::BigInt(2)],
            ],
            "DESC RANGE numeric backend={backend}"
        );

        // UNBOUNDED PRECEDING (ASC) includes NULLs; UNBOUNDED FOLLOWING (DESC) includes NULLs
        assert_eq!(
            query_rows(
                s,
                "SELECT id, c FROM (SELECT id, COUNT(*) OVER (ORDER BY v RANGE BETWEEN UNBOUNDED PRECEDING AND 10 FOLLOWING) AS c FROM w) d WHERE id = 5;"
            ),
            vec![vec![Value::Int(5), Value::BigInt(2)]],
            "UNBOUNDED PRECEDING NULL row backend={backend}"
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT id, c FROM (SELECT id, COUNT(*) OVER (ORDER BY v RANGE BETWEEN UNBOUNDED PRECEDING AND 1 FOLLOWING) AS c FROM w) d WHERE id = 1;"
            ),
            vec![vec![Value::Int(1), Value::BigInt(3)]], // NULLs (2) + 10 (1)
            "UNBOUNDED PRECEDING includes NULLs backend={backend}"
        );

        // Decimal RANGE + prepared parameter offset
        let ps_sql = "SELECT id, COUNT(*) OVER (ORDER BY d RANGE BETWEEN ? PRECEDING AND CURRENT ROW) FROM w WHERE d IS NOT NULL ORDER BY id;";
        let (nparams, _) = s.prepare_statement(ps_sql).unwrap();
        assert_eq!(nparams, 1, "backend={backend}");
        let p_rows = match s.execute_with_params(ps_sql, &[Value::float(2.5)]).unwrap() {
            QueryOutput::Rows { rows, .. } => rows,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(
            p_rows,
            vec![
                vec![Value::Int(1), Value::BigInt(1)],
                vec![Value::Int(2), Value::BigInt(2)],
                vec![Value::Int(3), Value::BigInt(3)],
                vec![Value::Int(4), Value::BigInt(3)],
            ],
            "prepared DECIMAL RANGE backend={backend}"
        );

        // Overflow clamping to +/-inf (must NOT become NULL or error!)
        s.execute_one("CREATE TABLE big_w (k BIGINT);").unwrap();
        s.execute_one("INSERT INTO big_w VALUES (9223372036854775807), (-9223372036854775808);")
            .unwrap();
        assert_eq!(
            query_rows(
                s,
                "SELECT k, COUNT(*) OVER (ORDER BY k RANGE BETWEEN 10 PRECEDING AND 10 FOLLOWING) FROM big_w ORDER BY k;"
            ),
            vec![
                vec![Value::BigInt(i64::MIN), Value::BigInt(1)],
                vec![Value::BigInt(i64::MAX), Value::BigInt(1)],
            ],
            "overflow clamping backend={backend}"
        );

        // Temporal DATE + INTERVAL (including DAY and time-unit promotion to DATETIME microseconds)
        s.execute_one("CREATE TABLE ev (id INT PRIMARY KEY, dt DATE, tm TIME);")
            .unwrap();
        s.execute_one(
            "INSERT INTO ev VALUES \
             (1, '2026-01-01', '01:00:00'), \
             (2, '2026-01-02', '01:30:00'), \
             (3, '2026-01-05', '03:00:00');",
        )
        .unwrap();
        assert_eq!(
            query_rows(
                s,
                "SELECT id, COUNT(*) OVER (ORDER BY dt RANGE BETWEEN INTERVAL 1 DAY PRECEDING AND CURRENT ROW) FROM ev ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(1)],
                vec![Value::Int(2), Value::BigInt(2)],
                vec![Value::Int(3), Value::BigInt(1)],
            ],
            "DATE + INTERVAL DAY backend={backend}"
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT id, COUNT(*) OVER (ORDER BY dt RANGE BETWEEN INTERVAL 24 HOUR PRECEDING AND CURRENT ROW) FROM ev ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(1)],
                vec![Value::Int(2), Value::BigInt(2)],
                vec![Value::Int(3), Value::BigInt(1)],
            ],
            "DATE + INTERVAL HOUR promotion backend={backend}"
        );
        // TIME + INTERVAL
        assert_eq!(
            query_rows(
                s,
                "SELECT id, COUNT(*) OVER (ORDER BY tm RANGE BETWEEN INTERVAL 45 MINUTE PRECEDING AND CURRENT ROW) FROM ev ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(1)],
                vec![Value::Int(2), Value::BigInt(2)],
                vec![Value::Int(3), Value::BigInt(1)],
            ],
            "TIME + INTERVAL backend={backend}"
        );

        // SlidingWindowAgg guard on non-monotonic / empty RANGE frames (MIN/MAX/SUM/AVG)
        assert_eq!(
            query_rows(
                s,
                "SELECT id, MIN(v) OVER (ORDER BY v RANGE BETWEEN 2 PRECEDING AND 1 PRECEDING), SUM(v) OVER (ORDER BY v RANGE BETWEEN 2 PRECEDING AND 1 PRECEDING) FROM w WHERE id <= 4 ORDER BY id;"
            ),
            vec![
                vec![Value::Int(1), Value::Null, Value::Null],
                vec![Value::Int(2), Value::Int(10), Value::BigInt(10)],
                vec![Value::Int(3), Value::Null, Value::Null],
                vec![Value::Int(4), Value::Null, Value::Null],
            ],
            "empty/non-monotonic RANGE SWAG backend={backend}"
        );

        // Error codes 3586, 3587, 3588, 3589
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY id ROWS BETWEEN INTERVAL 1 DAY PRECEDING AND CURRENT ROW) FROM ev;",
            3586,
            backend,
        );
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY id RANGE BETWEEN -1 PRECEDING AND CURRENT ROW) FROM ev;",
            3586,
            backend,
        );
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY id RANGE BETWEEN NULL PRECEDING AND CURRENT ROW) FROM ev;",
            3586,
            backend,
        );
        s.execute_one("CREATE TABLE str_w (s VARCHAR(16));")
            .unwrap();
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY s RANGE BETWEEN 1 PRECEDING AND CURRENT ROW) FROM str_w;",
            3587,
            backend,
        );
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY id RANGE BETWEEN INTERVAL 1 DAY PRECEDING AND CURRENT ROW) FROM ev;",
            3589,
            backend,
        );
        assert_err_code(
            s,
            "SELECT COUNT(*) OVER (ORDER BY dt RANGE BETWEEN 1 PRECEDING AND CURRENT ROW) FROM ev;",
            3588,
            backend,
        );
    });
}

// ============================================================================
// 5. Updatable Single-Table Views & WITH [LOCAL | CASCADED] CHECK OPTION (V10)
// ============================================================================

#[test]
fn s1_updatable_views_check_option_nested_dml_errors_and_prepared() {
    run_on_all_backends("updatable_views", |s, backend| {
        s.execute_one(
            "CREATE TABLE items (id INT PRIMARY KEY, val INT, req INT NOT NULL, note VARCHAR(32) DEFAULT 'ok');",
        )
        .unwrap();
        s.execute_one("INSERT INTO items VALUES (1, 15, 1, 'a'), (2, 25, 1, 'b'), (3, 5, 1, 'c');")
            .unwrap();

        // Base view (NONE), LOCAL on NONE, CASCADED on NONE, and bare WITH CHECK OPTION (= CASCADED)
        s.execute_one("CREATE VIEW v_base AS SELECT id, val, req, note FROM items WHERE val > 10;")
            .unwrap();
        s.execute_one(
            "CREATE VIEW v_local AS SELECT id, val, req, note FROM v_base WHERE val < 20 WITH LOCAL CHECK OPTION;",
        )
        .unwrap();
        s.execute_one(
            "CREATE VIEW v_casc AS SELECT id, val, req, note FROM v_base WHERE val < 20 WITH CASCADED CHECK OPTION;",
        )
        .unwrap();
        s.execute_one(
            "CREATE VIEW v_default_chk AS SELECT id, val, req, note FROM v_base WHERE val < 20 WITH CHECK OPTION;",
        )
        .unwrap();

        // INFORMATION_SCHEMA.VIEWS reports real CHECK_OPTION and IS_UPDATABLE
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_NAME, CHECK_OPTION, IS_UPDATABLE FROM INFORMATION_SCHEMA.VIEWS ORDER BY TABLE_NAME;"
            ),
            vec![
                vec![
                    Value::Text("v_base".into()),
                    Value::Text("NONE".into()),
                    Value::Text("YES".into())
                ],
                vec![
                    Value::Text("v_casc".into()),
                    Value::Text("CASCADED".into()),
                    Value::Text("YES".into())
                ],
                vec![
                    Value::Text("v_default_chk".into()),
                    Value::Text("CASCADED".into()),
                    Value::Text("YES".into())
                ],
                vec![
                    Value::Text("v_local".into()),
                    Value::Text("LOCAL".into()),
                    Value::Text("YES".into())
                ],
            ],
            "IS.VIEWS metadata backend={backend}"
        );

        // LOCAL on NONE: allows val = 5 (< 20 passes v_local, ignores v_base's val > 10!)
        s.execute_one("INSERT INTO v_local VALUES (10, 5, 1, 'local_ok');")
            .unwrap();
        // LOCAL rejects val = 25 (fails v_local's val < 20) -> 1369
        assert_err_code(
            s,
            "INSERT INTO v_local VALUES (11, 25, 1, 'local_fail');",
            1369,
            backend,
        );
        // NULL fails CHECK OPTION -> 1369
        assert_err_code(
            s,
            "INSERT INTO v_local VALUES (12, NULL, 1, 'null_fail');",
            1369,
            backend,
        );

        // CASCADED (and bare WITH CHECK OPTION) rejects val = 5 (fails v_base's val > 10!) -> 1369
        assert_err_code(
            s,
            "INSERT INTO v_casc VALUES (13, 5, 1, 'casc_fail');",
            1369,
            backend,
        );
        assert_err_code(
            s,
            "INSERT INTO v_default_chk VALUES (14, 5, 1, 'def_fail');",
            1369,
            backend,
        );
        s.execute_one("INSERT INTO v_casc VALUES (15, 18, 1, 'casc_ok');")
            .unwrap();

        // INSERT IGNORE converts 1369 into a warning and skips violating row
        s.execute_one("INSERT IGNORE INTO v_casc VALUES (16, 5, 1, 'skip'), (17, 16, 1, 'keep');")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT id FROM items WHERE id IN (16, 17);"),
            vec![vec![Value::Int(17)]],
            "INSERT IGNORE view check backend={backend}"
        );

        // REPLACE & ON DUPLICATE KEY UPDATE enforce CHECK OPTION
        assert_err_code(
            s,
            "REPLACE INTO v_casc VALUES (15, 2, 1, 'bad_replace');",
            1369,
            backend,
        );
        assert_err_code(
            s,
            "INSERT INTO v_casc VALUES (15, 18, 1, 'x') ON DUPLICATE KEY UPDATE val = 30;",
            1369,
            backend,
        );
        // Ensure atomic rollback on failure (id=15 still has val=18)
        assert_eq!(
            query_rows(s, "SELECT val FROM items WHERE id = 15;"),
            vec![vec![Value::Int(18)]],
            "atomic rollback after 1369 backend={backend}"
        );

        // UPDATE visibility ANDs all view predicates; post-UPDATE checks CHECK OPTION
        assert_err_code(s, "UPDATE v_casc SET val = 99 WHERE id = 1;", 1369, backend);
        // id=3 has val=5 (outside v_base/v_casc visibility), so UPDATE matches 0 rows
        s.execute_one("UPDATE v_casc SET val = 19 WHERE id = 3;")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT val FROM items WHERE id = 3;"),
            vec![vec![Value::Int(5)]],
            "UPDATE visibility backend={backend}"
        );
        // DELETE never checks CHECK OPTION, respects visibility
        s.execute_one("DELETE FROM v_casc WHERE id = 3;").unwrap();
        assert_eq!(
            query_rows(s, "SELECT id FROM items WHERE id = 3;"),
            vec![vec![Value::Int(3)]],
            "DELETE visibility backend={backend}"
        );
        s.execute_one("DELETE FROM v_casc WHERE id = 15;").unwrap();
        assert_eq!(
            query_rows(s, "SELECT id FROM items WHERE id = 15;"),
            Vec::<Vec<Value>>::new(),
            "DELETE matching row backend={backend}"
        );

        // Derived/expression column -> 1348 on UPDATE, 1471 on INSERT
        s.execute_one("CREATE VIEW v_expr AS SELECT id, val + 1 AS v_plus, req FROM items;")
            .unwrap();
        assert_err_code(
            s,
            "UPDATE v_expr SET v_plus = 5 WHERE id = 1;",
            1348,
            backend,
        );
        assert_err_code(s, "INSERT INTO v_expr VALUES (99, 10, 1);", 1471, backend);
        // Updating non-derived column on v_expr works!
        s.execute_one("UPDATE v_expr SET req = 2 WHERE id = 1;")
            .unwrap();

        // Duplicate-mapped column -> 1471 on INSERT
        s.execute_one("CREATE VIEW v_dup AS SELECT id, val AS v1, val AS v2, req FROM items;")
            .unwrap();
        assert_err_code(s, "INSERT INTO v_dup VALUES (99, 1, 1, 1);", 1471, backend);

        // Hidden NOT NULL base column without default -> 1423 on INSERT
        s.execute_one("CREATE VIEW v_missing_req AS SELECT id, val FROM items;")
            .unwrap();
        assert_err_code(
            s,
            "INSERT INTO v_missing_req (id, val) VALUES (99, 12);",
            1423,
            backend,
        );

        // Non-updatable view WITH CHECK OPTION -> 1368 at CREATE VIEW
        assert_err_code(
            s,
            "CREATE VIEW v_bad_chk AS SELECT id, COUNT(*) AS c FROM items GROUP BY id WITH CHECK OPTION;",
            1368,
            backend,
        );
        assert_err_code(
            s,
            "CREATE VIEW v_bad_subq AS SELECT id, val FROM items WHERE val IN (SELECT val FROM items) WITH CHECK OPTION;",
            1368,
            backend,
        );

        // Non-updatable views return 1288 on DML
        s.execute_one("CREATE VIEW v_dist AS SELECT DISTINCT val FROM items;")
            .unwrap();
        assert_err_code(s, "DELETE FROM v_dist;", 1288, backend);

        // Prepared statement over updatable view
        let ps_ins_sql = "INSERT INTO v_casc (id, val, req) VALUES (?, ?, ?);";
        let (nparams, _) = s.prepare_statement(ps_ins_sql).unwrap();
        assert_eq!(nparams, 3, "backend={backend}");
        assert_eq!(
            s.execute_with_params(
                ps_ins_sql,
                &[Value::BigInt(20), Value::BigInt(25), Value::BigInt(1)],
            )
            .unwrap_err()
            .errno,
            1369,
            "prepared CHECK OPTION failure backend={backend}"
        );
        s.execute_with_params(
            ps_ins_sql,
            &[Value::BigInt(20), Value::BigInt(14), Value::BigInt(1)],
        )
        .unwrap();
        assert_eq!(
            query_rows(s, "SELECT val FROM items WHERE id = 20;"),
            vec![vec![Value::Int(14)]],
            "prepared view INSERT backend={backend}"
        );

        // SHOW CREATE VIEW renders WITH LOCAL/CASCADED CHECK OPTION
        let show_local = query_rows(s, "SHOW CREATE VIEW v_local;");
        assert!(
            matches!(&show_local[0][1], Value::Text(t) if t.contains("WITH LOCAL CHECK OPTION")),
            "SHOW CREATE VIEW local got {show_local:?}"
        );
        let show_casc = query_rows(s, "SHOW CREATE VIEW v_casc;");
        assert!(
            matches!(&show_casc[0][1], Value::Text(t) if t.contains("WITH CASCADED CHECK OPTION")),
            "SHOW CREATE VIEW cascaded got {show_casc:?}"
        );
    });
}

#[test]
fn s1_updatable_view_cross_db_definer_and_v10_persistence() {
    let dir = temp_dir("v10_reopen");
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE DATABASE app1;").unwrap();
        s.execute_one("CREATE DATABASE app2;").unwrap();
        s.execute_one("CREATE TABLE app1.secret_t (id INT PRIMARY KEY, v INT);")
            .unwrap();
        s.execute_one(
            "CREATE VIEW app2.v_pub AS SELECT id, v FROM app1.secret_t WHERE v > 0 WITH LOCAL CHECK OPTION;",
        )
        .unwrap();
        s.execute_one("INSERT INTO app2.v_pub VALUES (1, 10);")
            .unwrap();
        s.flush().unwrap();
    }
    // Reopen and verify Catalog V10 persisted CHECK OPTION cleanly
    {
        let mut s = Session::open(&dir).unwrap();
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT TABLE_SCHEMA, TABLE_NAME, CHECK_OPTION, IS_UPDATABLE FROM INFORMATION_SCHEMA.VIEWS WHERE TABLE_NAME = 'v_pub';"
            ),
            vec![vec![
                Value::Text("app2".into()),
                Value::Text("v_pub".into()),
                Value::Text("LOCAL".into()),
                Value::Text("YES".into()),
            ]]
        );
        assert_err_code(
            &mut s,
            "INSERT INTO app2.v_pub VALUES (2, -5);",
            1369,
            "reopen",
        );
    }
    // SQL SECURITY DEFINER: user has privileges ONLY on app2.v_pub, NOT app1.secret_t
    {
        let accts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let sc = SharedCatalog::open(&dir).unwrap();
        let mut s_root = Session::with_shared_catalog(
            SessionConfig {
                current_user: Some("root".into()),
                current_host: "localhost".into(),
                ..SessionConfig::default()
            },
            sc.clone(),
        )
        .with_account_store(accts.clone());
        s_root
            .execute_one("CREATE USER 'u'@'localhost' IDENTIFIED BY 'pass123';")
            .unwrap();
        s_root
            .execute_one("GRANT SELECT, INSERT, UPDATE, DELETE ON app2.v_pub TO 'u'@'localhost';")
            .unwrap();
        let mut s_u = Session::with_shared_catalog(
            SessionConfig {
                current_user: Some("u".into()),
                current_host: "localhost".into(),
                ..SessionConfig::default()
            },
            sc,
        )
        .with_account_store(accts);
        assert_err_code(
            &mut s_u,
            "INSERT INTO app1.secret_t VALUES (9, 9);",
            1142,
            "direct base denied",
        );
        s_u.execute_one("INSERT INTO app2.v_pub VALUES (3, 30);")
            .unwrap();
        s_u.execute_one("UPDATE app2.v_pub SET v = 35 WHERE id = 3;")
            .unwrap();
        s_u.execute_one("DELETE FROM app2.v_pub WHERE id = 3;")
            .unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}
