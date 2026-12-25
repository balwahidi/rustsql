#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{
    AccountStore, DecimalVal, LockRisk, Privilege, QueryOutput, Session, SessionConfig,
    SharedCatalog, Value, preview_alter,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rustsql_block_t_{tag}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session.execute_one(sql).unwrap() {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn query_rows_params(session: &mut Session, sql: &str, params: &[Value]) -> Vec<Vec<Value>> {
    match session.execute_with_params(sql, params).unwrap() {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn exec_affected_params(session: &mut Session, sql: &str, params: &[Value]) -> u64 {
    match session.execute_with_params(sql, params).unwrap() {
        QueryOutput::Exec { affected_rows, .. } => affected_rows,
        other => panic!("expected Exec for `{sql}`, got {other:?}"),
    }
}

fn setup_items(session: &mut Session) {
    session
        .execute_one(
            "CREATE TABLE items (id INT PRIMARY KEY, grp INT NOT NULL, name VARCHAR(32) NOT NULL)",
        )
        .unwrap();
    session
        .execute_one(
            "INSERT INTO items VALUES \
             (1, 10, 'a'), (2, 10, 'b'), (3, 20, 'c'), (4, 20, 'd'), (5, 30, 'e')",
        )
        .unwrap();
}

#[test]
fn parameterized_limit_select_union_cte_explain_and_errors() {
    let mut s = Session::new();
    setup_items(&mut s);

    // 1. Prisma 6 pattern: WHERE id = ? LIMIT ? OFFSET ?
    let (n, cols) = s
        .prepare_statement("SELECT id, name FROM items WHERE id = ? LIMIT ? OFFSET ?")
        .unwrap();
    assert_eq!(n, 3);
    assert_eq!(cols.len(), 2);
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id, name FROM items WHERE id = ? LIMIT ? OFFSET ?",
            &[Value::BigInt(2), Value::BigInt(1), Value::BigInt(0)],
        ),
        vec![vec![Value::Int(2), Value::Text("b".to_owned())]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id, name FROM items WHERE id = ? LIMIT ? OFFSET ?",
            &[Value::BigInt(2), Value::BigInt(1), Value::BigInt(1)],
        ),
        Vec::<Vec<Value>>::new()
    );

    // 2. All valid parameter value types for LIMIT ? (including exact non-negative integral DOUBLE,
    //    matching Node `mysql2` / Prisma JS number wire encoding).
    for val in [
        Value::TinyInt(2),
        Value::Int(2),
        Value::BigInt(2),
        Value::Float(2.0),
        Value::Decimal(DecimalVal::from_i128(2)),
        Value::Text(" 2 ".to_owned()),
    ] {
        assert_eq!(
            query_rows_params(&mut s, "SELECT id FROM items ORDER BY id LIMIT ?", &[val]),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]]
        );
    }
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ?",
            &[Value::BigInt(0)],
        ),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ?",
            &[Value::Float(0.0)],
        ),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ? OFFSET ?",
            &[Value::Float(2.0), Value::Float(1.0)],
        ),
        vec![vec![Value::Int(2)], vec![Value::Int(3)]]
    );

    // 3. LIMIT ? OFFSET ? (count, offset) vs LIMIT ?, ? (offset, count)
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ? OFFSET ?",
            &[Value::BigInt(2), Value::BigInt(3)],
        ),
        vec![vec![Value::Int(4)], vec![Value::Int(5)]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ?, ?",
            &[Value::BigInt(1), Value::BigInt(3)],
        ),
        vec![
            vec![Value::Int(2)],
            vec![Value::Int(3)],
            vec![Value::Int(4)]
        ]
    );

    // 4. Mixed literals and placeholders.
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ? OFFSET 2",
            &[Value::Int(2)],
        ),
        vec![vec![Value::Int(3)], vec![Value::Int(4)]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT 2 OFFSET ?",
            &[Value::Int(3)],
        ),
        vec![vec![Value::Int(4)], vec![Value::Int(5)]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT ?, 2",
            &[Value::Int(2)],
        ),
        vec![vec![Value::Int(3)], vec![Value::Int(4)]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT id FROM items ORDER BY id LIMIT 3, ?",
            &[Value::Int(2)],
        ),
        vec![vec![Value::Int(4)], vec![Value::Int(5)]]
    );

    // 5. UNION branches + outer UNION LIMIT ? OFFSET ?.
    let union_sql = "(SELECT id FROM items WHERE grp = 10 ORDER BY id LIMIT ?) \
                     UNION ALL \
                     (SELECT id FROM items WHERE grp = 20 ORDER BY id LIMIT ?) \
                     ORDER BY id LIMIT ? OFFSET ?";
    let (un, _) = s.prepare_statement(union_sql).unwrap();
    assert_eq!(un, 4);
    assert_eq!(
        query_rows_params(
            &mut s,
            union_sql,
            &[
                Value::BigInt(2),
                Value::BigInt(2),
                Value::BigInt(2),
                Value::BigInt(1),
            ],
        ),
        vec![vec![Value::Int(2)], vec![Value::Int(3)]]
    );

    // 6. Non-recursive and recursive CTE + derived table + EXISTS subquery with LIMIT ?.
    let cte_sql = "WITH top_items AS (SELECT id FROM items ORDER BY id LIMIT ?) \
                   SELECT id FROM top_items ORDER BY id DESC LIMIT ?";
    assert_eq!(
        query_rows_params(&mut s, cte_sql, &[Value::Int(4), Value::Int(2)]),
        vec![vec![Value::Int(4)], vec![Value::Int(3)]]
    );

    let rec_sql = "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 10 LIMIT ?) \
                   SELECT n FROM seq";
    assert_eq!(
        query_rows_params(&mut s, rec_sql, &[Value::Int(4)]),
        vec![
            vec![Value::BigInt(1)],
            vec![Value::BigInt(2)],
            vec![Value::BigInt(3)],
            vec![Value::BigInt(4)],
        ]
    );

    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT sub.id FROM (SELECT id FROM items ORDER BY id DESC LIMIT ?) sub ORDER BY sub.id",
            &[Value::Int(2)],
        ),
        vec![vec![Value::Int(4)], vec![Value::Int(5)]]
    );
    assert_eq!(
        query_rows_params(
            &mut s,
            "SELECT EXISTS (SELECT 1 FROM items LIMIT ? OFFSET ?)",
            &[Value::Int(1), Value::Int(5)],
        ),
        vec![vec![Value::BigInt(0)]]
    );

    // 7. EXPLAIN / EXPLAIN FORMAT=TREE / EXPLAIN ANALYZE with LIMIT ? OFFSET ?.
    for explain_sql in [
        "EXPLAIN SELECT id FROM items ORDER BY id LIMIT ? OFFSET ?",
        "EXPLAIN FORMAT=TREE SELECT id FROM items ORDER BY id LIMIT ? OFFSET ?",
        "EXPLAIN ANALYZE SELECT id FROM items ORDER BY id LIMIT ? OFFSET ?",
    ] {
        let (pn, _) = s.prepare_statement(explain_sql).unwrap();
        assert_eq!(pn, 2);
        let rows = query_rows_params(&mut s, explain_sql, &[Value::Int(2), Value::Int(1)]);
        assert!(!rows.is_empty());
        if explain_sql.contains("TREE") || explain_sql.contains("ANALYZE") {
            let text = rows[0][0].as_str().unwrap();
            assert!(
                text.contains("Limit/Offset: 2/1 row(s)"),
                "expected Limit/Offset: 2/1 in explain output:\n{text}"
            );
        }
    }

    // 8. Unbound `?` in COM_QUERY (no params) fails 1210 / HY000.
    for unbound_sql in [
        "SELECT id FROM items LIMIT ?",
        "SELECT id FROM items LIMIT 1 OFFSET ?",
        "EXPLAIN SELECT id FROM items LIMIT ?",
        "EXPLAIN FORMAT=TREE SELECT id FROM items LIMIT ?",
        "UPDATE items SET grp = 99 LIMIT ?",
        "DELETE FROM items LIMIT ?",
    ] {
        let err = s.execute_one(unbound_sql).unwrap_err();
        assert_eq!(
            err.errno, 1210,
            "expected 1210 for `{unbound_sql}`, got {err:?}"
        );
        assert_eq!(err.sqlstate, "HY000");
    }

    // 9. Missing parameter in execute_with_params fails 1210 / HY000.
    let err = s
        .execute_with_params("SELECT id FROM items LIMIT ?, ?", &[Value::Int(1)])
        .unwrap_err();
    assert_eq!(err.errno, 1210);
    assert_eq!(err.sqlstate, "HY000");

    // 10. Invalid LIMIT parameter values all fail 1210 / HY000.
    let invalid_values = [
        Value::Float(1.5),
        Value::Float(-1.0),
        Value::Float(f64::NAN),
        Value::Float(f64::INFINITY),
        Value::Float(f64::NEG_INFINITY),
        Value::Float(1e20),
        Value::Decimal(DecimalVal::new(15, 1)),
        Value::Decimal(DecimalVal::from_i128(-1)),
        Value::Text(String::new()),
        Value::Text("abc".to_owned()),
        Value::Text("-1".to_owned()),
        Value::Text("1.5".to_owned()),
        Value::Text("999999999999999999999999999999999999".to_owned()),
        Value::Bytes(vec![1, 2].into_boxed_slice()),
    ];
    for bad in invalid_values {
        let err = s
            .execute_with_params("SELECT id FROM items LIMIT ?", std::slice::from_ref(&bad))
            .unwrap_err();
        assert_eq!(err.errno, 1210, "expected 1210 for {bad:?}, got {err:?}");
        assert_eq!(err.sqlstate, "HY000");
        assert!(
            err.message
                .contains("Incorrect arguments to mysqld_stmt_execute"),
            "unexpected message for {bad:?}: {}",
            err.message
        );
    }

    // As in MySQL 8.4, NULL is 0 and a negative integer is out of range.
    let mut limited = |value| s.execute_with_params("SELECT id FROM items LIMIT ?", &[value]);
    for negative in [Value::TinyInt(-1), Value::Int(-1), Value::BigInt(-5)] {
        assert_eq!(limited(negative).unwrap_err().errno, 1690);
    }
    let QueryOutput::Rows { rows, .. } = limited(Value::Null).unwrap() else {
        panic!("a SELECT returns rows");
    };
    assert_eq!(rows, Vec::<Vec<Value>>::new());

    // 11. Views cannot contain LIMIT ?.
    let err = s
        .execute_one("CREATE VIEW v_bad AS SELECT id FROM items LIMIT ?")
        .unwrap_err();
    assert_eq!(err.errno, 1351);
}

#[test]
fn parameterized_limit_dml_and_locking_reads_across_backends() {
    // 1. Owned in-memory.
    {
        let mut s = Session::new();
        setup_items(&mut s);

        let (n, _) = s
            .prepare_statement("UPDATE items SET grp = ? ORDER BY id LIMIT ?")
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            exec_affected_params(
                &mut s,
                "UPDATE items SET grp = ? ORDER BY id LIMIT ?",
                &[Value::Int(77), Value::Int(0)],
            ),
            0
        );
        assert_eq!(
            exec_affected_params(
                &mut s,
                "UPDATE items SET grp = ? ORDER BY id LIMIT ?",
                &[Value::Int(77), Value::Int(2)],
            ),
            2
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, grp FROM items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(77)],
                vec![Value::Int(2), Value::Int(77)],
                vec![Value::Int(3), Value::Int(20)],
                vec![Value::Int(4), Value::Int(20)],
                vec![Value::Int(5), Value::Int(30)],
            ]
        );

        let (dn, _) = s
            .prepare_statement("DELETE FROM items ORDER BY id DESC LIMIT ?")
            .unwrap();
        assert_eq!(dn, 1);
        assert_eq!(
            exec_affected_params(
                &mut s,
                "DELETE FROM items ORDER BY id DESC LIMIT ?",
                &[Value::Int(0)],
            ),
            0
        );
        assert_eq!(
            exec_affected_params(
                &mut s,
                "DELETE FROM items ORDER BY id DESC LIMIT ?",
                &[Value::Int(2)],
            ),
            2
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM items ORDER BY id"),
            vec![
                vec![Value::Int(1)],
                vec![Value::Int(2)],
                vec![Value::Int(3)]
            ]
        );

        let err = s
            .execute_with_params(
                "DELETE FROM items ORDER BY id LIMIT ?",
                &[Value::BigInt(-1)],
            )
            .unwrap_err();
        assert_eq!(err.errno, 1690);
    }

    // 2. Owned persistent with reopen + integrity verification.
    {
        let dir = temp_dir("param_limit_persistent");
        {
            let mut s = Session::open(&dir).unwrap();
            setup_items(&mut s);
            assert_eq!(
                exec_affected_params(
                    &mut s,
                    "UPDATE items SET grp = ? ORDER BY id LIMIT ?",
                    &[Value::Int(88), Value::Int(3)],
                ),
                3
            );
            assert_eq!(
                exec_affected_params(
                    &mut s,
                    "DELETE FROM items ORDER BY id DESC LIMIT ?",
                    &[Value::Int(1)],
                ),
                1
            );
            s.flush().unwrap();
        }
        let mut s = Session::open(&dir).unwrap();
        assert_eq!(
            query_rows(&mut s, "SELECT id, grp FROM items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(88)],
                vec![Value::Int(2), Value::Int(88)],
                vec![Value::Int(3), Value::Int(88)],
                vec![Value::Int(4), Value::Int(20)],
            ]
        );
        s.with_catalog_mut(|c| c.verify_integrity()).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. Shared concurrent persistent (UPDATE/DELETE LIMIT ? + SELECT ... FOR UPDATE LIMIT ? OFFSET ?).
    {
        let dir = temp_dir("param_limit_shared");
        let sc = SharedCatalog::open(&dir).unwrap();
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        setup_items(&mut s);

        s.execute_one("BEGIN").unwrap();
        assert_eq!(
            query_rows_params(
                &mut s,
                "SELECT id FROM items ORDER BY id LIMIT ? OFFSET ? FOR UPDATE",
                &[Value::Int(2), Value::Int(1)],
            ),
            vec![vec![Value::Int(2)], vec![Value::Int(3)]]
        );
        assert_eq!(
            query_rows_params(
                &mut s,
                "SELECT id FROM items ORDER BY id LIMIT ? OFFSET ? FOR UPDATE",
                &[Value::Int(0), Value::Int(0)],
            ),
            Vec::<Vec<Value>>::new()
        );
        // Multi-table locking read with LIMIT ? OFFSET ?.
        assert_eq!(
            query_rows_params(
                &mut s,
                "SELECT a.id FROM items a JOIN items b ON a.id = b.id ORDER BY a.id LIMIT ? OFFSET ? FOR SHARE",
                &[Value::Int(2), Value::Int(2)],
            ),
            vec![vec![Value::Int(3)], vec![Value::Int(4)]]
        );
        assert_eq!(
            exec_affected_params(
                &mut s,
                "UPDATE items SET grp = ? ORDER BY id LIMIT ?",
                &[Value::Int(55), Value::Int(2)],
            ),
            2
        );
        assert_eq!(
            exec_affected_params(
                &mut s,
                "DELETE FROM items ORDER BY id DESC LIMIT ?",
                &[Value::Int(1)],
            ),
            1
        );
        s.execute_one("COMMIT").unwrap();

        assert_eq!(
            query_rows(&mut s, "SELECT id, grp FROM items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(55)],
                vec![Value::Int(2), Value::Int(55)],
                vec![Value::Int(3), Value::Int(20)],
                vec![Value::Int(4), Value::Int(20)],
            ]
        );
        drop(s);
        drop(sc);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn multi_action_alter_table_prisma_dependent_renames_and_atomicity() {
    // 1. Prisma 6 multi-action MODIFY + dependent actions + RENAME TO + cross-DB RENAME TO + DISABLE/ENABLE KEYS
    // on both In-Memory and Persistent (with reopen & integrity check).
    let run_success_suite = |s: &mut Session| {
        s.execute_one(
            "CREATE TABLE User ( \
                id INT PRIMARY KEY AUTO_INCREMENT, \
                name VARCHAR(64) NOT NULL, \
                active BOOLEAN NOT NULL DEFAULT false, \
                createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP \
             )",
        )
        .unwrap();
        s.execute_one("INSERT INTO User (id, name) VALUES (1, 'alice'), (2, 'bob')")
            .unwrap();

        // Exact Prisma 6 DDL: two MODIFY COLUMN clauses in one ALTER TABLE.
        s.execute_one(
            "ALTER TABLE User \
                MODIFY COLUMN active BOOLEAN NOT NULL DEFAULT true, \
                MODIFY COLUMN createdAt DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
        )
        .unwrap();
        s.execute_one("INSERT INTO User (id, name) VALUES (3, 'carol')")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT id, active FROM User ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::TinyInt(0)],
                vec![Value::Int(2), Value::TinyInt(0)],
                vec![Value::Int(3), Value::TinyInt(1)],
            ]
        );

        // MySQL 8.4: the actions of one statement name the columns as they were before it.
        assert_eq!(
            s.execute_one("ALTER TABLE User ADD COLUMN score INT, RENAME COLUMN score TO points")
                .unwrap_err()
                .errno,
            1054
        );
        // Chained dependent actions: ADD COLUMN -> ADD INDEX -> ADD CHECK, then RENAME and MODIFY.
        s.execute_one(
            "ALTER TABLE User \
                ADD COLUMN score INT NOT NULL DEFAULT 10, \
                ADD INDEX idx_score (score), \
                ADD CONSTRAINT chk_score CHECK (score >= 0)",
        )
        .unwrap();
        // MySQL 8.4: a column that a CHECK constraint reads is renamed only without it.
        assert_eq!(
            s.execute_one("ALTER TABLE User RENAME COLUMN score TO points")
                .unwrap_err()
                .errno,
            3959
        );
        s.execute_one(
            "ALTER TABLE User DROP CHECK chk_score, RENAME COLUMN score TO points, \
             ADD CONSTRAINT chk_score CHECK (points >= 0)",
        )
        .unwrap();
        s.execute_one("ALTER TABLE User MODIFY COLUMN points BIGINT NOT NULL DEFAULT 25")
            .unwrap();
        s.execute_one("INSERT INTO User (id, name) VALUES (4, 'dave')")
            .unwrap();
        assert_eq!(
            query_rows(s, "SELECT id, points FROM User ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::BigInt(10)],
                vec![Value::Int(2), Value::BigInt(10)],
                vec![Value::Int(3), Value::BigInt(10)],
                vec![Value::Int(4), Value::BigInt(25)],
            ]
        );
        assert_eq!(
            s.execute_one("INSERT INTO User (id, name, points) VALUES (5, 'bad', -1)")
                .unwrap_err()
                .errno,
            3819
        );

        // RENAME TO followed by ADD COLUMN on the renamed table!
        s.execute_one(
            "ALTER TABLE User RENAME TO Members, ADD COLUMN tag VARCHAR(16) NOT NULL DEFAULT 'ok'",
        )
        .unwrap();
        assert_eq!(s.execute_one("SELECT * FROM User").unwrap_err().errno, 1146);
        assert_eq!(
            query_rows(s, "SELECT id, tag FROM Members WHERE id = 1"),
            vec![vec![Value::Int(1), Value::Text("ok".to_owned())]]
        );

        // Cross-DB RENAME TO followed by ADD COLUMN in the destination database!
        s.execute_one("CREATE DATABASE archive_db").unwrap();
        s.execute_one(
            "ALTER TABLE Members RENAME TO archive_db.OldMembers, ADD COLUMN archived TINYINT NOT NULL DEFAULT 1",
        )
        .unwrap();
        assert_eq!(
            query_rows(
                s,
                "SELECT id, archived FROM archive_db.OldMembers WHERE id = 1"
            ),
            vec![vec![Value::Int(1), Value::TinyInt(1)]]
        );

        // Mixed DISABLE KEYS + ADD COLUMN + ENABLE KEYS produces Note 1031 AND adds the column.
        s.execute_one(
            "ALTER TABLE archive_db.OldMembers DISABLE KEYS, ADD COLUMN note VARCHAR(16) DEFAULT 'hi', ENABLE KEYS",
        )
        .unwrap();
        assert!(
            s.last_warnings().iter().any(|w| w.code == 1031),
            "expected Note 1031 for DISABLE/ENABLE KEYS, got {:?}",
            s.last_warnings()
        );
        assert_eq!(
            query_rows(s, "SELECT note FROM archive_db.OldMembers WHERE id = 1"),
            vec![vec![Value::Text("hi".to_owned())]]
        );
    };

    let mut mem = Session::new();
    run_success_suite(&mut mem);

    let dir = temp_dir("multi_alter_success");
    {
        let mut p = Session::open(&dir).unwrap();
        run_success_suite(&mut p);
        p.flush().unwrap();
        p.with_catalog_mut(|c| c.verify_integrity()).unwrap();
    }
    {
        let mut reopened = Session::open(&dir).unwrap();
        assert_eq!(
            query_rows(
                &mut reopened,
                "SELECT id, points, tag, archived, note FROM archive_db.OldMembers ORDER BY id"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::BigInt(10),
                    Value::Text("ok".to_owned()),
                    Value::TinyInt(1),
                    Value::Text("hi".to_owned()),
                ],
                vec![
                    Value::Int(2),
                    Value::BigInt(10),
                    Value::Text("ok".to_owned()),
                    Value::TinyInt(1),
                    Value::Text("hi".to_owned()),
                ],
                vec![
                    Value::Int(3),
                    Value::BigInt(10),
                    Value::Text("ok".to_owned()),
                    Value::TinyInt(1),
                    Value::Text("hi".to_owned()),
                ],
                vec![
                    Value::Int(4),
                    Value::BigInt(25),
                    Value::Text("ok".to_owned()),
                    Value::TinyInt(1),
                    Value::Text("hi".to_owned()),
                ],
            ]
        );
        reopened.with_catalog_mut(|c| c.verify_integrity()).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);

    // 2. Atomicity on mid-statement failure across ALL 4 backends:
    // Owned In-Memory, Owned Persistent, Shared In-Memory, Shared Persistent!
    let verify_atomicity = |s: &mut Session| {
        s.execute_one("CREATE TABLE parent (id INT PRIMARY KEY)")
            .unwrap();
        s.execute_one("INSERT INTO parent VALUES (1)").unwrap();
        s.execute_one(
            "CREATE TABLE t (id INT PRIMARY KEY, pid INT, label VARCHAR(32) DEFAULT NULL)",
        )
        .unwrap();
        s.execute_one("INSERT INTO t VALUES (1, 999, NULL)")
            .unwrap();

        // Case A: Action 1 ADD COLUMN succeeds, Action 2 DROP unknown column fails.
        assert!(
            s.execute_one("ALTER TABLE t ADD COLUMN extra INT DEFAULT 5, DROP COLUMN no_such_col")
                .is_err()
        );
        // Case B: Action 1 RENAME TO t_moved succeeds, Action 2 MODIFY label NOT NULL fails on NULL row.
        assert!(
            s.execute_one(
                "ALTER TABLE t RENAME TO t_moved, MODIFY COLUMN label VARCHAR(32) NOT NULL"
            )
            .is_err()
        );
        // Case C: Action 1 MODIFY pid BIGINT succeeds, Action 2 ADD FOREIGN KEY fails on orphan pid=999.
        assert!(
            s.execute_one(
                "ALTER TABLE t MODIFY COLUMN pid BIGINT, ADD CONSTRAINT fk_p FOREIGN KEY (pid) REFERENCES parent(id)"
            )
            .is_err()
        );

        // Verify ZERO partial mutation: `t_moved` does not exist, `t` has exact original columns & rows!
        assert_eq!(
            s.execute_one("SELECT * FROM t_moved").unwrap_err().errno,
            1146
        );
        let cols: Vec<String> = query_rows(s, "SHOW COLUMNS FROM t")
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(cols, vec!["id", "pid", "label"]);
        let pid_type = query_rows(s, "SHOW COLUMNS FROM t")[1][1]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(pid_type, "int");
        assert_eq!(
            query_rows(s, "SELECT id, pid, label FROM t"),
            vec![vec![Value::Int(1), Value::Int(999), Value::Null]]
        );
    };

    // 2a. Owned in-memory.
    let mut owned_mem = Session::new();
    verify_atomicity(&mut owned_mem);

    // 2b. Owned persistent.
    let dir_op = temp_dir("multi_alter_atomic_owned_p");
    {
        let mut owned_p = Session::open(&dir_op).unwrap();
        verify_atomicity(&mut owned_p);
        owned_p.with_catalog_mut(|c| c.verify_integrity()).unwrap();
    }
    let _ = fs::remove_dir_all(&dir_op);

    // 2c. Shared in-memory.
    let sc_mem = SharedCatalog::new();
    let mut shared_mem = Session::with_shared_catalog(SessionConfig::default(), sc_mem);
    verify_atomicity(&mut shared_mem);

    // 2d. Shared persistent.
    let dir_sp = temp_dir("multi_alter_atomic_shared_p");
    {
        let sc_p = SharedCatalog::open(&dir_sp).unwrap();
        let mut shared_p = Session::with_shared_catalog(SessionConfig::default(), sc_p.clone());
        verify_atomicity(&mut shared_p);
        shared_p.with_catalog_mut(|c| c.verify_integrity()).unwrap();
    }
    let _ = fs::remove_dir_all(&dir_sp);

    // 3. Privilege checks iterate over ALL actions in multi-action ALTER TABLE.
    {
        let sc = SharedCatalog::new();
        let store = AccountStore::new_in_memory("root", "rootpw").unwrap();
        store
            .create_user("dev", Some("%"), "devpw", false, None, None)
            .unwrap();
        store
            .grant(
                "dev",
                Some("%"),
                Some("default"),
                Some("child"),
                Privilege::ALTER | Privilege::SELECT,
                None,
            )
            .unwrap();

        let mut root = Session::with_shared_catalog(
            SessionConfig {
                current_user: Some("root".to_owned()),
                database: Some("default".to_owned()),
                ..SessionConfig::default()
            },
            sc.clone(),
        )
        .with_account_store(store.clone());
        root.execute_one("CREATE TABLE parent (id INT PRIMARY KEY)")
            .unwrap();
        root.execute_one("CREATE TABLE child (id INT PRIMARY KEY, pid INT)")
            .unwrap();

        let dev_cfg = SessionConfig {
            current_user: Some("dev".to_owned()),
            database: Some("default".to_owned()),
            ..SessionConfig::default()
        };
        let mut dev =
            Session::with_shared_catalog(dev_cfg, sc.clone()).with_account_store(store.clone());

        // Action 1 (ADD COLUMN) allowed by ALTER, but Action 2 (RENAME TO) requires DROP/CREATE/INSERT -> 1142!
        let err = dev
            .execute_one("ALTER TABLE child ADD COLUMN a INT, RENAME TO child2")
            .unwrap_err();
        assert_eq!(err.errno, 1142);

        // Action 1 (ADD COLUMN) allowed by ALTER, but Action 2 (ADD FOREIGN KEY) requires REFERENCES on parent -> 1142!
        let err = dev
            .execute_one(
                "ALTER TABLE child ADD COLUMN a INT, ADD CONSTRAINT fk_p FOREIGN KEY (pid) REFERENCES parent(id)",
            )
            .unwrap_err();
        assert_eq!(err.errno, 1142);

        // Verify column `a` was NEVER added!
        let cols: Vec<String> = query_rows(&mut root, "SHOW COLUMNS FROM child")
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(cols, vec!["id", "pid"]);
    }
}

#[test]
fn preview_alter_multi_action_aggregation() {
    let mut s = Session::new();
    s.execute_one(
        "CREATE TABLE products ( \
            id INT PRIMARY KEY, \
            active BOOLEAN NOT NULL DEFAULT false, \
            price INT NOT NULL DEFAULT 0 \
         )",
    )
    .unwrap();
    s.execute_one("INSERT INTO products VALUES (1, false, 100), (2, true, 200)")
        .unwrap();

    // Safe multi-action ALTER TABLE preview.
    let single1 = s
        .with_catalog_mut(|c| {
            preview_alter(
                c,
                "ALTER TABLE products MODIFY COLUMN active BOOLEAN NOT NULL DEFAULT true",
            )
        })
        .unwrap();
    let single2 = s
        .with_catalog_mut(|c| {
            preview_alter(
                c,
                "ALTER TABLE products ADD COLUMN sku VARCHAR(16) DEFAULT 'x'",
            )
        })
        .unwrap();
    let multi = s
        .with_catalog_mut(|c| {
            preview_alter(
                c,
                "ALTER TABLE products \
                    MODIFY COLUMN active BOOLEAN NOT NULL DEFAULT true, \
                    ADD COLUMN sku VARCHAR(16) DEFAULT 'x'",
            )
        })
        .unwrap();
    assert!(multi.safe_to_execute);
    assert!(multi.requires_table_rewrite);
    assert_eq!(multi.lock_risk, LockRisk::ExclusiveTableRewrite);
    assert_eq!(
        multi.estimated_rewrite_bytes,
        single1
            .estimated_rewrite_bytes
            .saturating_add(single2.estimated_rewrite_bytes)
    );
    assert!(multi.operation.contains("MODIFY COLUMN active"));
    assert!(multi.operation.contains("ADD COLUMN sku"));

    // Mixed safe + unsafe actions -> safe_to_execute == false!
    let mixed = s
        .with_catalog_mut(|c| {
            preview_alter(
                c,
                "ALTER TABLE products \
                    DISABLE KEYS, \
                    ADD COLUMN bad_col DATETIME NOT NULL",
            )
        })
        .unwrap();
    assert!(!mixed.safe_to_execute);
    assert!(mixed.requires_table_rewrite);
    assert_eq!(mixed.lock_risk, LockRisk::ExclusiveTableRewrite);
    assert!(!mixed.warnings.is_empty());
    assert!(!mixed.precheck_errors.is_empty());

    // Metadata-only multi-action preview.
    let meta = s
        .with_catalog_mut(|c| preview_alter(c, "ALTER TABLE products DISABLE KEYS, ENABLE KEYS"))
        .unwrap();
    assert!(meta.safe_to_execute);
    assert!(!meta.requires_table_rewrite);
    assert_eq!(meta.lock_risk, LockRisk::MetadataOnly);
    assert_eq!(meta.estimated_rewrite_bytes, 0);
    assert_eq!(meta.warnings.len(), 2);
}

#[test]
fn information_schema_columns_reports_tinyint_1() {
    let mut s = Session::new();
    s.execute_one(
        "CREATE TABLE flags ( \
            id INT PRIMARY KEY, \
            active BOOLEAN NOT NULL DEFAULT true, \
            small TINYINT NOT NULL DEFAULT 0 \
         )",
    )
    .unwrap();
    s.execute_one("CREATE VIEW v_flags AS SELECT id, active FROM flags")
        .unwrap();

    let info_rows = query_rows(
        &mut s,
        "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE, COLUMN_TYPE \
         FROM INFORMATION_SCHEMA.COLUMNS \
         WHERE TABLE_NAME IN ('flags', 'v_flags') AND COLUMN_NAME IN ('active', 'small') \
         ORDER BY TABLE_NAME, COLUMN_NAME",
    );
    assert_eq!(
        info_rows,
        vec![
            vec![
                Value::Text("flags".to_owned()),
                Value::Text("active".to_owned()),
                Value::Text("tinyint".to_owned()),
                Value::Text("tinyint(1)".to_owned()),
            ],
            vec![
                Value::Text("flags".to_owned()),
                Value::Text("small".to_owned()),
                Value::Text("tinyint".to_owned()),
                Value::Text("tinyint(1)".to_owned()),
            ],
            vec![
                Value::Text("v_flags".to_owned()),
                Value::Text("active".to_owned()),
                Value::Text("tinyint".to_owned()),
                Value::Text("tinyint(1)".to_owned()),
            ],
        ]
    );

    let show_cols = query_rows(&mut s, "SHOW COLUMNS FROM flags");
    assert_eq!(show_cols[1][0], Value::Text("active".to_owned()));
    assert_eq!(show_cols[1][1], Value::Text("tinyint(1)".to_owned()));
    assert_eq!(show_cols[2][0], Value::Text("small".to_owned()));
    assert_eq!(show_cols[2][1], Value::Text("tinyint(1)".to_owned()));
}
