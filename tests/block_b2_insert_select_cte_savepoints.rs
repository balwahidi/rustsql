#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustsql::auth::AccountStore;
use rustsql::binary_proto::{COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble, read_lenenc_int,
    read_packet, write_lenenc_int, write_lenenc_str, write_packet,
};
use rustsql::types::{parse_date_str, parse_datetime_str};
use rustsql::{
    LoopbackServer, MYSQL_TYPE_LONGLONG, QueryOutput, ServerConfig, Session, SessionConfig,
    SharedCatalog, Value,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_b2_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exec_ok(session: &mut Session, sql: &str) -> (u64, u64, u64) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Exec {
            matched_rows,
            changed_rows,
            affected_rows,
        } => (matched_rows, changed_rows, affected_rows),
        QueryOutput::Rows { .. } => panic!("expected Exec output for: {sql}"),
    }
}

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for: {sql}");
    assert_eq!(rows[0].len(), 1, "expected 1 column for: {sql}");
    rows[0][0].clone()
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16) {
    let err = session
        .execute_one(sql)
        .expect_err(&format!("expected error {expected_errno} for: {sql}"));
    assert_eq!(
        err.errno, expected_errno,
        "wrong errno for `{sql}`: got {} ({})",
        err.errno, err.message
    );
}

// ============================================================================
// 1. INSERT INTO ... SELECT across InMemory, Persistent, and Concurrent MVCC
// ============================================================================

fn run_insert_select_suite(s: &mut Session) {
    exec_ok(s, "CREATE TABLE parents (pid INT PRIMARY KEY)");
    exec_ok(s, "INSERT INTO parents VALUES (1), (2), (3)");
    exec_ok(
        s,
        "CREATE TABLE src (\
            id INT PRIMARY KEY AUTO_INCREMENT, \
            pid INT NOT NULL, \
            name VARCHAR(32) NOT NULL, \
            score INT NOT NULL\
        )",
    );
    exec_ok(
        s,
        "INSERT INTO src (pid, name, score) VALUES \
            (1, 'Alice', 90), (2, 'Bob', 80), (3, 'Carol', 95)",
    );
    exec_ok(
        s,
        "CREATE TABLE dst (\
            id INT PRIMARY KEY AUTO_INCREMENT, \
            pid INT NOT NULL REFERENCES parents (pid), \
            tag VARCHAR(48) NOT NULL UNIQUE, \
            val INT NOT NULL DEFAULT 7\
        )",
    );

    // Basic column-subset INSERT ... SELECT with AUTO_INCREMENT + DEFAULT
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO dst (pid, tag) SELECT pid, name FROM src WHERE score >= 85 ORDER BY id",
    );
    assert_eq!(aff, 2);
    assert_eq!(s.last_insert_id(), 1);
    assert_eq!(
        query_rows(s, "SELECT id, pid, tag, val FROM dst ORDER BY id"),
        vec![
            vec![
                Value::Int(1),
                Value::Int(1),
                Value::Text("Alice".into()),
                Value::Int(7)
            ],
            vec![
                Value::Int(2),
                Value::Int(3),
                Value::Text("Carol".into()),
                Value::Int(7)
            ],
        ]
    );

    // Self-insert MUST materialize source snapshot first (no infinite loop!)
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO dst (pid, tag, val) \
         SELECT pid, CONCAT(tag, '_copy'), val + 10 FROM dst ORDER BY id",
    );
    assert_eq!(aff, 2);
    assert_eq!(
        query_rows(s, "SELECT id, pid, tag, val FROM dst ORDER BY id"),
        vec![
            vec![
                Value::Int(1),
                Value::Int(1),
                Value::Text("Alice".into()),
                Value::Int(7)
            ],
            vec![
                Value::Int(2),
                Value::Int(3),
                Value::Text("Carol".into()),
                Value::Int(7)
            ],
            vec![
                Value::Int(3),
                Value::Int(1),
                Value::Text("Alice_copy".into()),
                Value::Int(17)
            ],
            vec![
                Value::Int(4),
                Value::Int(3),
                Value::Text("Carol_copy".into()),
                Value::Int(17)
            ],
        ]
    );

    // INSERT ... WITH cte ... SELECT ... UNION ALL ... + ON DUPLICATE KEY UPDATE
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO dst (pid, tag, val) \
         WITH hi AS (SELECT pid, name, score FROM src WHERE score >= 90) \
         SELECT pid, name, score FROM hi \
         UNION ALL \
         SELECT 2, 'Bob', 80 \
         ON DUPLICATE KEY UPDATE val = VALUES(val)",
    );
    // 2 existing rows updated (2 each = 4) + 1 new row inserted (1) = 5
    assert_eq!(aff, 5);
    assert_eq!(
        query_rows(
            s,
            "SELECT tag, val FROM dst WHERE tag IN ('Alice', 'Bob', 'Carol') ORDER BY tag"
        ),
        vec![
            vec![Value::Text("Alice".into()), Value::Int(90)],
            vec![Value::Text("Bob".into()), Value::Int(80)],
            vec![Value::Text("Carol".into()), Value::Int(95)],
        ]
    );

    // Parenthesized query without column list
    exec_ok(s, "CREATE TABLE pair_t (a INT PRIMARY KEY, b VARCHAR(32))");
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO pair_t (SELECT id, name FROM src ORDER BY id LIMIT 2)",
    );
    assert_eq!(aff, 2);
    assert_eq!(
        query_rows(s, "SELECT a, b FROM pair_t ORDER BY a"),
        vec![
            vec![Value::Int(1), Value::Text("Alice".into())],
            vec![Value::Int(2), Value::Text("Bob".into())],
        ]
    );

    // 0-row INSERT ... SELECT must not advance AUTO_INCREMENT or LAST_INSERT_ID
    let prev_lid = s.last_insert_id();
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO dst (pid, tag) SELECT pid, name FROM src WHERE 1 = 0",
    );
    assert_eq!(aff, 0);
    assert_eq!(s.last_insert_id(), prev_lid);

    // Column count mismatch -> 1136 (even when 0 rows returned!)
    assert_err_code(s, "INSERT INTO pair_t SELECT id FROM src WHERE 1 = 0", 1136);
    assert_err_code(s, "INSERT INTO dst (pid, tag) SELECT pid FROM src", 1136);

    // Statement-level atomicity on FK violation inside explicit transaction
    exec_ok(s, "BEGIN");
    exec_ok(s, "INSERT INTO pair_t SELECT 99, 'in_tx'");
    // Uncommitted row visible to self-insert inside same transaction
    exec_ok(
        s,
        "INSERT INTO pair_t SELECT a + 1, CONCAT(b, '_2') FROM pair_t WHERE a = 99",
    );
    assert_err_code(
        s,
        "INSERT INTO dst (pid, tag, val) SELECT 1, 'good_tmp', 1 UNION ALL SELECT 999, 'bad_fk', 2",
        1452,
    );
    // 'good_tmp' must have rolled back cleanly while earlier tx rows survive
    assert!(query_rows(s, "SELECT tag FROM dst WHERE tag = 'good_tmp'").is_empty());
    exec_ok(s, "COMMIT");
    assert_eq!(
        query_rows(s, "SELECT a, b FROM pair_t WHERE a >= 99 ORDER BY a"),
        vec![
            vec![Value::Int(99), Value::Text("in_tx".into())],
            vec![Value::Int(100), Value::Text("in_tx_2".into())],
        ]
    );
}

#[test]
fn block_b2_insert_select_in_memory_persistent_and_concurrent() {
    // 1. InMemory
    let mut mem = Session::new();
    run_insert_select_suite(&mut mem);

    // 2. Persistent + reopen + verify_integrity
    let dir = TempDirGuard::new("ins_sel_pers");
    {
        let mut pers = Session::open(dir.path()).expect("open persistent");
        run_insert_select_suite(&mut pers);
        pers.flush().expect("flush");
        assert!(
            pers.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify")
                .is_some()
        );
    }
    let mut reopened = Session::open(dir.path()).expect("reopen persistent");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify reopen")
            .is_some()
    );
    assert_eq!(
        query_rows(
            &mut reopened,
            "SELECT id, pid, tag, val FROM dst ORDER BY id"
        ),
        query_rows(&mut mem, "SELECT id, pid, tag, val FROM dst ORDER BY id")
    );

    // 3. Concurrent SharedCatalog (persistent) + reopen + verify_integrity
    let sc_dir = TempDirGuard::new("ins_sel_shared");
    {
        let sc = SharedCatalog::open(sc_dir.path()).expect("open shared");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        run_insert_select_suite(&mut s);
        sc.flush().expect("flush shared");
        assert!(
            sc.lock()
                .verify_integrity()
                .expect("verify shared")
                .is_some()
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, pid, tag, val FROM dst ORDER BY id"),
            query_rows(&mut mem, "SELECT id, pid, tag, val FROM dst ORDER BY id")
        );
    }
    let sc_reopen = SharedCatalog::open(sc_dir.path()).expect("reopen shared");
    assert!(
        sc_reopen
            .lock()
            .verify_integrity()
            .expect("verify shared reopen")
            .is_some()
    );
}

// ============================================================================
// 2. Non-recursive WITH CTEs
// ============================================================================

#[test]
fn block_b2_ctes_chaining_shadowing_explain_and_errors() {
    let mut s = Session::new();
    exec_ok(
        s.by_ref_mut(),
        "CREATE TABLE emp (id INT PRIMARY KEY, dept VARCHAR(16), salary INT)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO emp VALUES (1, 'eng', 120), (2, 'eng', 150), (3, 'sales', 90), (4, 'sales', 110)",
    );

    // Chained CTEs + explicit column list + case-insensitive lookup
    assert_eq!(
        query_rows(
            &mut s,
            "WITH \
                dept_tot(d, total_sal) AS (SELECT dept, SUM(salary) FROM emp GROUP BY dept), \
                ranked AS (SELECT d, total_sal FROM DEPT_TOT WHERE total_sal >= 200) \
             SELECT d, total_sal FROM Ranked ORDER BY d"
        ),
        vec![
            vec![
                Value::Text("eng".into()),
                Value::Decimal(rustsql::DecimalVal::new(270, 0))
            ],
            vec![
                Value::Text("sales".into()),
                Value::Decimal(rustsql::DecimalVal::new(200, 0))
            ],
        ]
    );

    // Multi-reference self-join on a single materialized CTE
    assert_eq!(
        query_rows(
            &mut s,
            "WITH top_emp AS (SELECT id, salary FROM emp WHERE salary >= 110) \
             SELECT a.id, b.id FROM top_emp a JOIN top_emp b ON a.id < b.id ORDER BY a.id, b.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(2)],
            vec![Value::Int(1), Value::Int(4)],
            vec![Value::Int(2), Value::Int(4)],
        ]
    );

    // CTE shadowing an existing base table
    assert_eq!(
        query_rows(
            &mut s,
            "WITH emp(id, label) AS (SELECT 777, 'shadow') SELECT id, label FROM emp"
        ),
        vec![vec![Value::BigInt(777), Value::Text("shadow".into())]]
    );

    // CTE combined with UNION, ORDER BY, LIMIT
    assert_eq!(
        query_rows(
            &mut s,
            "WITH nums(n) AS (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3) \
             SELECT n FROM nums WHERE n <= 2 \
             UNION \
             SELECT n * 10 FROM nums WHERE n >= 2 \
             ORDER BY n DESC LIMIT 3"
        ),
        vec![
            vec![Value::BigInt(30)],
            vec![Value::BigInt(20)],
            vec![Value::BigInt(2)],
        ]
    );

    // CTE inside derived table, IN, EXISTS, and correlated scalar subquery
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT e.id, \
                (WITH dm AS (SELECT MAX(salary) AS mx FROM emp WHERE dept = e.dept) SELECT mx FROM dm) \
             FROM emp e \
             WHERE e.id IN (WITH pick AS (SELECT id FROM emp WHERE salary >= 110) SELECT id FROM pick) \
               AND EXISTS (WITH ok AS (SELECT 1 AS k FROM emp WHERE dept = e.dept) SELECT k FROM ok) \
             ORDER BY e.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(150)],
            vec![Value::Int(2), Value::Int(150)],
            vec![Value::Int(4), Value::Int(110)],
        ]
    );

    // EXPLAIN on WITH CTE query
    let exp = query_rows(
        &mut s,
        "EXPLAIN WITH c AS (SELECT id, salary FROM emp WHERE dept = 'eng') SELECT * FROM c",
    );
    assert!(
        exp.len() >= 2,
        "expected EXPLAIN to include CTE + outer query rows, got {exp:?}"
    );

    // Block B6: WITH RECURSIVE is now supported (non-self-referencing recursive CTE succeeds,
    // while invalid non-UNION self-reference returns 3573).
    assert_eq!(
        query_rows(&mut s, "WITH RECURSIVE r(n) AS (SELECT 1) SELECT * FROM r"),
        vec![vec![Value::BigInt(1)]]
    );
    assert_err_code(
        &mut s,
        "WITH RECURSIVE r(n) AS (SELECT n + 1 FROM r) SELECT * FROM r",
        3573,
    );
    assert_err_code(
        &mut s,
        "WITH a AS (SELECT 1), A AS (SELECT 2) SELECT * FROM a",
        1066,
    );
    assert_err_code(&mut s, "WITH a(x) AS (SELECT 1, 2) SELECT * FROM a", 1353);
    assert_err_code(
        &mut s,
        "WITH a(x, X) AS (SELECT 1, 2) SELECT * FROM a",
        1060,
    );
    assert_err_code(
        &mut s,
        "WITH a AS (SELECT * FROM b), b AS (SELECT 1) SELECT * FROM a",
        1146,
    );
    assert_err_code(
        &mut s,
        "WITH self_ref AS (SELECT * FROM self_ref) SELECT * FROM self_ref",
        1146,
    );
}

// ============================================================================
// 3. Transaction SAVEPOINT / ROLLBACK TO / RELEASE SAVEPOINT
// ============================================================================

fn run_savepoint_suite(s: &mut Session) {
    exec_ok(
        s,
        "CREATE TABLE sp_t (id INT PRIMARY KEY, v VARCHAR(32) NOT NULL)",
    );

    // Autocommit=1 outside BEGIN: SAVEPOINT is OK no-op; ROLLBACK TO / RELEASE -> 1305
    exec_ok(s, "SAVEPOINT outside_sp");
    assert_err_code(s, "ROLLBACK TO outside_sp", 1305);
    assert_err_code(s, "RELEASE SAVEPOINT outside_sp", 1305);

    // Pre-write savepoint + nested savepoints + repeated rollback + case-insensitive + redefine + release
    exec_ok(s, "BEGIN");
    exec_ok(s, "SAVEPOINT s0");
    exec_ok(s, "INSERT INTO sp_t VALUES (1, 'one')");
    exec_ok(s, "SAVEPOINT s1");
    exec_ok(s, "INSERT INTO sp_t VALUES (2, 'two')");
    exec_ok(s, "SAVEPOINT s2");
    exec_ok(s, "INSERT INTO sp_t VALUES (3, 'three')");
    exec_ok(s, "UPDATE sp_t SET v = 'one_mod' WHERE id = 1");

    // Roll back to s2: drops row 3 and update to row 1, keeps rows 1 & 2
    exec_ok(s, "ROLLBACK TO SAVEPOINT s2");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("one".into())],
            vec![Value::Int(2), Value::Text("two".into())],
        ]
    );

    // Roll back to S1 (case-insensitive, WORK keyword): drops row 2 AND destroys s2
    exec_ok(s, "ROLLBACK WORK TO S1");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![vec![Value::Int(1), Value::Text("one".into())]]
    );
    assert_err_code(s, "ROLLBACK TO s2", 1305);

    // s1 remains active after rolling back to it!
    exec_ok(s, "INSERT INTO sp_t VALUES (4, 'four')");
    // Failing statement after savepoint must NOT corrupt the savepoint
    assert_err_code(s, "INSERT INTO sp_t VALUES (1, 'dup_pk')", 1062);
    exec_ok(s, "ROLLBACK TO s1");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![vec![Value::Int(1), Value::Text("one".into())]]
    );

    // Redefining s1 moves it forward without breaking s0
    exec_ok(s, "INSERT INTO sp_t VALUES (5, 'five')");
    exec_ok(s, "SAVEPOINT s1");
    exec_ok(s, "INSERT INTO sp_t VALUES (6, 'six')");
    exec_ok(s, "ROLLBACK TO s1");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("one".into())],
            vec![Value::Int(5), Value::Text("five".into())],
        ]
    );

    // RELEASE SAVEPOINT s1 keeps rows 1 & 5, removes s1, leaves s0 intact
    exec_ok(s, "RELEASE SAVEPOINT s1");
    assert_err_code(s, "ROLLBACK TO s1", 1305);
    exec_ok(s, "INSERT INTO sp_t VALUES (7, 'seven')");
    exec_ok(s, "COMMIT");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("one".into())],
            vec![Value::Int(5), Value::Text("five".into())],
            vec![Value::Int(7), Value::Text("seven".into())],
        ]
    );
    // Commit cleared all savepoints
    assert_err_code(s, "ROLLBACK TO s0", 1305);

    // Pre-write savepoint rollback to ReadOnly state
    exec_ok(s, "BEGIN");
    exec_ok(s, "SAVEPOINT before_writes");
    exec_ok(s, "INSERT INTO sp_t VALUES (8, 'discard_me')");
    exec_ok(s, "DELETE FROM sp_t WHERE id = 1");
    exec_ok(s, "ROLLBACK TO before_writes");
    exec_ok(s, "COMMIT");
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sp_t ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("one".into())],
            vec![Value::Int(5), Value::Text("five".into())],
            vec![Value::Int(7), Value::Text("seven".into())],
        ]
    );

    // SET autocommit = 0: SAVEPOINT implicitly starts transaction
    exec_ok(s, "SET autocommit = 0");
    exec_ok(s, "SAVEPOINT ac0");
    exec_ok(s, "INSERT INTO sp_t VALUES (9, 'rolled_back')");
    exec_ok(s, "ROLLBACK TO ac0");
    exec_ok(s, "INSERT INTO sp_t VALUES (10, 'kept')");
    exec_ok(s, "COMMIT");
    exec_ok(s, "SET autocommit = 1");
    assert_eq!(
        query_rows(s, "SELECT id FROM sp_t ORDER BY id"),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(5)],
            vec![Value::Int(7)],
            vec![Value::Int(10)],
        ]
    );

    // DDL implicitly commits and clears active savepoints
    exec_ok(s, "BEGIN");
    exec_ok(s, "SAVEPOINT ddl_sp");
    exec_ok(s, "CREATE TABLE sp_ddl_tmp (k INT PRIMARY KEY)");
    assert_err_code(s, "ROLLBACK TO ddl_sp", 1305);
}

#[test]
fn block_b2_savepoints_all_backends_and_mvcc_isolation() {
    // 1. Owned InMemory
    let mut mem = Session::new();
    run_savepoint_suite(&mut mem);

    // 2. Owned Persistent + reopen + verify_integrity
    let pdir = TempDirGuard::new("sp_pers");
    {
        let mut pers = Session::open(pdir.path()).expect("open persistent");
        run_savepoint_suite(&mut pers);
        pers.flush().expect("flush");
        assert!(
            pers.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify")
                .is_some()
        );
    }
    let mut reopened = Session::open(pdir.path()).expect("reopen");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify reopen")
            .is_some()
    );
    assert_eq!(
        query_rows(&mut reopened, "SELECT id, v FROM sp_t ORDER BY id"),
        query_rows(&mut mem, "SELECT id, v FROM sp_t ORDER BY id")
    );

    // 3. Concurrent SharedCatalog (persistent) + MVCC reader isolation + reopen
    let sdir = TempDirGuard::new("sp_shared");
    {
        let sc = SharedCatalog::open(sdir.path()).expect("open shared");
        let mut w = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        let mut r = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        run_savepoint_suite(&mut w);

        // Concurrent reader must NEVER see uncommitted rows written/rolled back via savepoint
        exec_ok(&mut w, "BEGIN");
        exec_ok(
            &mut w,
            "INSERT INTO sp_t VALUES (20, 'visible_after_commit')",
        );
        exec_ok(&mut w, "SAVEPOINT mid");
        exec_ok(&mut w, "INSERT INTO sp_t VALUES (21, 'rolled_back_secret')");
        assert_eq!(
            query_rows(&mut r, "SELECT id FROM sp_t WHERE id >= 20"),
            Vec::<Vec<Value>>::new()
        );
        exec_ok(&mut w, "ROLLBACK TO mid");
        exec_ok(&mut w, "COMMIT");
        assert_eq!(
            query_rows(&mut r, "SELECT id, v FROM sp_t WHERE id >= 20 ORDER BY id"),
            vec![vec![
                Value::Int(20),
                Value::Text("visible_after_commit".into())
            ]]
        );
        sc.flush().expect("flush shared");
        assert!(
            sc.lock()
                .verify_integrity()
                .expect("verify shared")
                .is_some()
        );
    }
    let sc2 = SharedCatalog::open(sdir.path()).expect("reopen shared");
    assert!(
        sc2.lock()
            .verify_integrity()
            .expect("verify shared reopen")
            .is_some()
    );
}

// ============================================================================
// 4. GROUP_CONCAT and Scalar / Temporal / INTERVAL Functions
// ============================================================================

#[test]
fn block_b2_group_concat_and_scalar_temporal_functions() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE items (id INT PRIMARY KEY, grp VARCHAR(16), tag VARCHAR(16), val INT)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO items VALUES \
            (1, 'a', 'x', 10), (2, 'a', 'y', 20), (3, 'a', 'x', 30), (4, 'a', NULL, 40), \
            (5, 'b', NULL, 50), (6, 'c', 'z', NULL)",
    );

    // GROUP_CONCAT grouped, DISTINCT, ORDER BY, SEPARATOR, multi-expr NULL skip, COALESCE
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT grp, \
                GROUP_CONCAT(tag ORDER BY id ASC), \
                GROUP_CONCAT(DISTINCT tag ORDER BY tag DESC SEPARATOR '|'), \
                GROUP_CONCAT(tag, ':', val ORDER BY id SEPARATOR '; '), \
                COALESCE(GROUP_CONCAT(tag), '<empty>') \
             FROM items GROUP BY grp ORDER BY grp"
        ),
        vec![
            vec![
                Value::Text("a".into()),
                Value::Text("x,y,x".into()),
                Value::Text("y|x".into()),
                Value::Text("x:10; y:20; x:30".into()),
                Value::Text("x,y,x".into()),
            ],
            vec![
                Value::Text("b".into()),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Text("<empty>".into()),
            ],
            vec![
                Value::Text("c".into()),
                Value::Text("z".into()),
                Value::Text("z".into()),
                Value::Null,
                Value::Text("z".into()),
            ],
        ]
    );
    // Tableless and empty-table GROUP_CONCAT
    assert_eq!(
        query_scalar(&mut s, "SELECT GROUP_CONCAT('solo')"),
        Value::Text("solo".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT GROUP_CONCAT(tag) FROM items WHERE 1 = 0"),
        Value::Null
    );

    // IF (with short-circuiting) and NULLIF
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(1, 't', 'f')"),
        Value::Text("t".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(0, 10 / 0, 42)"),
        Value::BigInt(42)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(NULL, 't', 'f')"),
        Value::Text("f".into())
    );
    assert_eq!(query_scalar(&mut s, "SELECT NULLIF(5, 5)"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT NULLIF(5, 6)"),
        Value::BigInt(5)
    );
    assert_eq!(query_scalar(&mut s, "SELECT NULLIF(NULL, 5)"), Value::Null);

    // String functions: LEFT, RIGHT, REPLACE, REVERSE, LPAD, RPAD, INSTR, LOCATE
    assert_eq!(
        query_scalar(&mut s, "SELECT LEFT('café!', 4)"),
        Value::Text("café".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT RIGHT('café!', 2)"),
        Value::Text("é!".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REPLACE('abc', '', 'X')"),
        Value::Text("abc".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REPLACE('a-b-c', '-', '::')"),
        Value::Text("a::b::c".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REVERSE('café')"),
        Value::Text("éfac".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LPAD('hi', 5, '0')"),
        Value::Text("000hi".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LPAD('hello', 3, '0')"),
        Value::Text("hel".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LPAD('hi', 5, '')"),
        Value::Text("".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LPAD('hello', 3, '')"),
        Value::Text("hel".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LPAD('hi', -1, '0')"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT RPAD('hi', 5, 'ab')"),
        Value::Text("hiaba".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT RPAD('hi', 5, '')"),
        Value::Text("".into())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT INSTR('café!', 'é')"),
        Value::BigInt(4)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT INSTR('abc', '')"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LOCATE('bar', 'foobarbar', 5)"),
        Value::BigInt(7)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LOCATE('', 'abc', 4)"),
        Value::BigInt(4)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LOCATE('', 'abc', 5)"),
        Value::BigInt(0)
    );

    // Temporal extraction & DATEDIFF
    assert_eq!(
        query_scalar(&mut s, "SELECT DAYOFMONTH('2024-02-29')"),
        Value::BigInt(29)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT HOUR('2024-02-29 17:35:49')"),
        Value::BigInt(17)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT MINUTE('2024-02-29 17:35:49')"),
        Value::BigInt(35)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SECOND('2024-02-29 17:35:49')"),
        Value::BigInt(49)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT DATEDIFF('2024-03-01 00:00:01', '2024-02-28 23:59:59')"
        ),
        Value::BigInt(2)
    );

    // DATE_ADD / DATE_SUB / ADDDATE / SUBDATE / +/- INTERVAL (including leap-year clamping & MICROSECOND)
    assert_eq!(
        query_scalar(&mut s, "SELECT DATE_ADD('2024-01-31', INTERVAL 1 MONTH)"),
        Value::Date(parse_date_str("2024-02-29").unwrap())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT DATE_ADD('2023-01-31', INTERVAL 1 MONTH)"),
        Value::Date(parse_date_str("2023-02-28").unwrap())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT DATE_ADD('2024-02-29', INTERVAL 1 YEAR)"),
        Value::Date(parse_date_str("2025-02-28").unwrap())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT DATE_SUB('2024-03-31', INTERVAL 1 MONTH)"),
        Value::Date(parse_date_str("2024-02-29").unwrap())
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CAST('2024-01-31 23:30:00' AS DATETIME) + INTERVAL 45 MINUTE"
        ),
        Value::DateTime(parse_datetime_str("2024-02-01 00:15:00").unwrap())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ADDDATE('2024-01-15', 10)"),
        Value::Date(parse_date_str("2024-01-25").unwrap())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBDATE('2024-01-15', 20)"),
        Value::Date(parse_date_str("2023-12-26").unwrap())
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT DATE_ADD('2024-01-01 00:00:00', INTERVAL 1500000 MICROSECOND)"
        ),
        Value::DateTime(parse_datetime_str("2024-01-01 00:00:01.500000").unwrap())
    );
    // Out-of-range year returns NULL cleanly
    assert_eq!(
        query_scalar(&mut s, "SELECT DATE_ADD('9999-12-31', INTERVAL 1 DAY)"),
        Value::Null
    );
}

// ============================================================================
// 5. Privileges & Live TCP Binary Prepared Statements
// ============================================================================

trait SessionExt {
    fn by_ref_mut(&mut self) -> &mut Session;
}
impl SessionExt for Session {
    fn by_ref_mut(&mut self) -> &mut Session {
        self
    }
}

#[test]
fn block_b2_privileges_for_ctes_and_insert_select() {
    let sc = SharedCatalog::new();
    let acct = AccountStore::new_in_memory("root", "rootpw").expect("accounts");
    let root_cfg = SessionConfig {
        database: Some("appdb".into()),
        current_user: Some("root".into()),
        ..Default::default()
    };
    let mut root =
        Session::with_shared_catalog(root_cfg, sc.clone()).with_account_store(acct.clone());

    exec_ok(
        &mut root,
        "CREATE TABLE pub_src (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE secret_src (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE dst (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(&mut root, "INSERT INTO pub_src VALUES (1, 'ok')");
    exec_ok(&mut root, "INSERT INTO secret_src VALUES (2, 'classified')");

    exec_ok(
        &mut root,
        "CREATE USER 'worker'@'127.0.0.1' IDENTIFIED BY 'pw'",
    );
    exec_ok(
        &mut root,
        "GRANT SELECT ON appdb.pub_src TO 'worker'@'127.0.0.1'",
    );
    exec_ok(
        &mut root,
        "GRANT INSERT ON appdb.dst TO 'worker'@'127.0.0.1'",
    );

    let w_cfg = SessionConfig {
        database: Some("appdb".into()),
        current_user: Some("worker".into()),
        ..Default::default()
    };
    let mut worker = Session::with_shared_catalog(w_cfg, sc).with_account_store(acct);

    // CTE over allowed table succeeds (CTE name `c` does not require table privilege)
    assert_eq!(
        query_rows(
            &mut worker,
            "WITH c AS (SELECT id, v FROM pub_src) SELECT id, v FROM c"
        ),
        vec![vec![Value::Int(1), Value::Text("ok".into())]]
    );
    // CTE referencing secret table is denied with 1142
    assert_err_code(
        &mut worker,
        "WITH c AS (SELECT id, v FROM secret_src) SELECT id, v FROM c",
        1142,
    );
    // INSERT ... SELECT from allowed source succeeds
    exec_ok(
        &mut worker,
        "INSERT INTO dst WITH c AS (SELECT id, v FROM pub_src) SELECT id, v FROM c",
    );
    // INSERT ... SELECT from denied source fails 1142
    assert_err_code(
        &mut worker,
        "INSERT INTO dst SELECT id, v FROM secret_src",
        1142,
    );
    // INSERT ... SELECT ... ON DUPLICATE KEY UPDATE requires UPDATE on dst -> 1142
    assert_err_code(
        &mut worker,
        "INSERT INTO dst SELECT id, v FROM pub_src ON DUPLICATE KEY UPDATE v = 'changed'",
        1142,
    );
}

fn read_pkt(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    read_packet(stream, 1024 * 1024)
        .expect("read packet io")
        .expect("unexpected eof reading packet")
}

fn wire_connect(port: u16, user: &str, password: &str, database: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let (seq, greeting) = read_pkt(&mut stream);
    assert_eq!(seq, 0);
    let mut pos = 1;
    while greeting[pos] != 0 {
        pos += 1;
    }
    pos += 1 + 4;
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&greeting[pos..pos + 8]);
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..20].copy_from_slice(&greeting[pos..pos + 12]);

    let caps: u32 = CLIENT_LONG_PASSWORD
        | CLIENT_FOUND_ROWS
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT_DEPRECATE_EOF;
    let auth_resp = compute_caching_sha2_scramble(password, &scramble);
    let mut hs = Vec::new();
    hs.extend_from_slice(&caps.to_le_bytes());
    hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    hs.push(45);
    hs.extend_from_slice(&[0u8; 23]);
    hs.extend_from_slice(user.as_bytes());
    hs.push(0);
    write_lenenc_int(&mut hs, auth_resp.len() as u64);
    hs.extend_from_slice(&auth_resp);
    hs.extend_from_slice(database.as_bytes());
    hs.push(0);
    hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    hs.push(0);
    write_packet(&mut stream, 1, &hs).expect("send handshake");

    let (_, pkt) = read_pkt(&mut stream);
    if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
        let (_, ok) = read_pkt(&mut stream);
        assert_eq!(ok[0], 0x00, "expected OK after fast auth, got {ok:?}");
    } else {
        assert_eq!(pkt[0], 0x00, "expected OK auth reply, got {pkt:?}");
    }
    stream
}

fn wire_query_ok(stream: &mut TcpStream, sql: &str) {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(COM_QUERY);
    payload.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &payload).expect("send COM_QUERY");
    let (_, pkt) = read_pkt(stream);
    assert_eq!(pkt[0], 0x00, "expected OK for `{sql}`, got {pkt:?}");
}

fn wire_prepare(stream: &mut TcpStream, sql: &str) -> (u32, u16, u16) {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(COM_STMT_PREPARE);
    payload.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &payload).expect("send COM_STMT_PREPARE");
    let (_, pkt) = read_pkt(stream);
    assert_eq!(pkt[0], 0x00, "prepare failed for `{sql}`: {pkt:?}");
    let stmt_id = u32::from_le_bytes(pkt[1..5].try_into().unwrap());
    let num_cols = u16::from_le_bytes(pkt[5..7].try_into().unwrap());
    let num_params = u16::from_le_bytes(pkt[7..9].try_into().unwrap());
    for _ in 0..num_params {
        let _ = read_pkt(stream);
    }
    for _ in 0..num_cols {
        let _ = read_pkt(stream);
    }
    (stmt_id, num_cols, num_params)
}

#[test]
fn block_b2_live_tcp_binary_prepared_statements_and_savepoints() {
    let dir = TempDirGuard::new("b2_wire");
    let shared = SharedCatalog::open(dir.path()).expect("open shared catalog");
    let mut srv = LoopbackServer::bind_with_catalog(
        ServerConfig::new(0, "b2user", "b2password", "b2db"),
        shared,
    )
    .expect("start server");
    let mut stream = wire_connect(srv.port(), "b2user", "b2password", "b2db");

    wire_query_ok(
        &mut stream,
        "CREATE TABLE ev (id INT PRIMARY KEY, grp VARCHAR(16), label VARCHAR(16), d DATE)",
    );
    wire_query_ok(
        &mut stream,
        "INSERT INTO ev VALUES \
            (1, 'g1', 'alpha', '2024-01-31'), \
            (2, 'g1', 'beta', '2024-02-29'), \
            (3, 'g2', 'gamma', '2024-03-15')",
    );
    wire_query_ok(
        &mut stream,
        "CREATE TABLE ev_copy (id INT PRIMARY KEY, label VARCHAR(32))",
    );

    // 1. Prepared INSERT ... SELECT with ? parameter
    let (ins_stmt, ins_cols, ins_params) = wire_prepare(
        &mut stream,
        "INSERT INTO ev_copy (id, label) SELECT id, CONCAT(grp, ':', label) FROM ev WHERE id <= ?",
    );
    assert_eq!(ins_cols, 0);
    assert_eq!(ins_params, 1);

    let mut exec_payload = Vec::new();
    exec_payload.push(COM_STMT_EXECUTE);
    exec_payload.extend_from_slice(&ins_stmt.to_le_bytes());
    exec_payload.push(0x00); // flags
    exec_payload.extend_from_slice(&1u32.to_le_bytes()); // iteration count
    exec_payload.push(0x00); // null bitmap
    exec_payload.push(0x01); // new_params_bind_flag
    exec_payload.push(MYSQL_TYPE_LONGLONG);
    exec_payload.push(0x00);
    exec_payload.extend_from_slice(&2i64.to_le_bytes());
    write_packet(&mut stream, 0, &exec_payload).expect("exec prepared insert select");
    let (_, ok) = read_pkt(&mut stream);
    assert_eq!(
        ok[0], 0x00,
        "expected OK for prepared INSERT ... SELECT, got {ok:?}"
    );
    let mut ok_pos = 1usize;
    let aff = read_lenenc_int(&ok, &mut ok_pos).expect("affected rows");
    assert_eq!(aff, 2);

    // 2. Prepared CTE + GROUP_CONCAT query returning binary resultset
    let (q_stmt, q_cols, q_params) = wire_prepare(
        &mut stream,
        "WITH f AS (SELECT grp, label FROM ev WHERE id <= ?) \
         SELECT grp, GROUP_CONCAT(label ORDER BY label ASC SEPARATOR '|') FROM f GROUP BY grp ORDER BY grp",
    );
    assert_eq!(q_cols, 2);
    assert_eq!(q_params, 1);

    let mut q_exec = Vec::new();
    q_exec.push(COM_STMT_EXECUTE);
    q_exec.extend_from_slice(&q_stmt.to_le_bytes());
    q_exec.push(0x00);
    q_exec.extend_from_slice(&1u32.to_le_bytes());
    q_exec.push(0x00);
    q_exec.push(0x01);
    q_exec.push(MYSQL_TYPE_LONGLONG);
    q_exec.push(0x00);
    q_exec.extend_from_slice(&2i64.to_le_bytes());
    write_packet(&mut stream, 0, &q_exec).expect("exec prepared CTE GROUP_CONCAT");

    let (_, cnt_pkt) = read_pkt(&mut stream);
    assert_eq!(cnt_pkt[0], 2);
    let _ = read_pkt(&mut stream);
    let _ = read_pkt(&mut stream);
    let (_, row_pkt) = read_pkt(&mut stream);
    assert_eq!(row_pkt[0], 0x00);
    // Skip 0x00 header + 1-byte null bitmap
    let mut off = 2usize;
    let l0 = read_lenenc_int(&row_pkt, &mut off).expect("col0 len") as usize;
    let grp_str = std::str::from_utf8(&row_pkt[off..off + l0]).unwrap();
    off += l0;
    let l1 = read_lenenc_int(&row_pkt, &mut off).expect("col1 len") as usize;
    let gc_str = std::str::from_utf8(&row_pkt[off..off + l1]).unwrap();
    assert_eq!(grp_str, "g1");
    assert_eq!(gc_str, "alpha|beta");
    let (_, eof_pkt) = read_pkt(&mut stream);
    assert_eq!(eof_pkt[0], 0xFE);

    // 3. SAVEPOINT / ROLLBACK TO / COMMIT over live TCP
    wire_query_ok(&mut stream, "BEGIN");
    wire_query_ok(&mut stream, "SAVEPOINT tcp_sp");
    wire_query_ok(&mut stream, "INSERT INTO ev_copy VALUES (99, 'temp_tcp')");
    wire_query_ok(&mut stream, "ROLLBACK TO tcp_sp");
    wire_query_ok(&mut stream, "COMMIT");

    // Clean close
    let mut close_p = Vec::with_capacity(5);
    close_p.push(COM_STMT_CLOSE);
    close_p.extend_from_slice(&ins_stmt.to_le_bytes());
    write_packet(&mut stream, 0, &close_p).expect("close ins_stmt");
    let mut close_q = Vec::with_capacity(5);
    close_q.push(COM_STMT_CLOSE);
    close_q.extend_from_slice(&q_stmt.to_le_bytes());
    write_packet(&mut stream, 0, &close_q).expect("close q_stmt");
    let _ = write_lenenc_str;
    write_packet(&mut stream, 0, &[COM_QUIT]).expect("quit");
    let _ = stream.flush();
    drop(stream);
    srv.shutdown();
}

#[test]
fn block_b2_adversarial_edge_case_regressions() {
    // 1. Correlated EXISTS with a CTE sharing the outer table's name (unused or re-aliased)
    //    must still decode the outer table's referenced non-PK column on Persistent storage!
    let dir = TempDirGuard::new("b2_cte_outer_proj");
    let mut ps = Session::open(dir.path()).expect("open persistent");
    exec_ok(&mut ps, "CREATE TABLE t (id INT PRIMARY KEY, secret INT)");
    exec_ok(&mut ps, "INSERT INTO t VALUES (1, 100), (2, 200)");
    exec_ok(&mut ps, "CREATE TABLE u (k INT)");
    exec_ok(&mut ps, "INSERT INTO u VALUES (100)");

    assert_eq!(
        query_rows(
            &mut ps,
            "SELECT t.id FROM t \
             WHERE EXISTS (WITH t AS (SELECT 1 AS a) SELECT 1 FROM u WHERE u.k = t.secret)"
        ),
        vec![vec![Value::Int(1)]]
    );
    assert_eq!(
        query_rows(
            &mut ps,
            "SELECT t.id FROM t \
             WHERE EXISTS (WITH t AS (SELECT 100 AS k) SELECT 1 FROM t AS c WHERE c.k = t.secret)"
        ),
        vec![vec![Value::Int(1)]]
    );

    // 2. Outer clauses apply after the inner query's ordering and limit.
    for (sql, expected) in [
        (
            "(SELECT 1 AS x UNION SELECT 2 AS x ORDER BY x DESC LIMIT 1) ORDER BY x ASC",
            2,
        ),
        (
            "(SELECT 1 AS x UNION SELECT 2 AS x ORDER BY x ASC LIMIT 1) LIMIT 3",
            1,
        ),
        ("(SELECT 1 AS x LIMIT 1) LIMIT 3", 1),
    ] {
        assert_eq!(
            query_rows(&mut ps, sql),
            vec![vec![Value::BigInt(expected)]]
        );
    }

    // 3. DATE_ADD on VARCHAR/string expression infers Varchar(26) (consistent across text & binary).
    exec_ok(&mut ps, "CREATE TABLE ds (s VARCHAR(32))");
    exec_ok(&mut ps, "INSERT INTO ds VALUES ('2025-01-15')");
    match ps
        .execute_one("SELECT DATE_ADD(s, INTERVAL 1 DAY) FROM ds")
        .expect("date_add varchar")
    {
        QueryOutput::Rows { columns, rows } => {
            assert_eq!(columns[0].col_type, rustsql::ColumnType::Varchar(26));
            assert_eq!(
                rows,
                vec![vec![Value::Date(parse_date_str("2025-01-16").unwrap())]]
            );
        }
        _ => panic!("expected rows"),
    }

    // 4. GROUP_CONCAT(DISTINCT a, b) deduplicates on the (a, b) tuple, not concatenated string.
    exec_ok(&mut ps, "CREATE TABLE gc_dup (a VARCHAR(8), b VARCHAR(8))");
    exec_ok(
        &mut ps,
        "INSERT INTO gc_dup VALUES ('ab', 'c'), ('a', 'bc'), ('ab', 'c')",
    );
    assert_eq!(
        query_scalar(
            &mut ps,
            "SELECT GROUP_CONCAT(DISTINCT a, b ORDER BY a ASC) FROM gc_dup"
        ),
        Value::Text("abc,abc".into())
    );

    // 5. IF(cond, t, f): 'inf'/'infinity' are falsy (0), while '0.5abc' is truthy (0.5 != 0).
    assert_eq!(
        query_scalar(&mut ps, "SELECT IF('inf', 'yes', 'no')"),
        Value::Text("no".into())
    );
    assert_eq!(
        query_scalar(&mut ps, "SELECT IF('infinity', 'yes', 'no')"),
        Value::Text("no".into())
    );
    assert_eq!(
        query_scalar(&mut ps, "SELECT IF('0.5abc', 'yes', 'no')"),
        Value::Text("yes".into())
    );
    assert_eq!(
        query_scalar(&mut ps, "SELECT IF('0.0abc', 'yes', 'no')"),
        Value::Text("no".into())
    );
}
