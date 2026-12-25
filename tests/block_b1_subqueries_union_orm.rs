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
    DecimalVal, LoopbackServer, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING, QueryOutput,
    ServerConfig, Session, SessionConfig, SharedCatalog, Value, export_logical_sql,
    import_logical_sql,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_b1_{tag}_{}_{seq}",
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
// Test 1: Subqueries & Derived Tables (In-Memory, Persistent, Concurrent)
// ============================================================================

fn run_subquery_scenario(session: &mut Session) {
    exec_ok(
        session,
        "CREATE TABLE customers (
            id INT PRIMARY KEY AUTO_INCREMENT,
            name VARCHAR(32) NOT NULL,
            tier VARCHAR(16)
        )",
    );
    exec_ok(
        session,
        "CREATE TABLE orders (
            id INT PRIMARY KEY AUTO_INCREMENT,
            cust_id INT,
            amount DECIMAL(10, 2) NOT NULL,
            status VARCHAR(16) NOT NULL
        )",
    );
    exec_ok(
        session,
        "INSERT INTO customers (name, tier) VALUES
            ('Alice', 'pro'),
            ('Bob', 'free'),
            ('Carol', 'pro'),
            ('Dave', NULL)",
    );
    exec_ok(
        session,
        "INSERT INTO orders (cust_id, amount, status) VALUES
            (1, 100.00, 'PAID'),
            (1, 50.50, 'PAID'),
            (3, 200.00, 'OPEN'),
            (NULL, 10.00, 'ORPHAN')",
    );

    // 1. IN / NOT IN with NULL trap and empty-set 3-valued logic.
    assert_eq!(
        query_rows(
            session,
            "SELECT id, name FROM customers
             WHERE id IN (SELECT cust_id FROM orders WHERE status = 'PAID')
             ORDER BY id"
        ),
        vec![vec![Value::Int(1), Value::Text("Alice".to_owned())]]
    );
    // NULL in right-hand set makes NOT IN return UNKNOWN for every non-matching row -> empty.
    assert!(
        query_rows(
            session,
            "SELECT id FROM customers WHERE id NOT IN (SELECT cust_id FROM orders) ORDER BY id"
        )
        .is_empty()
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT id FROM customers
             WHERE id NOT IN (SELECT cust_id FROM orders WHERE cust_id IS NOT NULL)
             ORDER BY id"
        ),
        vec![vec![Value::Int(2)], vec![Value::Int(4)]]
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT
                NULL IN (SELECT id FROM customers WHERE id < 0),
                NULL NOT IN (SELECT id FROM customers WHERE id < 0),
                1 NOT IN (SELECT id FROM customers WHERE id < 0),
                NULL IN (SELECT id FROM customers),
                NULL NOT IN (SELECT id FROM customers)"
        ),
        vec![vec![
            Value::BigInt(0),
            Value::BigInt(1),
            Value::BigInt(1),
            Value::Null,
            Value::Null,
        ]]
    );

    // 2. EXISTS / NOT EXISTS (correlated & uncorrelated).
    assert_eq!(
        query_rows(
            session,
            "SELECT c.id, c.name FROM customers c
             WHERE EXISTS (SELECT 1 FROM orders o WHERE o.cust_id = c.id AND o.amount >= 100)
             ORDER BY c.id"
        ),
        vec![
            vec![Value::Int(1), Value::Text("Alice".to_owned())],
            vec![Value::Int(3), Value::Text("Carol".to_owned())],
        ]
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT c.id FROM customers c
             WHERE NOT EXISTS (SELECT 1 FROM orders o WHERE o.cust_id = c.id)
             ORDER BY c.id"
        ),
        vec![vec![Value::Int(2)], vec![Value::Int(4)]]
    );

    // 3. Correlated & uncorrelated scalar subqueries + error codes 1241 / 1242.
    assert_eq!(
        query_rows(
            session,
            "SELECT c.id,
                    (SELECT COUNT(*) FROM orders o WHERE o.cust_id = c.id) AS cnt,
                    (SELECT SUM(o.amount) FROM orders o WHERE o.cust_id = c.id) AS tot
             FROM customers c ORDER BY c.id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::BigInt(2),
                Value::Decimal(DecimalVal::new(15050, 2)),
            ],
            vec![Value::Int(2), Value::BigInt(0), Value::Null],
            vec![
                Value::Int(3),
                Value::BigInt(1),
                Value::Decimal(DecimalVal::new(20000, 2)),
            ],
            vec![Value::Int(4), Value::BigInt(0), Value::Null],
        ]
    );
    assert_eq!(
        query_scalar(session, "SELECT (SELECT amount FROM orders WHERE id = 999)"),
        Value::Null
    );
    assert_err_code(
        session,
        "SELECT (SELECT id FROM customers)",
        1242, // Subquery returns more than 1 row
    );
    assert_err_code(
        session,
        "SELECT (SELECT id, name FROM customers WHERE id = 1)",
        1241, // Operand should contain 1 column(s)
    );

    // 4. Derived tables in FROM & JOIN, nested derived tables, and 1248 missing alias.
    assert_eq!(
        query_rows(
            session,
            "SELECT sub.cust_id, sub.tot
             FROM (
                SELECT cust_id, SUM(amount) AS tot
                FROM orders
                WHERE cust_id IS NOT NULL
                GROUP BY cust_id
             ) AS sub
             WHERE sub.tot > 100
             ORDER BY sub.cust_id"
        ),
        vec![
            vec![Value::Int(1), Value::Decimal(DecimalVal::new(15050, 2))],
            vec![Value::Int(3), Value::Decimal(DecimalVal::new(20000, 2))],
        ]
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT c.name, s.cnt
             FROM customers c
             JOIN (
                SELECT cust_id, COUNT(*) AS cnt
                FROM orders
                WHERE cust_id IS NOT NULL
                GROUP BY cust_id
             ) s ON s.cust_id = c.id
             ORDER BY c.id"
        ),
        vec![
            vec![Value::Text("Alice".to_owned()), Value::BigInt(2)],
            vec![Value::Text("Carol".to_owned()), Value::BigInt(1)],
        ]
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT outer_d.v FROM (SELECT inner_d.v FROM (SELECT 42 AS v) inner_d) outer_d"
        ),
        Value::BigInt(42)
    );
    assert_err_code(
        session,
        "SELECT * FROM (SELECT 1)",
        1248, // Every derived table must have its own alias
    );

    // 5. Subqueries in UPDATE & DELETE WHERE clauses (including inside explicit transaction).
    exec_ok(session, "BEGIN");
    exec_ok(
        session,
        "INSERT INTO orders (cust_id, amount, status) VALUES (2, 500.00, 'PAID')",
    );
    let (_, changed, _) = exec_ok(
        session,
        "UPDATE customers SET tier = 'vip'
         WHERE id IN (SELECT cust_id FROM orders WHERE amount >= 100)",
    );
    assert_eq!(changed, 3); // Alice (1), Bob (2 from uncommitted tx!), Carol (3)
    let (_, _, del_aff) = exec_ok(
        session,
        "DELETE FROM orders
         WHERE cust_id IS NULL OR NOT EXISTS (SELECT 1 FROM customers c WHERE c.id = orders.cust_id)",
    );
    assert_eq!(del_aff, 1); // ORPHAN row deleted
    exec_ok(session, "COMMIT");

    assert_eq!(
        query_rows(session, "SELECT id, tier FROM customers ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("vip".to_owned())],
            vec![Value::Int(2), Value::Text("vip".to_owned())],
            vec![Value::Int(3), Value::Text("vip".to_owned())],
            vec![Value::Int(4), Value::Null],
        ]
    );
    assert_eq!(
        query_scalar(session, "SELECT COUNT(*) FROM orders"),
        Value::BigInt(4)
    );
}

#[test]
fn block_b1_subqueries_and_derived_tables_matrix() {
    // 1. In-memory owned session.
    let mut mem = Session::new();
    run_subquery_scenario(&mut mem);

    // 2. Persistent owned session.
    let dir_owned = TempDirGuard::new("subq_owned");
    {
        let mut pers = Session::open(dir_owned.path()).expect("open persistent");
        run_subquery_scenario(&mut pers);
        pers.flush().expect("flush");
        assert!(
            pers.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify_integrity")
                .is_some()
        );
    }

    // 3. Concurrent SharedCatalog session (verifies write_buf visibility inside tx DML subqueries).
    let dir_shared = TempDirGuard::new("subq_shared");
    let shared = SharedCatalog::open(dir_shared.path()).expect("open shared");
    let mut sess = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    run_subquery_scenario(&mut sess);
    assert!(
        shared
            .lock()
            .verify_integrity()
            .expect("verify_integrity")
            .is_some()
    );
}

// ============================================================================
// Test 2: UNION / UNION ALL / UNION DISTINCT + CAST & CONVERT
// ============================================================================

#[test]
fn block_b1_union_and_cast_convert_semantics() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t1 (id INT PRIMARY KEY, label VARCHAR(16), amt DECIMAL(10, 2))",
    );
    exec_ok(
        &mut s,
        "INSERT INTO t1 VALUES (1, 'a', 10.50), (2, 'b', 20.00), (3, 'a', 30.25)",
    );

    // UNION deduplicates, UNION ALL preserves duplicates, mixed left-to-right UNION deduplicates prior.
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT label FROM t1 WHERE id <= 2 UNION SELECT label FROM t1 WHERE id >= 2 ORDER BY label"
        ),
        vec![
            vec![Value::Text("a".to_owned())],
            vec![Value::Text("b".to_owned())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id FROM t1 WHERE id <= 2 UNION ALL SELECT id FROM t1 WHERE id >= 2 ORDER BY id"
        ),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(2)],
            vec![Value::Int(2)],
            vec![Value::Int(3)],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id FROM t1 WHERE id <= 2
             UNION ALL SELECT id FROM t1 WHERE id = 1
             UNION DISTINCT SELECT id FROM t1 WHERE id = 3
             ORDER BY 1 DESC"
        ),
        vec![
            vec![Value::Int(3)],
            vec![Value::Int(2)],
            vec![Value::Int(1)],
        ]
    );

    // Parenthesized branches with branch-local ORDER BY / LIMIT + outer ORDER BY + LIMIT OFFSET.
    assert_eq!(
        query_rows(
            &mut s,
            "(SELECT id, label FROM t1 ORDER BY id ASC LIMIT 2)
             UNION ALL
             (SELECT id, label FROM t1 ORDER BY id DESC LIMIT 2)
             ORDER BY id ASC LIMIT 3 OFFSET 1"
        ),
        vec![
            vec![Value::Int(2), Value::Text("b".to_owned())],
            vec![Value::Int(2), Value::Text("b".to_owned())],
            vec![Value::Int(3), Value::Text("a".to_owned())],
        ]
    );

    // Column count mismatch -> 1222.
    assert_err_code(&mut s, "SELECT 1, 2 UNION SELECT 3", 1222);

    // EXPLAIN on UNION returns plan rows for branches + UNION RESULT.
    let explain_union = query_rows(
        &mut s,
        "EXPLAIN SELECT id FROM t1 WHERE id = 1 UNION SELECT id FROM t1 WHERE id = 2",
    );
    assert!(
        explain_union.len() >= 2,
        "EXPLAIN UNION should describe branches: {explain_union:?}"
    );

    // CAST & CONVERT comprehensive checks.
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT
                CAST('42' AS SIGNED),
                CAST('-7' AS SIGNED),
                CAST(12.7 AS SIGNED),
                CAST(-12.7 AS SIGNED),
                CAST('99' AS UNSIGNED),
                CONVERT('19.995', DECIMAL(10, 2)),
                CAST(19.995 AS DECIMAL(10, 2))"
        ),
        vec![vec![
            Value::BigInt(42),
            Value::BigInt(-7),
            Value::BigInt(13),
            Value::BigInt(-13),
            Value::UInt(99),
            Value::Decimal(DecimalVal::new(2000, 2)),
            Value::Decimal(DecimalVal::new(2000, 2)),
        ]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT
                CAST(12345 AS CHAR),
                CAST('abcdef' AS CHAR(3)),
                CAST('café!!' AS CHAR(4)),
                CONVERT(NULL, SIGNED),
                CAST(NULL AS CHAR(5)),
                CAST('2.5' AS DOUBLE)"
        ),
        vec![vec![
            Value::Text("12345".to_owned()),
            Value::Text("abc".to_owned()),
            Value::Text("café".to_owned()),
            Value::Null,
            Value::Null,
            Value::float(2.5),
        ]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT
                CAST('2026-12-17' AS DATE),
                CAST('2026-12-17 08:05:01' AS DATE),
                CAST('2026-12-17' AS DATETIME),
                CAST('2026-12-17 08:05:01' AS DATETIME),
                CAST(CAST('2026-12-17' AS DATE) AS SIGNED),
                CAST(CAST('2026-12-17 08:05:01' AS DATETIME) AS SIGNED)"
        ),
        vec![vec![
            Value::Date(parse_date_str("2026-12-17").unwrap()),
            Value::Date(parse_date_str("2026-12-17").unwrap()),
            Value::DateTime(parse_datetime_str("2026-12-17 00:00:00").unwrap()),
            Value::DateTime(parse_datetime_str("2026-12-17 08:05:01").unwrap()),
            Value::BigInt(20_261_217),
            Value::BigInt(20_261_217_080_501),
        ]]
    );

    // A string that is no number is 0 with a warning, as in MySQL 8.4.
    assert_eq!(
        query_scalar(&mut s, "SELECT CAST('not_a_number' AS SIGNED)"),
        Value::BigInt(0)
    );
    // As in MySQL 8.4, a date that cannot be read is NULL with a warning, and a negative integer
    // is read as its two's complement.
    assert_eq!(
        query_scalar(&mut s, "SELECT CAST('2026-02-30' AS DATE)"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CAST(-1 AS UNSIGNED) = 18446744073709551615"),
        Value::BigInt(1)
    );
}

// ============================================================================
// Test 3: Composite PK, Catalog V5 Persistence, TRUNCATE, DROP & AUTO_INC=N
// ============================================================================

#[test]
fn block_b1_composite_pk_drop_truncate_persistence() {
    let dir = TempDirGuard::new("composite_pk_v5");
    {
        let mut s = Session::open(dir.path()).expect("open persistent");

        // Composite PK table + secondary index.
        exec_ok(
            &mut s,
            "CREATE TABLE memberships (
                pad INT NOT NULL DEFAULT 0,
                tenant_id INT NOT NULL,
                user_id VARCHAR(16) NOT NULL,
                role VARCHAR(16) NOT NULL,
                PRIMARY KEY (tenant_id, user_id),
                INDEX idx_role (role)
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO memberships (tenant_id, user_id, role) VALUES
                (1, 'u1', 'admin'),
                (1, 'u2', 'member'),
                (2, 'u1', 'owner')",
        );

        // Duplicate composite PK -> 1062.
        assert_err_code(
            &mut s,
            "INSERT INTO memberships (tenant_id, user_id, role) VALUES (1, 'u1', 'dup')",
            1062,
        );

        // ON DUPLICATE KEY UPDATE on composite PK.
        let (_, _, aff) = exec_ok(
            &mut s,
            "INSERT INTO memberships (tenant_id, user_id, role)
             VALUES (1, 'u1', 'superadmin'), (1, 'u3', 'guest') AS nr
             ON DUPLICATE KEY UPDATE role = nr.role",
        );
        assert_eq!(aff, 3); // 2 for updated row + 1 for inserted row

        // Composite PK prefix scan uses PRIMARY index and matches full-scan oracle.
        let explain_prefix = query_rows(
            &mut s,
            "EXPLAIN SELECT tenant_id, user_id, role FROM memberships WHERE tenant_id = 1",
        );
        assert_eq!(explain_prefix[0][6], Value::Text("PRIMARY".to_owned()));
        let indexed = query_rows(
            &mut s,
            "SELECT tenant_id, user_id, role FROM memberships WHERE tenant_id = 1 ORDER BY user_id",
        );
        s.config_mut().force_full_scan = true;
        let oracle = query_rows(
            &mut s,
            "SELECT tenant_id, user_id, role FROM memberships WHERE tenant_id = 1 ORDER BY user_id",
        );
        s.config_mut().force_full_scan = false;
        assert_eq!(indexed, oracle);
        assert_eq!(indexed.len(), 3);
        assert_eq!(indexed[0][2], Value::Text("superadmin".to_owned()));

        // ALTER TABLE DROP COLUMN on leading non-PK column remaps composite pk_columns.
        exec_ok(&mut s, "ALTER TABLE memberships DROP COLUMN pad");
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT tenant_id, user_id, role FROM memberships WHERE tenant_id = 1 AND user_id = 'u1'"
            ),
            vec![vec![
                Value::Int(1),
                Value::Text("u1".to_owned()),
                Value::Text("superadmin".to_owned()),
            ]]
        );

        // Parent + child tables for FK rejection on TRUNCATE (1701) and DROP (3730) + AUTO_INCREMENT=N.
        exec_ok(
            &mut s,
            "CREATE TABLE parents (
                id INT PRIMARY KEY AUTO_INCREMENT,
                name VARCHAR(16) NOT NULL
            ) AUTO_INCREMENT = 50",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE children (
                id INT PRIMARY KEY AUTO_INCREMENT,
                parent_id INT NOT NULL,
                CONSTRAINT fk_child_parent FOREIGN KEY (parent_id) REFERENCES parents (id) ON DELETE RESTRICT
            )",
        );
        exec_ok(&mut s, "INSERT INTO parents (name) VALUES ('p1'), ('p2')");
        assert_eq!(
            query_rows(&mut s, "SELECT id, name FROM parents ORDER BY id"),
            vec![
                vec![Value::Int(50), Value::Text("p1".to_owned())],
                vec![Value::Int(51), Value::Text("p2".to_owned())],
            ]
        );
        exec_ok(&mut s, "INSERT INTO children (parent_id) VALUES (50)");

        // FK parent cannot be truncated (1701) or dropped alone (3730).
        assert_err_code(&mut s, "TRUNCATE TABLE parents", 1701);
        assert_err_code(&mut s, "DROP TABLE parents", 3730);
        assert_err_code(&mut s, "DROP TABLE no_such_table", 1051);
        exec_ok(&mut s, "DROP TABLE IF EXISTS no_such_table");

        // TRUNCATE child succeeds and resets AUTO_INCREMENT to 1.
        exec_ok(&mut s, "TRUNCATE TABLE children");
        exec_ok(&mut s, "INSERT INTO children (parent_id) VALUES (51)");
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM children"),
            Value::Int(1)
        );

        // Logical SQL dump + import preserves AUTO_INCREMENT=52 after deleting highest id=51.
        exec_ok(&mut s, "DELETE FROM children");
        exec_ok(&mut s, "DELETE FROM parents WHERE id = 51");
        let show_create = query_rows(&mut s, "SHOW CREATE TABLE parents");
        let ddl = match &show_create[0][1] {
            Value::Text(t) => t.clone(),
            other => panic!("expected Text DDL, got {other:?}"),
        };
        assert!(
            ddl.contains("AUTO_INCREMENT=52"),
            "SHOW CREATE TABLE must include AUTO_INCREMENT=52, got: {ddl}"
        );
        let dump_sql = s
            .with_catalog_mut(export_logical_sql)
            .expect("export_logical_sql");
        let mut restored = Session::new();
        import_logical_sql(&mut restored, &dump_sql).expect("import_logical_sql");
        exec_ok(&mut restored, "INSERT INTO parents (name) VALUES ('p3')");
        assert_eq!(
            query_scalar(&mut restored, "SELECT MAX(id) FROM parents"),
            Value::Int(52)
        );

        s.flush().expect("flush before reopen");
        assert!(
            s.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify_integrity before reopen")
                .is_some()
        );
    }

    // Reopen Catalog V5 from disk and verify composite PK, data, and full page reclamation on DROP.
    let mut reopened = Session::open(dir.path()).expect("reopen V5 catalog");
    assert_eq!(
        query_rows(
            &mut reopened,
            "SELECT tenant_id, user_id, role FROM memberships ORDER BY tenant_id, user_id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Text("u1".to_owned()),
                Value::Text("superadmin".to_owned()),
            ],
            vec![
                Value::Int(1),
                Value::Text("u2".to_owned()),
                Value::Text("member".to_owned()),
            ],
            vec![
                Value::Int(1),
                Value::Text("u3".to_owned()),
                Value::Text("guest".to_owned()),
            ],
            vec![
                Value::Int(2),
                Value::Text("u1".to_owned()),
                Value::Text("owner".to_owned()),
            ],
        ]
    );
    // Multi-table DROP child + parent + composite-PK table reclaims every B+ tree & catalog page.
    exec_ok(&mut reopened, "DROP TABLE children, parents, memberships");
    let stats = reopened
        .with_catalog_mut(|c| c.verify_integrity())
        .expect("verify_integrity after drop")
        .expect("persistent stats");
    assert!(stats.tables.is_empty());
    assert_eq!(stats.catalog_pages, 0);
    assert_eq!(stats.free_pages, stats.total_pages - 1);
}

// ============================================================================
// Test 4: ORM Introspection (DESCRIBE, SHOW, INFORMATION_SCHEMA) & Privileges
// ============================================================================

#[test]
fn block_b1_orm_introspection_and_privileges() {
    let dir = TempDirGuard::new("orm_privs");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");

    let acct = AccountStore::new_in_memory("root", "rootpw").expect("init account store");

    let root_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("root".to_owned()),
        ..Default::default()
    };
    let mut root =
        Session::with_shared_catalog(root_cfg, shared.clone()).with_account_store(acct.clone());
    exec_ok(
        &mut root,
        "CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'readpw'",
    );

    exec_ok(
        &mut root,
        "CREATE TABLE public_items (
            tenant_id INT NOT NULL,
            item_id INT NOT NULL,
            title VARCHAR(64) NOT NULL,
            PRIMARY KEY (tenant_id, item_id),
            INDEX idx_title (title)
        )",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE secret_vault (
            id INT PRIMARY KEY AUTO_INCREMENT,
            parent_tenant INT,
            secret VARCHAR(64) NOT NULL
        )",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE item_notes (
            id INT PRIMARY KEY AUTO_INCREMENT,
            vault_id INT NOT NULL,
            CONSTRAINT fk_note_vault FOREIGN KEY (vault_id) REFERENCES secret_vault (id) ON DELETE CASCADE
        )",
    );
    exec_ok(
        &mut root,
        "GRANT SELECT, UPDATE ON appdb.public_items TO 'reader'@'127.0.0.1'",
    );
    exec_ok(
        &mut root,
        "INSERT INTO public_items VALUES (1, 10, 'widget')",
    );

    // 1. DESCRIBE / SHOW FULL COLUMNS / SHOW INDEXES / SHOW DATABASES.
    let desc_rows = query_rows(&mut root, "DESCRIBE public_items");
    assert_eq!(desc_rows.len(), 3);
    assert_eq!(desc_rows[0][0], Value::Text("tenant_id".to_owned()));
    assert_eq!(desc_rows[0][3], Value::Text("PRI".to_owned()));
    assert_eq!(desc_rows[1][3], Value::Text("PRI".to_owned()));
    assert_eq!(desc_rows[2][3], Value::Text("MUL".to_owned()));

    let like_cols = query_rows(&mut root, "SHOW COLUMNS FROM public_items LIKE 't%'");
    assert_eq!(like_cols.len(), 2);

    let full_cols = query_rows(&mut root, "SHOW FULL COLUMNS FROM public_items");
    assert_eq!(full_cols[0].len(), 9);
    assert_eq!(full_cols[0][2], Value::Null); // INT collation NULL
    assert_eq!(full_cols[2][2], Value::Text("utf8mb4_bin".to_owned())); // VARCHAR collation

    let idx_rows = query_rows(&mut root, "SHOW INDEXES FROM public_items");
    assert_eq!(idx_rows.len(), 3); // PRIMARY(1), PRIMARY(2), idx_title(1)
    assert_eq!(idx_rows[0][2], Value::Text("PRIMARY".to_owned()));
    assert_eq!(idx_rows[1][3], Value::BigInt(2));
    assert_eq!(idx_rows[2][2], Value::Text("idx_title".to_owned()));

    let dbs = query_rows(&mut root, "SHOW DATABASES");
    assert_eq!(
        dbs,
        vec![
            vec![Value::Text("information_schema".to_owned())],
            vec![Value::Text("performance_schema".to_owned())],
            vec![Value::Text("appdb".to_owned())],
        ]
    );

    // 2. All 7 INFORMATION_SCHEMA virtual tables + JOIN across them.
    assert_eq!(
        query_rows(
            &mut root,
            "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA ORDER BY SCHEMA_NAME"
        ),
        vec![
            vec![Value::Text("appdb".to_owned())],
            vec![Value::Text("information_schema".to_owned())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut root,
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES
             WHERE TABLE_SCHEMA = 'appdb' ORDER BY TABLE_NAME"
        ),
        vec![
            vec![Value::Text("item_notes".to_owned())],
            vec![Value::Text("public_items".to_owned())],
            vec![Value::Text("secret_vault".to_owned())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut root,
            "SELECT c.TABLE_NAME, c.CONSTRAINT_NAME, r.DELETE_RULE, k.REFERENCED_TABLE_NAME
             FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS c
             JOIN INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS r
               ON r.CONSTRAINT_NAME = c.CONSTRAINT_NAME
             JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE k
               ON k.CONSTRAINT_NAME = c.CONSTRAINT_NAME AND k.TABLE_NAME = c.TABLE_NAME
             WHERE c.TABLE_SCHEMA = 'appdb' AND c.CONSTRAINT_TYPE = 'FOREIGN KEY'"
        ),
        vec![vec![
            Value::Text("item_notes".to_owned()),
            Value::Text("fk_note_vault".to_owned()),
            Value::Text("CASCADE".to_owned()),
            Value::Text("secret_vault".to_owned()),
        ]]
    );
    assert_eq!(
        query_scalar(
            &mut root,
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS
             WHERE TABLE_SCHEMA = 'appdb' AND TABLE_NAME = 'public_items'"
        ),
        Value::BigInt(3)
    );
    assert_eq!(
        query_scalar(
            &mut root,
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
             WHERE TABLE_SCHEMA = 'appdb' AND TABLE_NAME = 'public_items'"
        ),
        Value::BigInt(3)
    );

    // 3. Privilege filtering & denial for restricted `reader` user.
    let reader_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("reader".to_owned()),
        ..Default::default()
    };
    let mut reader = Session::with_shared_catalog(reader_cfg, shared).with_account_store(acct);

    // Reader only sees `public_items` in INFORMATION_SCHEMA.TABLES (secret_vault & item_notes hidden).
    assert_eq!(
        query_rows(
            &mut reader,
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'appdb'"
        ),
        vec![vec![Value::Text("public_items".to_owned())]]
    );
    // Even inside UPDATE WHERE subquery, INFORMATION_SCHEMA hides `secret_vault`!
    let (_, changed_secret_probe, _) = exec_ok(
        &mut reader,
        "UPDATE public_items SET title = 'leaked'
         WHERE EXISTS (
            SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 'secret_vault'
         )",
    );
    assert_eq!(changed_secret_probe, 0);

    // Direct/subquery/introspection/DDL access to ungranted tables is denied with 1142.
    assert_err_code(
        &mut reader,
        "SELECT * FROM public_items WHERE tenant_id IN (SELECT id FROM secret_vault)",
        1142,
    );
    assert_err_code(&mut reader, "DESCRIBE secret_vault", 1142);
    assert_err_code(&mut reader, "SHOW INDEXES FROM secret_vault", 1142);
    assert_err_code(&mut reader, "DROP TABLE public_items", 1142);
    assert_err_code(&mut reader, "TRUNCATE TABLE public_items", 1142);
}

// ============================================================================
// Test 5: Wire Protocol & Binary Prepared Statements for Block B1
// ============================================================================

struct WireClient {
    stream: TcpStream,
}

impl WireClient {
    fn connect(port: u16, user: &str, password: &str, db: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("set write timeout");

        let (seq, hs) = read_packet(&mut stream, 1024 * 1024)
            .expect("read handshake")
            .expect("handshake eof");
        assert_eq!(seq, 0);
        assert_eq!(hs[0], 10);
        let ver_end = hs[1..].iter().position(|&b| b == 0).unwrap() + 1;
        let p = ver_end + 1 + 4; // skip NUL + conn_id
        let mut nonce = Vec::with_capacity(20);
        nonce.extend_from_slice(&hs[p..p + 8]);
        let p = p + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce.extend_from_slice(&hs[p..p + 12]);

        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        let nonce_arr: [u8; 20] = nonce.try_into().expect("20-byte nonce");
        let scramble = compute_caching_sha2_scramble(password, &nonce_arr);
        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        write_lenenc_int(&mut resp, scramble.len() as u64);
        resp.extend_from_slice(&scramble);
        resp.extend_from_slice(db.as_bytes());
        resp.push(0);
        resp.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        resp.push(0);

        write_packet(&mut stream, 1, &resp).expect("write handshake resp");
        stream.flush().expect("flush handshake");
        let (_, pkt) = read_packet(&mut stream, 1024 * 1024)
            .expect("read auth reply")
            .expect("auth eof");
        if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
            let (_, ok) = read_packet(&mut stream, 1024 * 1024)
                .expect("read auth ok")
                .expect("auth ok eof");
            assert_eq!(ok[0], 0x00, "expected OK after fast auth");
        } else {
            assert_eq!(pkt[0], 0x00, "expected OK packet on auth, got {pkt:?}");
        }
        Self { stream }
    }

    fn query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, u16> {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write COM_QUERY");
        self.stream.flush().expect("flush COM_QUERY");

        let (_, first) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("read query reply")
            .expect("query eof");
        match first[0] {
            0x00 => Ok(Vec::new()),
            0xFF => Err(u16::from_le_bytes([first[1], first[2]])),
            _ => {
                let mut fpos = 0usize;
                let col_count = read_lenenc_int(&first, &mut fpos).expect("col count");
                for _ in 0..col_count {
                    let _ = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("read col def")
                        .expect("col def eof");
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("read row/eof")
                        .expect("row eof");
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        break;
                    }
                    let mut pos = 0usize;
                    let mut row = Vec::with_capacity(col_count as usize);
                    for _ in 0..col_count {
                        if pkt[pos] == 0xFB {
                            pos += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&pkt, &mut pos).expect("cell len") as usize;
                            let cell =
                                String::from_utf8(pkt[pos..pos + len].to_vec()).expect("utf8 cell");
                            pos += len;
                            row.push(Some(cell));
                        }
                    }
                    rows.push(row);
                }
                Ok(rows)
            }
        }
    }

    fn prepare(&mut self, sql: &str) -> Result<(u32, u16, u16), u16> {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_STMT_PREPARE);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write COM_STMT_PREPARE");
        self.stream.flush().expect("flush prepare");

        let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("read prepare reply")
            .expect("prepare eof");
        if pkt[0] == 0xFF {
            return Err(u16::from_le_bytes([pkt[1], pkt[2]]));
        }
        assert_eq!(pkt[0], 0x00);
        let stmt_id = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
        let num_cols = u16::from_le_bytes([pkt[5], pkt[6]]);
        let num_params = u16::from_le_bytes([pkt[7], pkt[8]]);
        for _ in 0..num_params {
            let _ = read_packet(&mut self.stream, 1024 * 1024)
                .expect("read param def")
                .expect("param eof");
        }
        for _ in 0..num_cols {
            let _ = read_packet(&mut self.stream, 1024 * 1024)
                .expect("read col def")
                .expect("col eof");
        }
        Ok((stmt_id, num_cols, num_params))
    }

    fn execute_str_and_i64_params(
        &mut self,
        stmt_id: u32,
        params: &[WireParam<'_>],
    ) -> Result<Vec<Vec<Option<String>>>, u16> {
        let mut payload = Vec::new();
        payload.push(COM_STMT_EXECUTE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        payload.push(0); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iteration count
        if !params.is_empty() {
            let null_bytes = params.len().div_ceil(8);
            payload.extend(std::iter::repeat_n(0u8, null_bytes));
            payload.push(1); // new_params_bind_flag
            for p in params {
                match p {
                    WireParam::I64(_) => payload.extend_from_slice(&[MYSQL_TYPE_LONGLONG, 0]),
                    WireParam::Str(_) => payload.extend_from_slice(&[MYSQL_TYPE_VAR_STRING, 0]),
                }
            }
            for p in params {
                match p {
                    WireParam::I64(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    WireParam::Str(s) => write_lenenc_str(&mut payload, s.as_bytes()),
                }
            }
        }
        write_packet(&mut self.stream, 0, &payload).expect("write COM_STMT_EXECUTE");
        self.stream.flush().expect("flush execute");

        let (_, first) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("read execute reply")
            .expect("execute eof");
        match first[0] {
            0x00 => Ok(Vec::new()),
            0xFF => Err(u16::from_le_bytes([first[1], first[2]])),
            _ => {
                let mut fpos = 0usize;
                let col_count = read_lenenc_int(&first, &mut fpos).expect("col count");
                let mut col_types = Vec::with_capacity(col_count as usize);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("read col def")
                        .expect("col def eof");
                    let mut p = 0usize;
                    for _ in 0..6 {
                        let l = read_lenenc_int(&col_pkt, &mut p).expect("str len") as usize;
                        p += l;
                    }
                    // next_len (1) + charset (2) + col_len (4) + col_type (1)
                    col_types.push(col_pkt[p + 1 + 2 + 4]);
                }
                let mut rows = Vec::new();
                let null_bitmap_len = (col_count as usize + 9) / 8;
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("read bin row")
                        .expect("bin row eof");
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        break;
                    }
                    assert_eq!(pkt[0], 0x00, "binary row header must be 0x00");
                    let bitmap = &pkt[1..1 + null_bitmap_len];
                    let mut pos = 1 + null_bitmap_len;
                    let mut row = Vec::with_capacity(col_count as usize);
                    for (idx, &ct) in col_types.iter().enumerate() {
                        let bit_idx = idx + 2;
                        if (bitmap[bit_idx / 8] & (1 << (bit_idx % 8))) != 0 {
                            row.push(None);
                            continue;
                        }
                        match ct {
                            0x03 => {
                                let v = i32::from_le_bytes(pkt[pos..pos + 4].try_into().unwrap());
                                pos += 4;
                                row.push(Some(v.to_string()));
                            }
                            0x08 => {
                                let v = i64::from_le_bytes(pkt[pos..pos + 8].try_into().unwrap());
                                pos += 8;
                                row.push(Some(v.to_string()));
                            }
                            _ => {
                                let len =
                                    read_lenenc_int(&pkt, &mut pos).expect("bin str len") as usize;
                                let s = String::from_utf8(pkt[pos..pos + len].to_vec())
                                    .expect("utf8 bin str");
                                pos += len;
                                row.push(Some(s));
                            }
                        }
                    }
                    rows.push(row);
                }
                Ok(rows)
            }
        }
    }

    fn close_stmt(&mut self, stmt_id: u32) {
        let mut payload = Vec::with_capacity(5);
        payload.push(COM_STMT_CLOSE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write COM_STMT_CLOSE");
        self.stream.flush().expect("flush close");
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

enum WireParam<'a> {
    I64(i64),
    Str(&'a str),
}

#[test]
fn block_b1_wire_protocol_and_prepared_statements() {
    let dir = TempDirGuard::new("wire_b1");
    let shared = SharedCatalog::open(dir.path()).expect("open shared catalog");
    let mut server = LoopbackServer::bind_with_catalog(
        ServerConfig::new(0, "b1user", "b1password", "b1db"),
        shared,
    )
    .expect("bind loopback server");
    let mut client = WireClient::connect(server.port(), "b1user", "b1password", "b1db");

    client
        .query(
            "CREATE TABLE accounts (
                tenant_id INT NOT NULL,
                acct_code VARCHAR(16) NOT NULL,
                balance DECIMAL(10, 2) NOT NULL,
                PRIMARY KEY (tenant_id, acct_code)
            )",
        )
        .expect("create accounts");
    client
        .query("INSERT INTO accounts VALUES (1, 'A', 100.00), (1, 'B', 250.50), (2, 'A', 50.00)")
        .expect("seed accounts");

    // 1. Binary prepared UNION with bound parameters across branches.
    let (u_stmt, u_cols, u_params) = client
        .prepare(
            "SELECT tenant_id, acct_code FROM accounts WHERE tenant_id = ?
             UNION
             SELECT tenant_id, acct_code FROM accounts WHERE acct_code = ?
             ORDER BY tenant_id, acct_code",
        )
        .expect("prepare union");
    assert_eq!(u_cols, 2);
    assert_eq!(u_params, 2);
    let u_rows = client
        .execute_str_and_i64_params(u_stmt, &[WireParam::I64(1), WireParam::Str("A")])
        .expect("exec prepared union");
    assert_eq!(
        u_rows,
        vec![
            vec![Some("1".to_owned()), Some("A".to_owned())],
            vec![Some("1".to_owned()), Some("B".to_owned())],
            vec![Some("2".to_owned()), Some("A".to_owned())],
        ]
    );
    client.close_stmt(u_stmt);

    // 2. Binary prepared CAST + INFORMATION_SCHEMA query.
    let (c_stmt, c_cols, c_params) = client
        .prepare("SELECT CAST(? AS DECIMAL(10, 2)), CAST(? AS CHAR(3))")
        .expect("prepare cast");
    assert_eq!(c_cols, 2);
    assert_eq!(c_params, 2);
    let c_rows = client
        .execute_str_and_i64_params(c_stmt, &[WireParam::Str("77.885"), WireParam::Str("hello")])
        .expect("exec prepared cast");
    assert_eq!(
        c_rows,
        vec![vec![Some("77.89".to_owned()), Some("hel".to_owned())]]
    );
    client.close_stmt(c_stmt);

    let (is_stmt, _, _) = client
        .prepare(
            "SELECT COLUMN_NAME, COLUMN_KEY FROM INFORMATION_SCHEMA.COLUMNS
             WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
        )
        .expect("prepare information_schema");
    let is_rows = client
        .execute_str_and_i64_params(
            is_stmt,
            &[WireParam::Str("b1db"), WireParam::Str("accounts")],
        )
        .expect("exec information_schema");
    assert_eq!(
        is_rows,
        vec![
            vec![Some("tenant_id".to_owned()), Some("PRI".to_owned())],
            vec![Some("acct_code".to_owned()), Some("PRI".to_owned())],
            vec![Some("balance".to_owned()), Some(String::new())],
        ]
    );
    client.close_stmt(is_stmt);

    // 3. Negative COM_STMT_PREPARE errors (1222 UNION mismatch, 1248 derived without alias).
    assert_eq!(client.prepare("SELECT 1, 2 UNION SELECT 3"), Err(1222));
    assert_eq!(client.prepare("SELECT * FROM (SELECT 1)"), Err(1248));

    // 3b. Prepared scalar subquery projecting a bound string must NOT turn text into 0!
    let (sq_stmt, sq_cols, sq_params) = client
        .prepare("SELECT (SELECT ?)")
        .expect("prepare scalar subquery param");
    assert_eq!(sq_cols, 1);
    assert_eq!(sq_params, 1);
    let sq_rows = client
        .execute_str_and_i64_params(sq_stmt, &[WireParam::Str("hello_subquery")])
        .expect("exec scalar subquery param");
    assert_eq!(sq_rows, vec![vec![Some("hello_subquery".to_owned())]]);
    client.close_stmt(sq_stmt);

    // 4. DESCRIBE, TRUNCATE, and DROP TABLE over wire.
    let desc = client.query("DESCRIBE accounts").expect("describe");
    assert_eq!(desc.len(), 3);
    client.query("TRUNCATE TABLE accounts").expect("truncate");
    assert_eq!(
        client
            .query("SELECT COUNT(*) FROM accounts")
            .expect("count"),
        vec![vec![Some("0".to_owned())]]
    );
    client.query("DROP TABLE accounts").expect("drop");
    assert_eq!(
        client
            .query("SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'b1db'")
            .expect("list tables"),
        Vec::<Vec<Option<String>>>::new()
    );

    client.quit();
    server.shutdown();
}

#[test]
fn block_b1_pr5_review_regressions() {
    // 1. Correlated UNION with outer column referenced ONLY in final ORDER BY (disk-backed scan).
    let dir_u = TempDirGuard::new("corr_union_ob");
    {
        let mut s = Session::open(dir_u.path()).expect("open");
        exec_ok(
            &mut s,
            "CREATE TABLE flags (id INT PRIMARY KEY, flip INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO flags VALUES (1, 0), (2, 1)");
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT f.id,
                        (SELECT 10 AS v UNION SELECT 20 AS v
                         ORDER BY CASE WHEN f.flip = 1 THEN -v ELSE v END LIMIT 1) AS picked
                 FROM flags f ORDER BY f.id"
            ),
            vec![
                vec![Value::Int(1), Value::BigInt(10)],
                vec![Value::Int(2), Value::BigInt(20)],
            ]
        );
    }

    // 2. EXISTS skips unused projection expression evaluation (tableless & table-backed),
    //    while still rejecting unknown columns at validation time.
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE t_ex (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO t_ex VALUES (1)");
    assert_eq!(
        query_scalar(&mut s, "SELECT EXISTS (SELECT CAST('not_a_num' AS SIGNED))"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT EXISTS (SELECT CAST('not_a_num' AS SIGNED) FROM t_ex)"
        ),
        Value::BigInt(1)
    );
    assert_err_code(&mut s, "SELECT EXISTS (SELECT no_such_col FROM t_ex)", 1054);

    // 3. UNION combining DATE with bare NULL preserves Value::Date in both orders.
    exec_ok(&mut s, "CREATE TABLE ev (id INT PRIMARY KEY, d DATE)");
    exec_ok(&mut s, "INSERT INTO ev VALUES (1, '2026-12-17')");
    let d_val = Value::Date(parse_date_str("2026-12-17").unwrap());
    assert_eq!(
        query_rows(&mut s, "SELECT d FROM ev UNION SELECT NULL ORDER BY d"),
        vec![vec![Value::Null], vec![d_val.clone()]]
    );
    assert_eq!(
        query_rows(&mut s, "SELECT NULL AS d UNION SELECT d FROM ev ORDER BY d"),
        vec![vec![Value::Null], vec![d_val]]
    );

    // 4. Deeply nested scalar subqueries plan in O(d) (12 levels deep completes instantly).
    let mut nested = String::from("1");
    for _ in 0..12 {
        nested = format!("(SELECT {nested})");
    }
    assert_eq!(
        query_scalar(&mut s, &format!("SELECT {nested}")),
        Value::BigInt(1)
    );

    // 5. Case-variant table names in DROP TABLE must not leave orphaned foreign keys.
    exec_ok(&mut s, "CREATE TABLE Parent (id INT PRIMARY KEY)");
    exec_ok(
        &mut s,
        "CREATE TABLE child (id INT PRIMARY KEY, pid INT, CONSTRAINT fk_c_p FOREIGN KEY (pid) REFERENCES Parent (id))",
    );
    exec_ok(&mut s, "CREATE TABLE Child (id INT PRIMARY KEY)");
    // Dropping Parent + Child leaves surviving `child` referencing Parent -> MUST fail with 3730!
    assert_err_code(&mut s, "DROP TABLE Parent, Child", 3730);
    // Dropping Parent + child + Child together succeeds cleanly.
    exec_ok(&mut s, "DROP TABLE Parent, child, Child");

    // 6. Foreign keys must NOT expose hidden parent metadata in INFORMATION_SCHEMA.
    let dir_sec = TempDirGuard::new("fk_hide_parent");
    let shared_sec = SharedCatalog::open(dir_sec.path()).expect("open shared");
    let acct = AccountStore::new_in_memory("root", "rootpw").expect("acct");
    let root_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("root".to_owned()),
        ..Default::default()
    };
    let mut root =
        Session::with_shared_catalog(root_cfg, shared_sec.clone()).with_account_store(acct.clone());
    exec_ok(
        &mut root,
        "CREATE TABLE hidden_parent (secret_pk INT PRIMARY KEY)",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE visible_child (
            id INT PRIMARY KEY,
            pid INT,
            CONSTRAINT fk_vis_hid FOREIGN KEY (pid) REFERENCES hidden_parent (secret_pk)
        )",
    );
    exec_ok(
        &mut root,
        "CREATE USER 'child_only'@'127.0.0.1' IDENTIFIED BY 'pw'",
    );
    exec_ok(
        &mut root,
        "GRANT SELECT ON appdb.visible_child TO 'child_only'@'127.0.0.1'",
    );
    let child_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("child_only".to_owned()),
        ..Default::default()
    };
    let mut child_sess =
        Session::with_shared_catalog(child_cfg, shared_sec).with_account_store(acct);
    assert!(
        query_rows(
            &mut child_sess,
            "SELECT REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
             FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE
             WHERE TABLE_SCHEMA = 'appdb' AND REFERENCED_TABLE_NAME IS NOT NULL"
        )
        .is_empty()
    );
    assert!(
        query_rows(
            &mut child_sess,
            "SELECT REFERENCED_TABLE_NAME FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS
             WHERE CONSTRAINT_SCHEMA = 'appdb'"
        )
        .is_empty()
    );

    // 7. Large persistent table (>1,100 pages, exceeding DEFAULT_MAX_TX_DIRTY_PAGES=1024)
    //    truncates and drops cleanly with ZERO leaked pages on SharedCatalog!
    let dir_big = TempDirGuard::new("big_drop_trunc");
    let shared_big = SharedCatalog::open(dir_big.path()).expect("open big shared");
    let mut big_sess = Session::with_shared_catalog(
        SessionConfig {
            max_sql_bytes: 64 * 1024,
            ..Default::default()
        },
        shared_big.clone(),
    );
    exec_ok(
        &mut big_sess,
        "CREATE TABLE big_blobs (id INT PRIMARY KEY AUTO_INCREMENT, payload TEXT NOT NULL)",
    );
    let blob_24k = "x".repeat(24 * 1024);
    let insert_sql = format!("INSERT INTO big_blobs (payload) VALUES ('{blob_24k}')");
    // 400 rows * ~3 overflow pages each (8 KiB pages) => ~1,210+ pages (> 1,024 tx dirty cap!).
    for _ in 0..400 {
        exec_ok(&mut big_sess, &insert_sql);
    }
    let stats_before = shared_big
        .lock()
        .verify_integrity()
        .expect("integrity before truncate")
        .expect("persistent");
    assert!(
        stats_before.total_pages > 1100,
        "expected >1,100 pages to exceed 1,024 dirty cap, got {}",
        stats_before.total_pages
    );
    exec_ok(&mut big_sess, "TRUNCATE TABLE big_blobs");
    assert_eq!(
        query_scalar(&mut big_sess, "SELECT COUNT(*) FROM big_blobs"),
        Value::BigInt(0)
    );
    let stats_after_trunc = shared_big
        .lock()
        .verify_integrity()
        .expect("integrity after truncate")
        .expect("persistent");
    assert_eq!(stats_after_trunc.tables["big_blobs"].entry_count, 0);

    for _ in 0..400 {
        exec_ok(&mut big_sess, &insert_sql);
    }
    exec_ok(&mut big_sess, "DROP TABLE big_blobs");
    let stats_after_drop = shared_big
        .lock()
        .verify_integrity()
        .expect("integrity after drop")
        .expect("persistent");
    assert!(stats_after_drop.tables.is_empty());
    assert_eq!(stats_after_drop.catalog_pages, 0);
    assert_eq!(
        stats_after_drop.free_pages,
        stats_after_drop.total_pages - 1
    );
}
