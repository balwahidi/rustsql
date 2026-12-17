#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use rustsql::auth::AccountStore;
use rustsql::binary_proto::{COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_INIT_DB, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
};
use rustsql::storage::pager::DB_FILE_NAME;
use rustsql::{
    Catalog, LoopbackServer, MYSQL_TYPE_LONG, QueryOutput, ServerConfig, Session, SessionConfig,
    SharedCatalog, Value, backup_data_dir, export_logical_sql, import_logical_sql, integrity_check,
    restore_backup, status_report, verify_backup,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_b4_{tag}_{}_{seq}",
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

fn query_cols_and_rows(session: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16, expected_sqlstate: &str) {
    let err = session
        .execute_one(sql)
        .expect_err(&format!("expected error {expected_errno} for: {sql}"));
    assert_eq!(
        err.errno, expected_errno,
        "wrong errno for `{sql}`: got {} ({})",
        err.errno, err.message
    );
    assert_eq!(
        err.sqlstate, expected_sqlstate,
        "wrong sqlstate for `{sql}`: got {} ({})",
        err.sqlstate, err.message
    );
}

// ============================================================================
// 1. Database DDL, Session State, Warnings & Errors across All Backends
// ============================================================================

#[test]
fn block_b4_database_ddl_session_and_errors_all_backends() {
    fn run_suite(s: &mut Session, label: &str) {
        // Default DB is initially selected.
        assert_eq!(
            query_rows(s, "SELECT DATABASE(), SCHEMA()"),
            vec![vec![
                Value::Text("default".into()),
                Value::Text("default".into()),
            ]],
            "{label}: initial DATABASE()/SCHEMA()"
        );

        // CREATE DATABASE & CREATE SCHEMA
        assert_eq!(exec_ok(s, "CREATE DATABASE alpha").2, 1);
        assert_eq!(exec_ok(s, "CREATE SCHEMA beta").2, 1);

        // Duplicate errors (exact and case-insensitive) -> 1007 / HY000
        assert_err_code(s, "CREATE DATABASE alpha", 1007, "HY000");
        assert_err_code(s, "CREATE SCHEMA ALPHA", 1007, "HY000");

        // IF NOT EXISTS succeeds with Note 1007 warning
        assert_eq!(exec_ok(s, "CREATE DATABASE IF NOT EXISTS alpha").2, 1);
        assert_eq!(s.last_warnings().len(), 1, "{label}: expected 1007 warning");
        assert_eq!(s.last_warnings()[0].code, 1007);

        // Reserved information_schema rejected with 1044 / 42000; >64 chars rejected with 1102
        assert_err_code(s, "CREATE DATABASE information_schema", 1044, "42000");
        assert_err_code(s, "DROP DATABASE INFORMATION_SCHEMA", 1044, "42000");
        let long_db = format!("CREATE DATABASE {}", "a".repeat(65));
        assert_err_code(s, &long_db, 1102, "42000");

        // SHOW DATABASES / SHOW SCHEMAS [LIKE]
        let dbs = query_rows(s, "SHOW DATABASES");
        assert_eq!(
            dbs,
            vec![
                vec![Value::Text("information_schema".into())],
                vec![Value::Text("alpha".into())],
                vec![Value::Text("beta".into())],
                vec![Value::Text("default".into())],
            ],
            "{label}: SHOW DATABASES"
        );
        assert_eq!(
            query_rows(s, "SHOW SCHEMAS LIKE 'b%'"),
            vec![vec![Value::Text("beta".into())]],
            "{label}: SHOW SCHEMAS LIKE"
        );

        // USE db (case-insensitive) & unknown DB -> 1049 / 42000
        exec_ok(s, "USE alpha");
        assert_eq!(
            query_rows(s, "SELECT DATABASE()"),
            vec![vec![Value::Text("alpha".into())]]
        );
        assert_err_code(s, "USE missing_db", 1049, "42000");
        assert_eq!(
            query_rows(s, "SELECT DATABASE()"),
            vec![vec![Value::Text("alpha".into())]],
            "{label}: failed USE must preserve current DB"
        );
        exec_ok(s, "USE BETA");
        assert_eq!(
            query_rows(s, "SELECT DATABASE()"),
            vec![vec![Value::Text("beta".into())]]
        );

        // Create two tables in beta and one in alpha
        exec_ok(s, "CREATE TABLE t1 (id INT PRIMARY KEY)");
        exec_ok(s, "CREATE TABLE t2 (id INT PRIMARY KEY)");
        exec_ok(
            s,
            "CREATE TABLE alpha.keep_me (id INT PRIMARY KEY, v VARCHAR(16))",
        );
        exec_ok(s, "INSERT INTO alpha.keep_me VALUES (1, 'alive')");

        // DDL implicitly commits an active transaction before creating/dropping a DB.
        exec_ok(s, "BEGIN");
        exec_ok(
            s,
            "INSERT INTO alpha.keep_me VALUES (2, 'committed_by_ddl')",
        );
        exec_ok(s, "CREATE DATABASE temp_db");
        exec_ok(s, "DROP DATABASE temp_db");
        assert_eq!(
            query_rows(s, "SELECT id, v FROM alpha.keep_me ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("alive".into())],
                vec![Value::Int(2), Value::Text("committed_by_ddl".into())],
            ],
            "{label}: DDL implicitly commits active tx"
        );

        // DROP DATABASE errors & IF EXISTS
        assert_err_code(s, "DROP DATABASE missing_db", 1008, "HY000");
        assert_eq!(exec_ok(s, "DROP DATABASE IF EXISTS missing_db").2, 0);
        assert_eq!(s.last_warnings().len(), 1);
        assert_eq!(s.last_warnings()[0].code, 1008);

        // DROP DATABASE on currently selected DB (`beta` with 2 tables):
        // affected_rows == 2, DATABASE() becomes NULL, unqualified ops -> 1046 / 3D000,
        // qualified ops on `alpha.keep_me` still succeed!
        assert_eq!(exec_ok(s, "DROP SCHEMA beta").2, 2);
        assert_eq!(
            query_rows(s, "SELECT DATABASE(), SCHEMA()"),
            vec![vec![Value::Null, Value::Null]],
            "{label}: dropping active DB clears DATABASE()"
        );
        assert_err_code(s, "SELECT * FROM t1", 1046, "3D000");
        assert_err_code(s, "INSERT INTO t1 VALUES (1)", 1046, "3D000");
        assert_err_code(s, "UPDATE t1 SET id = 2", 1046, "3D000");
        assert_err_code(s, "DELETE FROM t1", 1046, "3D000");
        assert_err_code(s, "CREATE TABLE orphan (id INT PRIMARY KEY)", 1046, "3D000");
        assert_err_code(s, "DROP TABLE t1", 1046, "3D000");
        assert_err_code(s, "SHOW TABLES", 1046, "3D000");
        assert_err_code(s, "DESCRIBE t1", 1046, "3D000");

        // Qualified operations still succeed with no active DB!
        exec_ok(s, "INSERT INTO alpha.keep_me VALUES (3, 'no_active_db')");
        assert_eq!(
            query_rows(s, "SELECT id, v FROM alpha.keep_me ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("alive".into())],
                vec![Value::Int(2), Value::Text("committed_by_ddl".into())],
                vec![Value::Int(3), Value::Text("no_active_db".into())],
            ]
        );
    }

    // 1. InMemory
    let mut mem = Session::new();
    run_suite(&mut mem, "in_memory");

    // 2. Persistent Owned + Reopen + verify_integrity + drop ALL DBs persistence
    let pdir = TempDirGuard::new("ddl_persist");
    {
        let mut p = Session::open(pdir.path()).expect("open persistent");
        run_suite(&mut p, "persistent");
        assert!(
            p.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify")
                .is_some()
        );
    }
    {
        let mut p = Session::open(pdir.path()).expect("reopen persistent");
        assert_eq!(
            query_rows(&mut p, "SHOW DATABASES"),
            vec![
                vec![Value::Text("information_schema".into())],
                vec![Value::Text("alpha".into())],
                vec![Value::Text("default".into())],
            ]
        );
        assert_eq!(
            query_rows(&mut p, "SELECT id, v FROM alpha.keep_me ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("alive".into())],
                vec![Value::Int(2), Value::Text("committed_by_ddl".into())],
                vec![Value::Int(3), Value::Text("no_active_db".into())],
            ]
        );
        // Drop ALL remaining databases and verify empty DB set survives reopen (no phantom `default`!).
        exec_ok(&mut p, "DROP DATABASE alpha");
        exec_ok(&mut p, "DROP DATABASE `default`");
        assert!(
            p.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify empty")
                .is_some()
        );
    }
    {
        let mut p = Session::open(pdir.path()).expect("reopen after dropping all DBs");
        assert_eq!(
            query_rows(&mut p, "SELECT DATABASE()"),
            vec![vec![Value::Null]]
        );
        assert_eq!(
            query_rows(&mut p, "SHOW DATABASES"),
            vec![vec![Value::Text("information_schema".into())]]
        );
        assert_err_code(&mut p, "CREATE TABLE x (id INT PRIMARY KEY)", 1046, "3D000");
    }

    // 3. SharedCatalog (persistent) + Reopen + verify_integrity
    let sdir = TempDirGuard::new("ddl_shared");
    {
        let sc = SharedCatalog::open(sdir.path()).expect("open shared");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        run_suite(&mut s, "shared_persistent");
        sc.flush().expect("flush shared");
        assert!(sc.lock().verify_integrity().expect("verify").is_some());
    }
    {
        let sc2 = SharedCatalog::open(sdir.path()).expect("reopen shared");
        let mut s2 = Session::with_shared_catalog(SessionConfig::default(), sc2.clone());
        assert_eq!(
            query_rows(&mut s2, "SELECT id, v FROM alpha.keep_me ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("alive".into())],
                vec![Value::Int(2), Value::Text("committed_by_ddl".into())],
                vec![Value::Int(3), Value::Text("no_active_db".into())],
            ]
        );
        assert!(sc2.lock().verify_integrity().expect("verify").is_some());
    }
}

// ============================================================================
// 2. Same Table Name Isolation, Auto-Inc, Tx Write-Buf & Concurrent Row Locks
// ============================================================================

#[test]
fn block_b4_same_table_name_isolation_and_concurrent_locks() {
    fn run_isolation(s: &mut Session, label: &str) {
        exec_ok(s, "CREATE DATABASE db1");
        exec_ok(s, "CREATE DATABASE db2");

        // Identical table name `users` and identical index name `idx_tag` in both DBs!
        exec_ok(
            s,
            "CREATE TABLE db1.users (\
                id INT PRIMARY KEY AUTO_INCREMENT, \
                email VARCHAR(64) UNIQUE, \
                tag VARCHAR(32) NOT NULL\
            )",
        );
        exec_ok(
            s,
            "CREATE TABLE db2.users (\
                id INT PRIMARY KEY AUTO_INCREMENT, \
                email VARCHAR(64) UNIQUE, \
                role VARCHAR(32) NOT NULL\
            )",
        );
        exec_ok(s, "CREATE INDEX idx_tag ON db1.users (tag)");
        exec_ok(s, "CREATE INDEX idx_tag ON db2.users (role)");

        // Insert 3 rows into db1.users -> auto_inc advances to 4 ONLY for db1.users
        exec_ok(
            s,
            "INSERT INTO db1.users (email, tag) VALUES \
             ('shared@x', 'd1-a'), ('b@x', 'd1-b'), ('c@x', 'd1-c')",
        );
        // Insert 1 row into db2.users with SAME email ('shared@x') -> must get id=1 (zero collision!)
        exec_ok(
            s,
            "INSERT INTO db2.users (email, role) VALUES ('shared@x', 'admin')",
        );
        assert_eq!(
            query_rows(s, "SELECT id, email, role FROM db2.users ORDER BY id"),
            vec![vec![
                Value::Int(1),
                Value::Text("shared@x".into()),
                Value::Text("admin".into()),
            ]],
            "{label}: db2.users must have independent auto_inc and unique namespace"
        );

        // Savepoint + partial rollback on db1.users must NOT disturb db2.users!
        exec_ok(s, "BEGIN");
        exec_ok(s, "UPDATE db2.users SET role = 'superadmin' WHERE id = 1");
        exec_ok(s, "SAVEPOINT sp1");
        exec_ok(s, "UPDATE db1.users SET tag = 'mutated' WHERE id = 1");
        exec_ok(s, "DELETE FROM db1.users WHERE id = 3");
        exec_ok(s, "ROLLBACK TO SAVEPOINT sp1");
        exec_ok(s, "COMMIT");

        assert_eq!(
            query_rows(s, "SELECT id, tag FROM db1.users ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("d1-a".into())],
                vec![Value::Int(2), Value::Text("d1-b".into())],
                vec![Value::Int(3), Value::Text("d1-c".into())],
            ],
            "{label}: db1.users changes after sp1 rolled back"
        );
        assert_eq!(
            query_rows(s, "SELECT id, role FROM db2.users ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("superadmin".into())]],
            "{label}: db2.users change before sp1 committed"
        );

        // Dropping db2.users must NOT touch db1.users
        exec_ok(s, "CREATE TABLE db2.scratch (id INT PRIMARY KEY)");
        exec_ok(s, "DROP TABLE db2.scratch");
        assert_eq!(
            query_rows(s, "SELECT COUNT(*) FROM db1.users"),
            vec![vec![Value::BigInt(3)]]
        );
    }

    // InMemory
    let mut mem = Session::new();
    run_isolation(&mut mem, "in_memory");

    // Persistent + reopen + verify_integrity
    let pdir = TempDirGuard::new("iso_persist");
    {
        let mut p = Session::open(pdir.path()).expect("open");
        run_isolation(&mut p, "persistent");
    }
    {
        let mut p = Session::open(pdir.path()).expect("reopen");
        assert!(
            p.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify")
                .is_some()
        );
        exec_ok(
            &mut p,
            "INSERT INTO db1.users (email, tag) VALUES ('d@x', 'd1-d')",
        );
        exec_ok(
            &mut p,
            "INSERT INTO db2.users (email, role) VALUES ('d@x', 'viewer')",
        );
        assert_eq!(
            query_rows(&mut p, "SELECT MAX(id) FROM db1.users"),
            vec![vec![Value::Int(4)]]
        );
        assert_eq!(
            query_rows(&mut p, "SELECT MAX(id) FROM db2.users"),
            vec![vec![Value::Int(2)]]
        );
    }

    // SharedCatalog (persistent): verify distinct table_id row-lock isolation + SchemaCache invalidation!
    let sdir = TempDirGuard::new("iso_shared");
    let sc = SharedCatalog::open(sdir.path()).expect("open shared");
    let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    run_isolation(&mut s1, "shared");

    // Verify db1.users and db2.users have distinct table_ids
    let (tid1, tid2) = {
        let cat = sc.lock();
        let t1 = cat.get_table_id("db1\0users").expect("db1.users table_id");
        let t2 = cat.get_table_id("db2\0users").expect("db2.users table_id");
        (t1, t2)
    };
    assert_ne!(
        tid1, tid2,
        "db1.users and db2.users must have distinct table_ids"
    );

    // S1 holds PrimaryRow lock on db1.users id=1
    exec_ok(&mut s1, "BEGIN");
    exec_ok(&mut s1, "UPDATE db1.users SET tag = 'locked' WHERE id = 1");

    // S2 (short lock timeout) MUST update db2.users id=1 immediately without blocking,
    // while updating db1.users id=1 MUST time out with 1205!
    let sc_t = sc.clone();
    let h = thread::spawn(move || {
        let mut s2 = Session::with_shared_catalog(
            SessionConfig {
                lock_wait_timeout_ms: 150,
                ..SessionConfig::default()
            },
            sc_t,
        );
        assert_eq!(
            exec_ok(
                &mut s2,
                "UPDATE db2.users SET role = 'unlocked_other_db' WHERE id = 1"
            )
            .2,
            1
        );
        assert_err_code(
            &mut s2,
            "UPDATE db1.users SET tag = 'blocked' WHERE id = 1",
            1205,
            "HY000",
        );
    });
    h.join().expect("s2 thread finished");
    exec_ok(&mut s1, "COMMIT");

    assert_eq!(
        query_rows(&mut s1, "SELECT tag FROM db1.users WHERE id = 1"),
        vec![vec![Value::Text("locked".into())]]
    );
    assert_eq!(
        query_rows(&mut s1, "SELECT role FROM db2.users WHERE id = 1"),
        vec![vec![Value::Text("unlocked_other_db".into())]]
    );

    // SchemaCache invalidation across sessions on DROP DATABASE / CREATE DATABASE:
    let mut s_cached = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    // Populate s_cached's SchemaCache for db2.users
    exec_ok(
        &mut s_cached,
        "UPDATE db2.users SET role = 'cached_hit' WHERE id = 1",
    );
    // S1 drops db2 entirely!
    exec_ok(&mut s1, "DROP DATABASE db2");
    // s_cached MUST see the invalidation immediately -> 1146
    assert_err_code(
        &mut s_cached,
        "UPDATE db2.users SET role = 'stale' WHERE id = 1",
        1146,
        "42S02",
    );
    // S1 recreates db2 and db2.users with a brand-new column `level INT`
    exec_ok(&mut s1, "CREATE DATABASE db2");
    exec_ok(
        &mut s1,
        "CREATE TABLE db2.users (id INT PRIMARY KEY, level INT NOT NULL)",
    );
    exec_ok(&mut s_cached, "INSERT INTO db2.users VALUES (10, 99)");
    assert_eq!(
        query_rows(&mut s1, "SELECT id, level FROM db2.users"),
        vec![vec![Value::Int(10), Value::Int(99)]]
    );
    assert!(sc.lock().verify_integrity().expect("verify").is_some());
}

// ============================================================================
// 3. Cross-DB Queries, 3-Part Identifiers, DML, DDL, FKs & INFORMATION_SCHEMA
// ============================================================================

#[test]
fn block_b4_cross_db_queries_dml_ddl_fks_and_introspection() {
    let dir = TempDirGuard::new("cross_db_full");
    let mut s = Session::open(dir.path()).expect("open");

    exec_ok(&mut s, "CREATE DATABASE sales");
    exec_ok(&mut s, "CREATE DATABASE warehouse");
    exec_ok(&mut s, "USE sales");

    exec_ok(
        &mut s,
        "CREATE TABLE sales.users (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(32) NOT NULL)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE warehouse.users (id INT PRIMARY KEY, zone VARCHAR(16) NOT NULL)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO sales.users (name) VALUES ('Alice'), ('Bob'), ('Cara')",
    );
    exec_ok(
        &mut s,
        "INSERT INTO warehouse.users VALUES (1, 'North'), (2, 'South')",
    );

    // 3-part db.table.col JOIN without aliases (same table name `users` in two DBs!)
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT sales.users.id, sales.users.name, warehouse.users.zone \
             FROM sales.users JOIN warehouse.users ON sales.users.id = warehouse.users.id \
             ORDER BY sales.users.id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Text("Alice".into()),
                Value::Text("North".into()),
            ],
            vec![
                Value::Int(2),
                Value::Text("Bob".into()),
                Value::Text("South".into()),
            ],
        ]
    );
    // 3-part wildcard `sales.users.*`
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT sales.users.* FROM sales.users ORDER BY sales.users.id"
        ),
        vec![
            vec![Value::Int(1), Value::Text("Alice".into())],
            vec![Value::Int(2), Value::Text("Bob".into())],
            vec![Value::Int(3), Value::Text("Cara".into())],
        ]
    );
    // Ambiguous 2-part column `users.id` -> 1052; same-DB duplicate table -> 1066
    assert_err_code(
        &mut s,
        "SELECT users.id FROM sales.users JOIN warehouse.users ON sales.users.id = warehouse.users.id",
        1052,
        "23000",
    );
    assert_err_code(
        &mut s,
        "SELECT * FROM sales.users JOIN sales.users ON 1 = 1",
        1066,
        "42000",
    );

    // Cross-DB CTE, Subquery, UNION, EXPLAIN
    assert_eq!(
        query_rows(
            &mut s,
            "WITH w AS (SELECT id FROM warehouse.users WHERE zone = 'South') \
             SELECT name FROM sales.users WHERE id IN (SELECT id FROM w)"
        ),
        vec![vec![Value::Text("Bob".into())]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT name FROM sales.users WHERE id = 1 \
             UNION ALL \
             SELECT zone FROM warehouse.users WHERE id = 1"
        ),
        vec![
            vec![Value::Text("Alice".into())],
            vec![Value::Text("North".into())],
        ]
    );
    let exp = query_rows(&mut s, "EXPLAIN SELECT * FROM warehouse.users WHERE id = 1");
    assert_eq!(exp.len(), 1);

    // Cross-DB INSERT ... SELECT, INSERT IGNORE, REPLACE, ON DUPLICATE KEY, UPDATE, DELETE, TRUNCATE
    exec_ok(
        &mut s,
        "CREATE TABLE warehouse.copy (id INT PRIMARY KEY, label VARCHAR(32) NOT NULL)",
    );
    assert_eq!(
        exec_ok(
            &mut s,
            "INSERT INTO warehouse.copy SELECT id, name FROM sales.users ORDER BY id"
        )
        .2,
        3
    );
    assert_eq!(
        exec_ok(
            &mut s,
            "INSERT IGNORE INTO warehouse.copy VALUES (1, 'Dup'), (4, 'Dan')"
        )
        .2,
        1
    );
    assert_eq!(
        exec_ok(&mut s, "REPLACE INTO warehouse.copy VALUES (2, 'Bobby')").2,
        2
    );
    exec_ok(
        &mut s,
        "INSERT INTO warehouse.copy VALUES (3, 'Caroline') ON DUPLICATE KEY UPDATE label = VALUES(label)",
    );
    exec_ok(
        &mut s,
        "UPDATE warehouse.copy SET label = 'Dan2' WHERE warehouse.copy.id = 4",
    );
    exec_ok(
        &mut s,
        "DELETE FROM warehouse.copy WHERE warehouse.copy.id = 1",
    );
    assert_eq!(
        query_rows(&mut s, "SELECT id, label FROM warehouse.copy ORDER BY id"),
        vec![
            vec![Value::Int(2), Value::Text("Bobby".into())],
            vec![Value::Int(3), Value::Text("Caroline".into())],
            vec![Value::Int(4), Value::Text("Dan2".into())],
        ]
    );
    exec_ok(&mut s, "TRUNCATE TABLE warehouse.copy");
    assert_eq!(
        query_rows(&mut s, "SELECT COUNT(*) FROM warehouse.copy"),
        vec![vec![Value::BigInt(0)]]
    );

    // Cross-DB ALTER TABLE RENAME + CREATE/DROP INDEX
    exec_ok(
        &mut s,
        "ALTER TABLE warehouse.copy RENAME TO sales.moved_copy",
    );
    assert_err_code(&mut s, "SELECT * FROM warehouse.copy", 1146, "42S02");
    exec_ok(&mut s, "CREATE INDEX idx_lbl ON sales.moved_copy (label)");
    exec_ok(&mut s, "DROP INDEX idx_lbl ON sales.moved_copy");
    exec_ok(&mut s, "DROP TABLE sales.moved_copy");

    // Cross-DB Foreign Keys (RESTRICT & CASCADE) + DROP DATABASE 3730 protection
    exec_ok(
        &mut s,
        "CREATE TABLE warehouse.orders (\
            oid INT PRIMARY KEY, \
            uid INT NOT NULL, \
            FOREIGN KEY (uid) REFERENCES sales.users(id) ON DELETE RESTRICT\
        )",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE warehouse.audit (\
            aid INT PRIMARY KEY, \
            uid INT NOT NULL, \
            FOREIGN KEY (uid) REFERENCES sales.users(id) ON DELETE CASCADE\
        )",
    );
    exec_ok(&mut s, "INSERT INTO warehouse.orders VALUES (10, 1)");
    exec_ok(&mut s, "INSERT INTO warehouse.audit VALUES (20, 2)");
    assert_err_code(
        &mut s,
        "INSERT INTO warehouse.orders VALUES (11, 999)",
        1452,
        "23000",
    );
    // RESTRICT blocks deleting sales.users id=1
    assert_err_code(
        &mut s,
        "DELETE FROM sales.users WHERE id = 1",
        1451,
        "23000",
    );
    // CASCADE deletes warehouse.audit aid=20 when sales.users id=2 is deleted!
    exec_ok(&mut s, "DELETE FROM sales.users WHERE id = 2");
    assert_eq!(
        query_rows(&mut s, "SELECT COUNT(*) FROM warehouse.audit"),
        vec![vec![Value::BigInt(0)]]
    );

    // DROP DATABASE sales MUST fail with 3730 while warehouse.orders/audit reference sales.users,
    // and MUST preserve sales, sales.users, its rows, and current DATABASE()!
    assert_err_code(&mut s, "DROP DATABASE sales", 3730, "HY000");
    assert_eq!(
        query_rows(&mut s, "SELECT DATABASE()"),
        vec![vec![Value::Text("sales".into())]]
    );
    assert_eq!(
        query_rows(&mut s, "SELECT id, name FROM sales.users ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("Alice".into())],
            vec![Value::Int(3), Value::Text("Cara".into())],
        ]
    );

    // SHOW TABLES / COLUMNS / DESCRIBE / INDEXES / SHOW CREATE TABLE across DBs
    let (cols, rows) = query_cols_and_rows(&mut s, "SHOW TABLES FROM warehouse");
    assert_eq!(cols, vec!["Tables_in_warehouse"]);
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("audit".into())],
            vec![Value::Text("orders".into())],
            vec![Value::Text("users".into())],
        ]
    );
    let desc = query_rows(&mut s, "SHOW COLUMNS FROM users FROM warehouse");
    assert_eq!(desc[1][0], Value::Text("zone".into()));
    let idxs = query_rows(&mut s, "SHOW INDEXES FROM users IN warehouse");
    assert_eq!(idxs[0][0], Value::Text("users".into()));
    assert_eq!(idxs[0][2], Value::Text("PRIMARY".into()));
    let create_row = query_rows(&mut s, "SHOW CREATE TABLE warehouse.orders");
    assert_eq!(create_row[0][0], Value::Text("orders".into()));
    let Value::Text(ddl) = &create_row[0][1] else {
        panic!("expected text DDL");
    };
    assert!(
        ddl.starts_with("CREATE TABLE `orders`") && ddl.contains("`sales`.`users`"),
        "unexpected SHOW CREATE TABLE for cross-DB FK: {ddl}"
    );

    // INFORMATION_SCHEMA multi-DB views
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT CATALOG_NAME, SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA \
             WHERE SCHEMA_NAME IN ('sales', 'warehouse') ORDER BY SCHEMA_NAME"
        ),
        vec![
            vec![Value::Text("def".into()), Value::Text("sales".into())],
            vec![Value::Text("def".into()), Value::Text("warehouse".into())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES \
             WHERE TABLE_SCHEMA IN ('sales', 'warehouse') ORDER BY TABLE_SCHEMA, TABLE_NAME"
        ),
        vec![
            vec![Value::Text("sales".into()), Value::Text("users".into())],
            vec![Value::Text("warehouse".into()), Value::Text("audit".into())],
            vec![
                Value::Text("warehouse".into()),
                Value::Text("orders".into())
            ],
            vec![Value::Text("warehouse".into()), Value::Text("users".into())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME \
             FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE \
             WHERE TABLE_SCHEMA = 'warehouse' AND REFERENCED_TABLE_NAME IS NOT NULL \
             ORDER BY TABLE_NAME"
        ),
        vec![
            vec![
                Value::Text("warehouse".into()),
                Value::Text("audit".into()),
                Value::Text("uid".into()),
                Value::Text("sales".into()),
                Value::Text("users".into()),
            ],
            vec![
                Value::Text("warehouse".into()),
                Value::Text("orders".into()),
                Value::Text("uid".into()),
                Value::Text("sales".into()),
                Value::Text("users".into()),
            ],
        ]
    );

    // Intra-DB FK inside warehouse MUST allow `DROP DATABASE warehouse` cleanly!
    exec_ok(
        &mut s,
        "CREATE TABLE warehouse.child_local (\
            cid INT PRIMARY KEY, \
            oid INT, \
            FOREIGN KEY (oid) REFERENCES warehouse.orders(oid)\
        )",
    );
    assert_eq!(exec_ok(&mut s, "DROP DATABASE warehouse").2, 4);
    // Now sales has no incoming cross-DB FKs, so dropping sales also succeeds cleanly!
    assert_eq!(exec_ok(&mut s, "DROP DATABASE sales").2, 1);
    assert!(
        s.with_catalog_mut(|c| c.verify_integrity())
            .expect("verify")
            .is_some()
    );
}

// ============================================================================
// 4. Live TCP Wire Protocol: Optional DB, COM_INIT_DB, Privileges & Prepared
// ============================================================================

struct WireClient {
    stream: TcpStream,
}

#[derive(Debug)]
enum WireReply {
    Ok {
        _affected_rows: u64,
    },
    Err {
        errno: u16,
        sqlstate: String,
        _message: String,
    },
    Rows {
        cols: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
}

impl WireClient {
    fn connect(
        port: u16,
        user: &str,
        password: &str,
        db: Option<&str>,
    ) -> Result<Self, (u16, String, String)> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set timeout");
        let (_, greeting) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("greeting");
        let mut pos = 1;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1 + 4;
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        scramble[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        let mut caps: u32 = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        if db.is_some() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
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
        if let Some(d) = db {
            hs.extend_from_slice(d.as_bytes());
            hs.push(0);
        }
        hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        hs.push(0);

        write_packet(&mut stream, 1, &hs).expect("write handshake");
        let (_, mut pkt) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("auth reply");
        if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
            pkt = read_packet(&mut stream, 1024 * 1024)
                .expect("io")
                .expect("final auth")
                .1;
        }
        if pkt[0] == 0xFF {
            let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
            let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
            let message = String::from_utf8_lossy(&pkt[9..]).into_owned();
            return Err((errno, sqlstate, message));
        }
        assert_eq!(pkt[0], 0x00, "unexpected handshake packet: {pkt:?}");
        Ok(Self { stream })
    }

    fn read_reply(&mut self) -> WireReply {
        let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("io")
            .expect("reply");
        match pkt[0] {
            0x00 => {
                let mut pos = 1;
                let _affected_rows = read_lenenc_int(&pkt, &mut pos).unwrap();
                WireReply::Ok { _affected_rows }
            }
            0xFF => {
                let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
                let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
                let _message = String::from_utf8_lossy(&pkt[9..]).into_owned();
                WireReply::Err {
                    errno,
                    sqlstate,
                    _message,
                }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
                let mut cols = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("io")
                        .expect("col def");
                    // ColumnDef41: catalog, schema, table, org_table, name, org_name...
                    let mut cpos = 0;
                    for field_idx in 0..5 {
                        let len = read_lenenc_int(&col_pkt, &mut cpos).unwrap() as usize;
                        if field_idx == 4 {
                            cols.push(
                                String::from_utf8_lossy(&col_pkt[cpos..cpos + len]).into_owned(),
                            );
                        }
                        cpos += len;
                    }
                }
                let mut rows = Vec::new();
                loop {
                    let (_, rpkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("io")
                        .expect("row");
                    if rpkt[0] == 0xFE && rpkt.len() < 9 {
                        return WireReply::Rows { cols, rows };
                    }
                    let mut rpos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if rpkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&rpkt, &mut rpos).unwrap() as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&rpkt[rpos..rpos + len]).into_owned(),
                            ));
                            rpos += len;
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write query");
        self.stream.flush().expect("flush");
        self.read_reply()
    }

    fn init_db(&mut self, db: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + db.len());
        payload.push(COM_INIT_DB);
        payload.extend_from_slice(db.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write init_db");
        self.stream.flush().expect("flush");
        self.read_reply()
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

#[test]
fn block_b4_privileges_wire_com_init_db_and_binary_prepared() {
    let dir = TempDirGuard::new("wire_privs");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#4", "bootdb").with_data_dir(dir.path());
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();

    // 1. Handshake with nonexistent DB -> 1049 / 42000
    assert!(matches!(
        WireClient::connect(port, "admin", "AdminSecret#4", Some("no_such_db")),
        Err((1049, ref st, _)) if st == "42000"
    ));

    // 2. Connect WITHOUT database -> DATABASE() is NULL, unqualified -> 1046, qualified works!
    let mut admin =
        WireClient::connect(port, "admin", "AdminSecret#4", None).expect("connect no db");
    let WireReply::Rows { rows, .. } = admin.query("SELECT DATABASE()") else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![None]]);
    assert!(matches!(
        admin.query("SELECT * FROM t"),
        WireReply::Err { errno: 1046, ref sqlstate, .. } if sqlstate == "3D000"
    ));

    for sql in [
        "CREATE DATABASE db1",
        "CREATE DATABASE db2",
        "CREATE TABLE db1.users (id INT PRIMARY KEY, name VARCHAR(32))",
        "CREATE TABLE db2.users (id INT PRIMARY KEY, role VARCHAR(32))",
        "CREATE TABLE db2.secret (id INT PRIMARY KEY, key_val VARCHAR(32))",
        "INSERT INTO db1.users VALUES (1, 'Alice'), (2, 'Bob')",
        "INSERT INTO db2.users VALUES (1, 'admin'), (2, 'viewer')",
        "INSERT INTO db2.secret VALUES (1, 'classified')",
        "CREATE USER 'dev'@'127.0.0.1' IDENTIFIED BY 'DevSecret#4'",
        "GRANT SELECT, INSERT ON db1.* TO 'dev'@'127.0.0.1'",
        "GRANT SELECT ON db2.users TO 'dev'@'127.0.0.1'",
        "GRANT CREATE, DROP ON scratch_db.* TO 'dev'@'127.0.0.1'",
    ] {
        assert!(
            matches!(admin.query(sql), WireReply::Ok { .. }),
            "admin SQL failed: {sql}"
        );
    }

    // 3. COM_INIT_DB switching & errors for admin
    assert!(matches!(admin.init_db("db1"), WireReply::Ok { .. }));
    let WireReply::Rows { rows, .. } = admin.query("SELECT DATABASE()") else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Some("db1".into())]]);
    assert!(matches!(
        admin.init_db("missing_init_db"),
        WireReply::Err { errno: 1049, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        admin.init_db("information_schema"),
        WireReply::Ok { .. }
    ));
    let WireReply::Rows { rows, .. } = admin.query("SELECT DATABASE()") else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Some("information_schema".into())]]);

    // 4. Restricted user `dev`:
    //    - Unauthorized DB at handshake -> 1044
    assert!(matches!(
        WireClient::connect(port, "dev", "DevSecret#4", Some("unauthorized_db")),
        Err((1044, ref st, _)) if st == "42000"
    ));
    let mut dev =
        WireClient::connect(port, "dev", "DevSecret#4", Some("db1")).expect("dev connect db1");
    // SHOW DATABASES filtered to accessible DBs only (`information_schema`, `db1`, `db2`)
    let WireReply::Rows { rows, .. } = dev.query("SHOW DATABASES") else {
        panic!("dev SHOW DATABASES");
    };
    assert_eq!(
        rows,
        vec![
            vec![Some("information_schema".into())],
            vec![Some("db1".into())],
            vec![Some("db2".into())],
        ]
    );
    // COM_INIT_DB to db2 succeeds (has table grant on db2.users); to bootdb fails 1044!
    assert!(matches!(dev.init_db("db2"), WireReply::Ok { .. }));
    assert!(matches!(
        dev.init_db("bootdb"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    // SHOW TABLES in db2 shows ONLY `users` (hides `secret`), SELECT secret -> 1142!
    let WireReply::Rows { cols, rows } = dev.query("SHOW TABLES") else {
        panic!("dev SHOW TABLES");
    };
    assert_eq!(cols, vec!["Tables_in_db2"]);
    assert_eq!(rows, vec![vec![Some("users".into())]]);
    assert!(matches!(
        dev.query("SELECT * FROM secret"),
        WireReply::Err { errno: 1142, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        dev.query("SHOW TABLES FROM bootdb"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    // INFORMATION_SCHEMA.TABLES hides `db2.secret` and `bootdb`!
    let WireReply::Rows { rows, .. } = dev.query(
        "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME",
    ) else {
        panic!("dev IS.TABLES");
    };
    assert_eq!(
        rows,
        vec![
            vec![Some("db1".into()), Some("users".into())],
            vec![Some("db2".into()), Some("users".into())],
        ]
    );

    // Per-DB CREATE DATABASE / DROP DATABASE grant enforcement:
    // `scratch_db` allowed, `other_db` denied with 1044!
    assert!(matches!(
        dev.query("CREATE DATABASE other_db"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        dev.query("CREATE DATABASE scratch_db"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        dev.query("DROP DATABASE scratch_db"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        dev.query("DROP DATABASE db1"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));

    // 5. Binary prepared statement across db1.users JOIN db2.users with `?` param!
    let sql = "SELECT db1.users.id, db1.users.name, db2.users.role \
               FROM db1.users JOIN db2.users ON db1.users.id = db2.users.id \
               WHERE db1.users.id = ?";
    let mut prep = vec![COM_STMT_PREPARE];
    prep.extend_from_slice(sql.as_bytes());
    write_packet(&mut dev.stream, 0, &prep).expect("send prepare");
    dev.stream.flush().expect("flush");
    let (_, pp) = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(pp[0], 0x00, "prepare failed: {pp:?}");
    let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
    let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap());
    let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap());
    assert_eq!(num_cols, 3);
    assert_eq!(num_params, 1);
    for _ in 0..(num_params + num_cols) {
        let _ = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    }

    // Execute with param = 2 (MYSQL_TYPE_LONG)
    let mut exec_pkt = vec![COM_STMT_EXECUTE];
    exec_pkt.extend_from_slice(&stmt_id.to_le_bytes());
    exec_pkt.push(0); // flags
    exec_pkt.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
    exec_pkt.push(0); // null bitmap
    exec_pkt.push(1); // new_params_bound_flag
    exec_pkt.push(MYSQL_TYPE_LONG);
    exec_pkt.push(0);
    exec_pkt.extend_from_slice(&2i32.to_le_bytes());
    write_packet(&mut dev.stream, 0, &exec_pkt).expect("send execute");
    dev.stream.flush().expect("flush");

    let (_, hdr) = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(hdr[0], 3, "expected 3 binary columns");
    for _ in 0..3 {
        let _ = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    }
    let (_, row_pkt) = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(row_pkt[0], 0x00); // binary row header
    // null bitmap for 3 cols = (3+7+2)/8 = 1 byte at [1]
    assert_eq!(row_pkt[1], 0x00);
    let mut rpos = 2;
    let id_val = i32::from_le_bytes(row_pkt[rpos..rpos + 4].try_into().unwrap());
    rpos += 4;
    let nlen = read_lenenc_int(&row_pkt, &mut rpos).unwrap() as usize;
    let name_val = String::from_utf8_lossy(&row_pkt[rpos..rpos + nlen]).into_owned();
    rpos += nlen;
    let rlen = read_lenenc_int(&row_pkt, &mut rpos).unwrap() as usize;
    let role_val = String::from_utf8_lossy(&row_pkt[rpos..rpos + rlen]).into_owned();
    assert_eq!(
        (id_val, name_val.as_str(), role_val.as_str()),
        (2, "Bob", "viewer")
    );
    let (_, eof) = read_packet(&mut dev.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(eof[0], 0xFE);

    // Close prepared stmt
    let mut close_pkt = vec![COM_STMT_CLOSE];
    close_pkt.extend_from_slice(&stmt_id.to_le_bytes());
    write_packet(&mut dev.stream, 0, &close_pkt).expect("close stmt");
    dev.stream.flush().expect("flush");

    // Verify AccountStore in-memory direct Session privilege check for CREATE/DROP DATABASE too
    let acct = AccountStore::new_in_memory("root", "pw").expect("acct");
    let mut root_s = Session::with_config(SessionConfig {
        database: Some("default".into()),
        current_user: Some("root".into()),
        ..Default::default()
    })
    .with_account_store(acct);
    exec_ok(&mut root_s, "CREATE DATABASE priv_db");
    assert_err_code(
        &mut root_s,
        "CREATE DATABASE information_schema",
        1044,
        "42000",
    );

    dev.quit();
    admin.quit();
    srv.shutdown();
}

// ============================================================================
// 5. Admin Backup/Restore, Logical Dump/Import & Legacy V5 Reopen Compat
// ============================================================================

#[test]
fn block_b4_admin_backup_dump_and_v5_legacy_compat() {
    let src_dir = TempDirGuard::new("admin_src");
    let bak_dir = TempDirGuard::new("admin_bak");
    let restore_dir = TempDirGuard::new("admin_restore");
    let import_dir = TempDirGuard::new("admin_import");

    // 1. Populate multi-DB persistent data dir (same table name `users` in two DBs + cross-DB FK!)
    {
        let mut s = Session::open(src_dir.path()).expect("open src");
        exec_ok(&mut s, "CREATE DATABASE tenant_a");
        exec_ok(&mut s, "CREATE DATABASE tenant_b");
        exec_ok(
            &mut s,
            "CREATE TABLE tenant_a.users (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE tenant_b.users (id INT PRIMARY KEY AUTO_INCREMENT, role VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE tenant_b.orders (\
                oid INT PRIMARY KEY, \
                uid INT NOT NULL, \
                FOREIGN KEY (uid) REFERENCES tenant_a.users(id)\
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO tenant_a.users (name) VALUES ('Alice'), ('Bob')",
        );
        exec_ok(&mut s, "INSERT INTO tenant_b.users (role) VALUES ('admin')");
        exec_ok(&mut s, "INSERT INTO tenant_b.orders VALUES (100, 1)");
    }

    // integrity_check & status_report
    let check = integrity_check(src_dir.path()).expect("integrity_check");
    assert!(check.ok, "integrity_check failed: {check:?}");
    let status = status_report(src_dir.path()).expect("status_report");
    assert!(
        status.table_count >= 3,
        "expected >=3 tables in status_report"
    );

    // Physical backup -> verify_backup -> restore_backup
    let bak_target = bak_dir.path().join("bak");
    let restore_target = restore_dir.path().join("restored");
    let manifest = backup_data_dir(src_dir.path(), &bak_target).expect("backup");
    assert_eq!(manifest.table_digests.len(), 3);
    let verify = verify_backup(&bak_target).expect("verify_backup");
    assert!(verify.verified, "verify_backup failed: {verify:?}");
    restore_backup(&bak_target, &restore_target).expect("restore_backup");
    {
        let mut r = Session::open(&restore_target).expect("open restored");
        assert_eq!(
            query_rows(&mut r, "SELECT id, name FROM tenant_a.users ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("Alice".into())],
                vec![Value::Int(2), Value::Text("Bob".into())],
            ]
        );
        assert_eq!(
            query_rows(&mut r, "SELECT id, role FROM tenant_b.users ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("admin".into())]]
        );
        assert_eq!(
            query_rows(&mut r, "SELECT oid, uid FROM tenant_b.orders ORDER BY oid"),
            vec![vec![Value::Int(100), Value::Int(1)]]
        );
        // Cross-DB FK still enforced after restore!
        assert_err_code(
            &mut r,
            "INSERT INTO tenant_b.orders VALUES (101, 999)",
            1452,
            "23000",
        );
        assert!(
            r.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify restored")
                .is_some()
        );
    }

    // Logical SQL export -> import into brand new persistent data dir!
    let dump_sql = {
        let mut cat = Catalog::open(src_dir.path()).expect("open catalog for dump");
        export_logical_sql(&mut cat).expect("export_logical_sql")
    };
    assert!(dump_sql.contains("CREATE DATABASE IF NOT EXISTS `tenant_a`"));
    assert!(dump_sql.contains("CREATE DATABASE IF NOT EXISTS `tenant_b`"));
    {
        let mut imp = Session::open(import_dir.path()).expect("open import target");
        let imp_report = import_logical_sql(&mut imp, &dump_sql).expect("import_logical_sql");
        assert!(imp_report.statements_executed > 0);
    }
    {
        let mut imp = Session::open(import_dir.path()).expect("open imported");
        assert_eq!(
            query_rows(&mut imp, "SELECT id, name FROM tenant_a.users ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("Alice".into())],
                vec![Value::Int(2), Value::Text("Bob".into())],
            ]
        );
        assert_eq!(
            query_rows(&mut imp, "SELECT id, role FROM tenant_b.users ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("admin".into())]]
        );
        assert_eq!(
            query_rows(
                &mut imp,
                "SELECT oid, uid FROM tenant_b.orders ORDER BY oid"
            ),
            vec![vec![Value::Int(100), Value::Int(1)]]
        );
        // Auto-increment continuity & cross-DB FK preserved across logical dump/import!
        exec_ok(
            &mut imp,
            "INSERT INTO tenant_a.users (name) VALUES ('Cara')",
        );
        assert_eq!(
            query_rows(&mut imp, "SELECT MAX(id) FROM tenant_a.users"),
            vec![vec![Value::Int(3)]]
        );
        assert_err_code(
            &mut imp,
            "INSERT INTO tenant_b.orders VALUES (102, 999)",
            1452,
            "23000",
        );
        assert!(
            imp.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify imported")
                .is_some()
        );
    }

    // 2. Legacy V5 on-disk catalog compatibility + live upgrade to V6!
    let v5_dir = TempDirGuard::new("legacy_v5");
    {
        let mut s = Session::open(v5_dir.path()).expect("create v5 seed");
        exec_ok(
            &mut s,
            "CREATE TABLE legacy_items (id INT PRIMARY KEY, label VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO legacy_items VALUES (1, 'from-v5'), (2, 'preserved')",
        );
        s.with_catalog_mut(|c| c.flush())
            .expect("checkpoint v5 seed");
    }
    // Rewrite the single on-disk catalog page from V6 down to an authentic V5 payload
    // (version=5, no trailing V6 default_db/databases block) and re-stamp CRC32!
    let db_path = v5_dir.path().join(DB_FILE_NAME);
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db_path)
            .expect("open db file");
        let total_pages = (f.metadata().expect("meta").len() / (PAGE_SIZE as u64)) as u32;
        let mut sb_buf = [0u8; PAGE_SIZE];
        f.read_exact(&mut sb_buf).expect("read superblock");
        let sb = Superblock::decode_and_verify(&sb_buf, total_pages).expect("decode superblock");
        let cat_pid = sb.catalog_root_page;
        assert!(cat_pid > 0, "expected persisted catalog page");

        let cat_off = u64::from(cat_pid) * (PAGE_SIZE as u64);
        f.seek(SeekFrom::Start(cat_off)).expect("seek cat page");
        let mut cat_page = [0u8; PAGE_SIZE];
        f.read_exact(&mut cat_page).expect("read cat page");
        let mut hdr = PageHeader::decode(&cat_page, cat_pid).expect("decode cat header");
        let old_len = hdr.aux0 as usize;
        assert_eq!(hdr.aux2 as usize, old_len, "single-page catalog expected");
        let payload = &mut cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + old_len];
        // Verify it is currently V6 (version=6) and ends with V6 default_db(0) + 1 db("default") = 15 bytes
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 6);
        let v6_tail = &payload[old_len - 15..old_len];
        assert_eq!(&v6_tail[0..2], &0u16.to_le_bytes()); // default_db len = 0
        assert_eq!(&v6_tail[2..6], &1u32.to_le_bytes()); // 1 database
        assert_eq!(&v6_tail[6..8], &7u16.to_le_bytes()); // len("default") = 7
        assert_eq!(&v6_tail[8..15], b"default");

        // Downgrade in-place to authentic V5 catalog payload!
        payload[0..4].copy_from_slice(&5u32.to_le_bytes());
        let new_len = old_len - 15;
        cat_page[PAGE_HEADER_SIZE + new_len..PAGE_HEADER_SIZE + old_len].fill(0);
        hdr.aux0 = new_len as u32;
        hdr.aux2 = new_len as u32;
        hdr.encode(&mut cat_page);
        stamp_page_checksum(&mut cat_page);

        f.seek(SeekFrom::Start(cat_off)).expect("seek cat write");
        f.write_all(&cat_page).expect("write v5 cat page");
        f.sync_all().expect("sync v5 cat page");
    }

    // Reopen the V5 database, verify legacy data + integrity, and smoothly upgrade to V6!
    {
        let mut v5 = Session::open(v5_dir.path()).expect("open genuine v5 database");
        assert_eq!(
            query_rows(&mut v5, "SELECT DATABASE()"),
            vec![vec![Value::Text("default".into())]]
        );
        assert_eq!(
            query_rows(&mut v5, "SELECT id, label FROM legacy_items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("from-v5".into())],
                vec![Value::Int(2), Value::Text("preserved".into())],
            ]
        );
        assert!(
            v5.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify v5")
                .is_some()
        );
        exec_ok(&mut v5, "CREATE DATABASE upgraded_db");
        exec_ok(
            &mut v5,
            "CREATE TABLE upgraded_db.extra (id INT PRIMARY KEY)",
        );
        exec_ok(&mut v5, "INSERT INTO upgraded_db.extra VALUES (42)");
    }
    {
        let mut v6 = Session::open(v5_dir.path()).expect("reopen upgraded v6 database");
        assert_eq!(
            query_rows(&mut v6, "SELECT id, label FROM legacy_items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("from-v5".into())],
                vec![Value::Int(2), Value::Text("preserved".into())],
            ]
        );
        assert_eq!(
            query_rows(&mut v6, "SELECT id FROM upgraded_db.extra"),
            vec![vec![Value::Int(42)]]
        );
        assert!(
            v6.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify upgraded v6")
                .is_some()
        );
    }
}
