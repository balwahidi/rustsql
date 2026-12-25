#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, PageType, Superblock, stamp_page_checksum,
};
use rustsql::storage::pager::DB_FILE_NAME;
use rustsql::{
    Catalog, LoopbackServer, MYSQL_TYPE_LONG, QueryOutput, ServerConfig, Session, SessionConfig,
    SharedCatalog, Value, backup_data_dir, export_logical_sql, import_logical_sql, integrity_check,
    preview_alter, restore_backup, status_report, verify_backup,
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
                vec![Value::Text("performance_schema".into())],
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
                vec![Value::Text("performance_schema".into())],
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
            vec![
                vec![Value::Text("information_schema".into())],
                vec![Value::Text("performance_schema".into())],
            ]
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
        // Verify it is currently V12 (version=12) and downgrade V12 -> V10 -> V9 -> V8 -> V7 -> V5 cleanly!
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 12);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // ext_tlv_sections = 0
        payload[0..4].copy_from_slice(&10u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 10);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // view_check_options = 0
        payload[0..4].copy_from_slice(&9u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 9);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // table_stats = 0
        payload[0..4].copy_from_slice(&8u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 8);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // non_default_db_colls = 0
        // Single table with 2 default cols, 0 indexes, 0 fks, 0 checks -> strip per-col (3B*2), table coll (2B), tail (4B).
        let mut p = 4usize;
        assert_eq!(u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()), 1); // entry_count = 1
        p += 4 + 4 + 1 + 4 + 4 + 8 + 8; // entry_count + table_id..next_auto_inc
        let sk_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + sk_len;
        let pk_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + pk_len * 2;
        let col_cnt = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        assert_eq!(col_cnt, 2);
        let mut v7: Vec<u8> = Vec::with_capacity(old_len);
        let mut cursor = 0usize;
        v7.extend_from_slice(&7u32.to_le_bytes());
        cursor += 4;
        for _ in 0..col_cnt {
            let cn_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
            p += 2 + cn_len + 1 + 4 + 1;
            v7.extend_from_slice(&payload[cursor..p]);
            let cid = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap());
            assert!(matches!(cid, 46 | 63), "unexpected col collation id {cid}");
            assert_eq!(payload[p + 2], 0);
            p += 3;
            cursor = p;
        }
        // Copy through check_count(=0u16) at old_len - 26 - 2 - 4, strip table_coll(2B) and tail(4B).
        let v7_tail_end = old_len - 4;
        let tbl_coll_pos = v7_tail_end - 24 - 2;
        v7.extend_from_slice(&payload[cursor..tbl_coll_pos]);
        assert_eq!(
            u16::from_le_bytes(payload[tbl_coll_pos..tbl_coll_pos + 2].try_into().unwrap()),
            46
        );
        v7.extend_from_slice(&payload[tbl_coll_pos + 2..v7_tail_end]);
        let old_len = v7.len();
        let payload = &mut v7[..];
        // Now payload is V7 ending with:
        //   check_count(0u16, 2B) + pending_drops(0u32, 4B)
        //   + default_db(0) + 1 db("default") + explicit_flag(1) (16B)
        //   + view_count(0u32, 4B)  ==> 26 bytes total.
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 7);
        let tail = &payload[old_len - 26..old_len];
        assert_eq!(&tail[0..2], &0u16.to_le_bytes()); // check_count = 0
        assert_eq!(&tail[2..6], &0u32.to_le_bytes()); // pending_drop_roots = 0
        assert_eq!(&tail[6..8], &0u16.to_le_bytes()); // default_db len = 0
        assert_eq!(&tail[8..12], &1u32.to_le_bytes()); // 1 database
        assert_eq!(&tail[12..14], &7u16.to_le_bytes()); // len("default") = 7
        assert_eq!(&tail[14..21], b"default");
        assert_eq!(tail[21], 1); // explicit catalog after CREATE TABLE
        assert_eq!(&tail[22..26], &0u32.to_le_bytes()); // view_count = 0

        // Downgrade in-place to authentic V5 catalog payload (strip check_count, db block, view_count; keep pending_drops=0)!
        payload[0..4].copy_from_slice(&5u32.to_le_bytes());
        let new_len = old_len - 22;
        payload[new_len - 4..new_len].copy_from_slice(&0u32.to_le_bytes());
        cat_page[PAGE_HEADER_SIZE..].fill(0);
        cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + new_len].copy_from_slice(&payload[..new_len]);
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

// ============================================================================
// 6. PR #9 Devin Review Regressions (All 10 Findings)
// ============================================================================

fn parse_col_def_schema_and_name(col_pkt: &[u8]) -> (String, String) {
    let mut cpos = 0usize;
    let mut schema = String::new();
    let mut name = String::new();
    for field_idx in 0..5 {
        let len = read_lenenc_int(col_pkt, &mut cpos).unwrap() as usize;
        if field_idx == 1 {
            schema = String::from_utf8_lossy(&col_pkt[cpos..cpos + len]).into_owned();
        } else if field_idx == 4 {
            name = String::from_utf8_lossy(&col_pkt[cpos..cpos + len]).into_owned();
        }
        cpos += len;
    }
    (schema, name)
}

type WireSchemaQueryResult = (Vec<(String, String)>, Vec<Vec<Option<String>>>);

fn wire_query_col_schemas(client: &mut WireClient, sql: &str) -> WireSchemaQueryResult {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(COM_QUERY);
    payload.extend_from_slice(sql.as_bytes());
    write_packet(&mut client.stream, 0, &payload).expect("write query");
    client.stream.flush().expect("flush");
    let (_, pkt) = read_packet(&mut client.stream, 1024 * 1024)
        .expect("io")
        .expect("reply");
    assert_ne!(pkt[0], 0xFF, "query failed: {pkt:?}");
    let mut pos = 0;
    let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
    let mut cols = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let (_, col_pkt) = read_packet(&mut client.stream, 1024 * 1024)
            .expect("io")
            .expect("col def");
        cols.push(parse_col_def_schema_and_name(&col_pkt));
    }
    let mut rows = Vec::new();
    loop {
        let (_, rpkt) = read_packet(&mut client.stream, 1024 * 1024)
            .expect("io")
            .expect("row");
        if rpkt[0] == 0xFE && rpkt.len() < 9 {
            return (cols, rows);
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

#[test]
fn block_b4_pr9_prepared_db_pinning_and_wire_column_schemas() {
    // Covers Finding #1 (prepared statement targets prepare-time DB after USE / COM_INIT_DB)
    // and Finding #5 (wire results report per-column originating database across text,
    // direct-to-wire, COM_STMT_PREPARE, and COM_STMT_EXECUTE).
    let dir = TempDirGuard::new("pr9_prep_wire");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#9", "other_db").with_data_dir(dir.path());
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();

    let mut admin = WireClient::connect(port, "admin", "AdminSecret#9", Some("other_db"))
        .expect("connect admin");
    for sql in [
        "CREATE DATABASE sales",
        "CREATE DATABASE archive",
        "CREATE DATABASE audit",
        "CREATE TABLE sales.invoices (id INT PRIMARY KEY, paid INT NOT NULL)",
        "CREATE TABLE archive.invoices (id INT PRIMARY KEY, paid INT NOT NULL)",
        "CREATE TABLE sales.orders (id INT PRIMARY KEY, tag VARCHAR(16))",
        "CREATE TABLE audit.events (eid INT PRIMARY KEY, oid INT NOT NULL, msg VARCHAR(32))",
        "INSERT INTO sales.invoices VALUES (1, 0), (2, 0)",
        "INSERT INTO archive.invoices VALUES (1, 0), (2, 0)",
        "INSERT INTO sales.orders VALUES (10, 'ord10')",
        "INSERT INTO audit.events VALUES (100, 10, 'created')",
        "CREATE USER 'prep_u'@'127.0.0.1' IDENTIFIED BY 'PrepSecret#9'",
        "GRANT SELECT, UPDATE ON sales.* TO 'prep_u'@'127.0.0.1'",
        "GRANT SELECT, UPDATE ON archive.* TO 'prep_u'@'127.0.0.1'",
    ] {
        assert!(
            matches!(admin.query(sql), WireReply::Ok { .. }),
            "setup failed: {sql}"
        );
    }

    // --- Finding #5: Wire column schemas across text, direct-to-wire, prepare, and execute ---
    // Active DB is `other_db`, NOT `sales` or `audit`!
    let join_sql = "SELECT sales.orders.id, audit.events.msg, 1 + 1 AS two \
                    FROM sales.orders JOIN audit.events ON sales.orders.id = audit.events.oid";
    let (text_cols, text_rows) = wire_query_col_schemas(&mut admin, join_sql);
    assert_eq!(
        text_cols,
        vec![
            ("sales".into(), "id".into()),
            ("audit".into(), "msg".into()),
            ("".into(), "two".into()),
        ],
        "text COM_QUERY must report per-column originating database"
    );
    assert_eq!(
        text_rows,
        vec![vec![
            Some("10".into()),
            Some("created".into()),
            Some("2".into())
        ]]
    );

    // Direct-to-wire single-table fast path while active DB is `other_db`
    let (fast_cols, fast_rows) =
        wire_query_col_schemas(&mut admin, "SELECT id, tag FROM sales.orders WHERE id = 10");
    assert_eq!(
        fast_cols,
        vec![
            ("sales".into(), "id".into()),
            ("sales".into(), "tag".into()),
        ],
        "direct-to-wire fast path must report sales, not active DB other_db"
    );
    assert_eq!(
        fast_rows,
        vec![vec![Some("10".into()), Some("ord10".into())]]
    );

    // COM_STMT_PREPARE + COM_STMT_EXECUTE column schemas for cross-DB JOIN
    let mut prep_join = vec![COM_STMT_PREPARE];
    prep_join.extend_from_slice(
        b"SELECT sales.orders.id, audit.events.msg, 1 + 1 AS two \
          FROM sales.orders JOIN audit.events ON sales.orders.id = audit.events.oid \
          WHERE sales.orders.id = ?",
    );
    write_packet(&mut admin.stream, 0, &prep_join).expect("prep join");
    admin.stream.flush().expect("flush");
    let (_, pp) = read_packet(&mut admin.stream, 1024 * 1024)
        .unwrap()
        .unwrap();
    assert_eq!(pp[0], 0x00);
    let join_stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
    let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap());
    let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap());
    assert_eq!((num_cols, num_params), (3, 1));
    // Skip param def
    let _ = read_packet(&mut admin.stream, 1024 * 1024)
        .unwrap()
        .unwrap();
    let mut prep_col_schemas = Vec::new();
    for _ in 0..num_cols {
        let (_, cp) = read_packet(&mut admin.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        prep_col_schemas.push(parse_col_def_schema_and_name(&cp));
    }
    assert_eq!(
        prep_col_schemas,
        vec![
            ("sales".into(), "id".into()),
            ("audit".into(), "msg".into()),
            ("".into(), "two".into()),
        ],
        "COM_STMT_PREPARE must report per-column originating database"
    );
    let mut exec_join = vec![COM_STMT_EXECUTE];
    exec_join.extend_from_slice(&join_stmt_id.to_le_bytes());
    exec_join.push(0);
    exec_join.extend_from_slice(&1u32.to_le_bytes());
    exec_join.push(0);
    exec_join.push(1);
    exec_join.push(MYSQL_TYPE_LONG);
    exec_join.push(0);
    exec_join.extend_from_slice(&10i32.to_le_bytes());
    write_packet(&mut admin.stream, 0, &exec_join).expect("exec join");
    admin.stream.flush().expect("flush");
    let (_, hdr) = read_packet(&mut admin.stream, 1024 * 1024)
        .unwrap()
        .unwrap();
    assert_eq!(hdr[0], 3);
    let mut bin_col_schemas = Vec::new();
    for _ in 0..3 {
        let (_, cp) = read_packet(&mut admin.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        bin_col_schemas.push(parse_col_def_schema_and_name(&cp));
    }
    assert_eq!(
        bin_col_schemas,
        vec![
            ("sales".into(), "id".into()),
            ("audit".into(), "msg".into()),
            ("".into(), "two".into()),
        ],
        "COM_STMT_EXECUTE binary resultset must report per-column originating database"
    );
    let _ = read_packet(&mut admin.stream, 1024 * 1024)
        .unwrap()
        .unwrap(); // row
    let _ = read_packet(&mut admin.stream, 1024 * 1024)
        .unwrap()
        .unwrap(); // eof

    // --- Finding #1: Prepared write targets prepare-time DB after USE & COM_INIT_DB ---
    let mut u =
        WireClient::connect(port, "prep_u", "PrepSecret#9", Some("sales")).expect("connect prep_u");

    // Prepare unqualified UPDATE and SELECT in `sales`
    let mut prep_upd = vec![COM_STMT_PREPARE];
    prep_upd.extend_from_slice(b"UPDATE invoices SET paid = 1 WHERE id = ?");
    write_packet(&mut u.stream, 0, &prep_upd).expect("prep upd");
    u.stream.flush().expect("flush");
    let (_, pup) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(pup[0], 0x00);
    let upd_stmt_id = u32::from_le_bytes(pup[1..5].try_into().unwrap());
    let _ = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap(); // param def

    let mut prep_sel = vec![COM_STMT_PREPARE];
    prep_sel.extend_from_slice(b"SELECT DATABASE(), id, paid FROM invoices WHERE id = ?");
    write_packet(&mut u.stream, 0, &prep_sel).expect("prep sel");
    u.stream.flush().expect("flush");
    let (_, psp) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(psp[0], 0x00);
    let sel_stmt_id = u32::from_le_bytes(psp[1..5].try_into().unwrap());
    // 1 param + 3 cols
    for _ in 0..4 {
        let _ = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    }

    // Switch active DB to `archive` via COM_INIT_DB!
    assert!(matches!(u.init_db("archive"), WireReply::Ok { .. }));
    let WireReply::Rows { rows, .. } = u.query("SELECT DATABASE()") else {
        panic!("DATABASE()");
    };
    assert_eq!(rows, vec![vec![Some("archive".into())]]);

    // Execute prepared UPDATE (id = 1) -> MUST update `sales.invoices`, NOT `archive.invoices`!
    let mut exec_upd = vec![COM_STMT_EXECUTE];
    exec_upd.extend_from_slice(&upd_stmt_id.to_le_bytes());
    exec_upd.push(0);
    exec_upd.extend_from_slice(&1u32.to_le_bytes());
    exec_upd.push(0);
    exec_upd.push(1);
    exec_upd.push(MYSQL_TYPE_LONG);
    exec_upd.push(0);
    exec_upd.extend_from_slice(&1i32.to_le_bytes());
    write_packet(&mut u.stream, 0, &exec_upd).expect("exec upd");
    u.stream.flush().expect("flush");
    let (_, ok_pkt) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(ok_pkt[0], 0x00, "prepared UPDATE failed: {ok_pkt:?}");

    // Active DB must remain `archive`!
    let WireReply::Rows { rows, .. } = u.query("SELECT DATABASE()") else {
        panic!("DATABASE() after exec");
    };
    assert_eq!(rows, vec![vec![Some("archive".into())]]);

    // Verify sales.invoices was updated and archive.invoices is untouched!
    let WireReply::Rows { rows, .. } =
        admin.query("SELECT id, paid FROM sales.invoices ORDER BY id")
    else {
        panic!("sales.invoices");
    };
    assert_eq!(
        rows,
        vec![
            vec![Some("1".into()), Some("1".into())],
            vec![Some("2".into()), Some("0".into())],
        ]
    );
    let WireReply::Rows { rows, .. } =
        admin.query("SELECT id, paid FROM archive.invoices ORDER BY id")
    else {
        panic!("archive.invoices");
    };
    assert_eq!(
        rows,
        vec![
            vec![Some("1".into()), Some("0".into())],
            vec![Some("2".into()), Some("0".into())],
        ]
    );

    // Execute prepared SELECT (id = 1): DATABASE() must return live DB `archive`, while table
    // columns resolve from `sales.invoices` with schema `"sales"`!
    let mut exec_sel = vec![COM_STMT_EXECUTE];
    exec_sel.extend_from_slice(&sel_stmt_id.to_le_bytes());
    exec_sel.push(0);
    exec_sel.extend_from_slice(&1u32.to_le_bytes());
    exec_sel.push(0);
    exec_sel.push(1);
    exec_sel.push(MYSQL_TYPE_LONG);
    exec_sel.push(0);
    exec_sel.extend_from_slice(&1i32.to_le_bytes());
    write_packet(&mut u.stream, 0, &exec_sel).expect("exec sel");
    u.stream.flush().expect("flush");
    let (_, shdr) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(shdr[0], 3);
    let mut sel_schemas = Vec::new();
    for _ in 0..3 {
        let (_, cp) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
        sel_schemas.push(parse_col_def_schema_and_name(&cp));
    }
    assert_eq!(
        sel_schemas,
        vec![
            ("".into(), "DATABASE()".into()),
            ("sales".into(), "id".into()),
            ("sales".into(), "paid".into()),
        ]
    );
    let (_, row_pkt) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(row_pkt[0], 0x00);
    let mut rpos = 2;
    let dlen = read_lenenc_int(&row_pkt, &mut rpos).unwrap() as usize;
    let db_val = String::from_utf8_lossy(&row_pkt[rpos..rpos + dlen]).into_owned();
    rpos += dlen;
    let id_val = i32::from_le_bytes(row_pkt[rpos..rpos + 4].try_into().unwrap());
    rpos += 4;
    let paid_val = i32::from_le_bytes(row_pkt[rpos..rpos + 4].try_into().unwrap());
    assert_eq!((db_val.as_str(), id_val, paid_val), ("archive", 1, 1));
    let _ = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap(); // eof

    // Revoking UPDATE on sales.* MUST deny re-executing the prepared UPDATE on `sales.invoices`
    // even while the session is currently in `archive` (where it still has UPDATE)!
    assert!(matches!(
        admin.query("REVOKE UPDATE ON sales.* FROM 'prep_u'@'127.0.0.1'"),
        WireReply::Ok { .. }
    ));
    write_packet(&mut u.stream, 0, &exec_upd).expect("exec upd after revoke");
    u.stream.flush().expect("flush");
    let (_, err_pkt) = read_packet(&mut u.stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(err_pkt[0], 0xFF, "revoked sales UPDATE must fail 1142");
    assert_eq!(u16::from_le_bytes([err_pkt[1], err_pkt[2]]), 1142);

    u.quit();
    admin.quit();
    srv.shutdown();
}

#[test]
fn block_b4_pr9_v5_pending_drops_recovery_and_script_runner_db_adoption() {
    // Covers Finding #2 (V5 recovery pending-drop drain must not strand surviving tables under
    // "default" when server starts with `--database app`) and Finding #7 (`Session::with_owned_catalog`,
    // `open_with_config`, and `rustsql --data-dir` script runner adopt catalog's default_db).
    let dir = TempDirGuard::new("pr9_v5_pending");
    {
        let mut s = Session::open(dir.path()).expect("seed v5");
        exec_ok(
            &mut s,
            "CREATE TABLE orders (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO orders VALUES (1, 'survives-v5'), (2, 'in-app-db')",
        );
        s.with_catalog_mut(|c| c.flush()).expect("flush");
    }

    // Rewrite rustsql.db to a genuine V5 catalog with BOTH surviving `orders` AND a real allocated
    // BTreeLeaf page in `pending_drop_roots`!
    let db_path = dir.path().join(DB_FILE_NAME);
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db_path)
            .expect("open db");
        let old_total_pages = (f.metadata().expect("meta").len() / (PAGE_SIZE as u64)) as u32;
        let mut sb_buf = [0u8; PAGE_SIZE];
        f.read_exact(&mut sb_buf).expect("read sb");
        let mut sb = Superblock::decode_and_verify(&sb_buf, old_total_pages).expect("decode sb");
        let cat_pid = sb.catalog_root_page;
        let pending_pid = sb.total_pages;
        sb.total_pages += 1;

        // Append a valid empty BTreeLeaf page at `pending_pid`.
        let mut leaf = [0u8; PAGE_SIZE];
        let mut lhdr = PageHeader::new(PageType::BTreeLeaf, pending_pid);
        lhdr.aux0 = (PAGE_SIZE as u32) << 16; // cell_count=0, free_end=PAGE_SIZE
        lhdr.aux1 = 0; // next_leaf = INVALID_PAGE_ID (0)
        lhdr.aux2 = 0;
        lhdr.encode(&mut leaf);
        stamp_page_checksum(&mut leaf);
        f.seek(SeekFrom::Start(u64::from(pending_pid) * (PAGE_SIZE as u64)))
            .expect("seek new leaf");
        f.write_all(&leaf).expect("write pending leaf");

        // Re-encode Superblock with bumped total_pages.
        let new_sb_page = sb.encode_page();
        f.seek(SeekFrom::Start(0)).expect("seek sb");
        f.write_all(&new_sb_page).expect("write sb");

        // Downgrade catalog page from V7 (check_count=0u16 + pending_drops=0u32 + 16B db tail + view_count=0u32)
        // to authentic V5 with pending_drop_roots = [pending_pid]!
        let cat_off = u64::from(cat_pid) * (PAGE_SIZE as u64);
        f.seek(SeekFrom::Start(cat_off)).expect("seek cat");
        let mut cat_page = [0u8; PAGE_SIZE];
        f.read_exact(&mut cat_page).expect("read cat");
        let mut chdr = PageHeader::decode(&cat_page, cat_pid).expect("decode cat hdr");
        let old_len = chdr.aux0 as usize;
        let orig = &cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + old_len];
        assert_eq!(u32::from_le_bytes(orig[0..4].try_into().unwrap()), 12);
        assert_eq!(&orig[old_len - 4..old_len], &0u32.to_le_bytes()); // ext_tlv_sections = 0
        let mut v10_buf = orig[..old_len - 4].to_vec();
        v10_buf[0..4].copy_from_slice(&10u32.to_le_bytes());
        let old_len = v10_buf.len();
        let orig = &v10_buf[..];
        assert_eq!(u32::from_le_bytes(orig[0..4].try_into().unwrap()), 10);
        assert_eq!(&orig[old_len - 4..old_len], &0u32.to_le_bytes()); // view_check_options = 0
        let mut v9_buf = orig[..old_len - 4].to_vec();
        v9_buf[0..4].copy_from_slice(&9u32.to_le_bytes());
        let old_len = v9_buf.len();
        let orig = &v9_buf[..];
        assert_eq!(u32::from_le_bytes(orig[0..4].try_into().unwrap()), 9);
        assert_eq!(&orig[old_len - 4..old_len], &0u32.to_le_bytes()); // table_stats = 0
        let mut v8_buf = orig[..old_len - 4].to_vec();
        v8_buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        let old_len = v8_buf.len();
        let orig = &v8_buf[..];
        assert_eq!(u32::from_le_bytes(orig[0..4].try_into().unwrap()), 8);
        assert_eq!(&orig[old_len - 4..old_len], &0u32.to_le_bytes()); // non_default_db_colls = 0
        let mut p = 4usize;
        assert_eq!(u32::from_le_bytes(orig[p..p + 4].try_into().unwrap()), 1);
        p += 4 + 4 + 1 + 4 + 4 + 8 + 8;
        let sk_len = u16::from_le_bytes(orig[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + sk_len;
        let pk_len = u16::from_le_bytes(orig[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + pk_len * 2;
        let col_cnt = u16::from_le_bytes(orig[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        assert_eq!(col_cnt, 2);
        let mut v7_buf: Vec<u8> = Vec::with_capacity(old_len);
        let mut cursor = 0usize;
        v7_buf.extend_from_slice(&7u32.to_le_bytes());
        cursor += 4;
        for _ in 0..col_cnt {
            let cn_len = u16::from_le_bytes(orig[p..p + 2].try_into().unwrap()) as usize;
            p += 2 + cn_len + 1 + 4 + 1;
            v7_buf.extend_from_slice(&orig[cursor..p]);
            let cid = u16::from_le_bytes(orig[p..p + 2].try_into().unwrap());
            assert!(matches!(cid, 46 | 63), "unexpected col collation id {cid}");
            assert_eq!(orig[p + 2], 0);
            p += 3;
            cursor = p;
        }
        let v7_tail_end = old_len - 4;
        let tbl_coll_pos = v7_tail_end - 24 - 2;
        v7_buf.extend_from_slice(&orig[cursor..tbl_coll_pos]);
        assert_eq!(
            u16::from_le_bytes(orig[tbl_coll_pos..tbl_coll_pos + 2].try_into().unwrap()),
            46
        );
        v7_buf.extend_from_slice(&orig[tbl_coll_pos + 2..v7_tail_end]);
        let old_len = v7_buf.len();
        let orig = &v7_buf[..];
        assert_eq!(u32::from_le_bytes(orig[0..4].try_into().unwrap()), 7);
        assert_eq!(&orig[old_len - 26..old_len - 24], &0u16.to_le_bytes()); // check_count = 0
        assert_eq!(&orig[old_len - 24..old_len - 20], &0u32.to_le_bytes()); // pending_drops = 0
        assert_eq!(&orig[old_len - 4..old_len], &0u32.to_le_bytes()); // view_count = 0
        let mut v5_payload = orig[..old_len - 26].to_vec();
        v5_payload[0..4].copy_from_slice(&5u32.to_le_bytes());
        v5_payload.extend_from_slice(&1u32.to_le_bytes());
        v5_payload.extend_from_slice(&pending_pid.to_le_bytes());

        cat_page[PAGE_HEADER_SIZE..].fill(0);
        cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + v5_payload.len()]
            .copy_from_slice(&v5_payload);
        chdr.aux0 = v5_payload.len() as u32;
        chdr.aux2 = v5_payload.len() as u32;
        chdr.encode(&mut cat_page);
        stamp_page_checksum(&mut cat_page);
        f.seek(SeekFrom::Start(cat_off)).expect("seek cat write");
        f.write_all(&cat_page).expect("write v5 cat");
        f.sync_all().expect("sync");
    }

    // Start LoopbackServer with `--database app`: open_with_stores drains `pending_pid` AND
    // must STILL adopt surviving `orders` into `app` (NOT strand it in `default`!).
    {
        let cfg = ServerConfig::new(0, "admin", "AdminSecret#9", "app").with_data_dir(dir.path());
        let mut srv = LoopbackServer::bind(cfg).expect("bind server on V5+pending");
        let mut c = WireClient::connect(srv.port(), "admin", "AdminSecret#9", Some("app"))
            .expect("connect to app");
        let WireReply::Rows { rows, .. } = c.query("SELECT id, item FROM orders ORDER BY id")
        else {
            panic!("orders must be visible inside app");
        };
        assert_eq!(
            rows,
            vec![
                vec![Some("1".into()), Some("survives-v5".into())],
                vec![Some("2".into()), Some("in-app-db".into())],
            ]
        );
        let WireReply::Rows { rows, .. } = c.query("SHOW DATABASES") else {
            panic!("SHOW DATABASES");
        };
        assert_eq!(
            rows,
            vec![
                vec![Some("information_schema".into())],
                vec![Some("performance_schema".into())],
                vec![Some("app".into())],
            ],
            "no phantom default database must remain after V5 pending-drop recovery"
        );
        c.quit();
        srv.shutdown();
    }

    // Finding #7: Session::open_with_config(SessionConfig::default(), dir) AND CLI script runner
    // must automatically adopt catalog's `default_db` ("app") instead of failing in `"default"`!
    {
        let mut s = Session::open_with_config(SessionConfig::default(), dir.path())
            .expect("open_with_config");
        assert_eq!(
            query_rows(&mut s, "SELECT DATABASE()"),
            vec![vec![Value::Text("app".into())]]
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, item FROM orders ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("survives-v5".into())],
                vec![Value::Int(2), Value::Text("in-app-db".into())],
            ]
        );
        assert!(
            s.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify integrity after V5 pending drain")
                .is_some()
        );
    }

    // Real CLI script mode (`rustsql --data-dir <dir>`)
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .args(["--data-dir", dir.path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustsql cli");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"SELECT DATABASE();\nSELECT id, item FROM orders ORDER BY id;\n")
        .unwrap();
    let out = child.wait_with_output().expect("wait cli");
    assert!(
        out.status.success(),
        "CLI script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("app"), "expected DATABASE()=app: {stdout}");
    assert!(
        stdout.contains("survives-v5") && stdout.contains("in-app-db"),
        "expected orders rows in CLI output: {stdout}"
    );
}

#[test]
fn block_b4_pr9_preview_alter_and_colliding_dotted_backup_names() {
    // Covers Finding #3 (`preview_alter` cross-DB FK checks & canonical keys) and Finding #4
    // (collision-free backup digests & integrity stats for dotted/backtick table names).
    let src_dir = TempDirGuard::new("pr9_admin_src");
    let bak_dir = TempDirGuard::new("pr9_admin_bak");
    let rest_dir = TempDirGuard::new("pr9_admin_rest");

    {
        let mut s = Session::open(src_dir.path()).expect("open");
        exec_ok(&mut s, "CREATE DATABASE sales");
        exec_ok(&mut s, "CREATE DATABASE audit");

        // Conflicting default-DB `orders` has row (999), while `sales.orders` has row (10)!
        exec_ok(
            &mut s,
            "CREATE TABLE orders (id INT PRIMARY KEY, v VARCHAR(16))",
        );
        exec_ok(&mut s, "INSERT INTO orders VALUES (999, 'default-only')");

        // Literal dotted table name `` `sales.orders` `` in default DB AND `orders` in DB `sales`
        // AND a table starting with a literal backtick in default DB!
        exec_ok(
            &mut s,
            "CREATE TABLE `sales.orders` (id INT PRIMARY KEY, tag VARCHAR(32))",
        );
        exec_ok(
            &mut s,
            "INSERT INTO `sales.orders` VALUES (1, 'dotted-in-default')",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE ```sales``.``orders``` (id INT PRIMARY KEY, tag VARCHAR(32))",
        );
        exec_ok(
            &mut s,
            "INSERT INTO ```sales``.``orders``` VALUES (2, 'backtick-in-default')",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE sales.orders (id INT PRIMARY KEY, tag VARCHAR(32))",
        );
        exec_ok(
            &mut s,
            "INSERT INTO sales.orders VALUES (10, 'in-sales-db')",
        );

        exec_ok(
            &mut s,
            "CREATE TABLE audit.events (eid INT PRIMARY KEY, oid INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO audit.events VALUES (1, 10)");

        // Finding #3: preview_alter ADD FOREIGN KEY referencing `sales.orders(id)` must validate
        // against `sales.orders` (has 10), NOT default `orders` (has 999)!
        let preview_ok = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE audit.events ADD CONSTRAINT fk_ev_ord FOREIGN KEY (oid) REFERENCES sales.orders(id)",
                )
            })
            .expect("preview valid cross-db fk");
        assert!(
            preview_ok.safe_to_execute,
            "preview_alter must resolve sales.orders(10), got errors: {:?}",
            preview_ok.precheck_errors
        );

        // ADD COLUMN with DEFAULT 10 and a foreign key to sales.orders(id) -> safe!
        let preview_inline_ok = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE audit.events ADD COLUMN oid2 INT DEFAULT 10, ADD FOREIGN KEY (oid2) REFERENCES sales.orders(id)",
                )
            })
            .expect("preview inline cross-db fk");
        assert!(
            preview_inline_ok.safe_to_execute,
            "inline backfill 10 must validate against sales.orders: {:?}",
            preview_inline_ok.precheck_errors
        );

        // Attach the real FK, then check DROP COLUMN incoming-FK preview:
        // - Dropping `orders.id` (default DB) must NOT claim `audit.events` references it!
        // - Dropping `sales.orders.id` MUST report incoming FK from `events`!
        exec_ok(
            &mut s,
            "ALTER TABLE audit.events ADD CONSTRAINT fk_ev_ord FOREIGN KEY (oid) REFERENCES sales.orders(id)",
        );
        let drop_default_preview = s
            .with_catalog_mut(|c| preview_alter(c, "ALTER TABLE orders DROP COLUMN id"))
            .expect("preview drop default orders.id");
        assert!(
            !drop_default_preview
                .precheck_errors
                .iter()
                .any(|e| e.contains("fk_ev_ord")),
            "default.orders must NOT report incoming FK targeting sales.orders: {:?}",
            drop_default_preview.precheck_errors
        );
        let drop_sales_preview = s
            .with_catalog_mut(|c| preview_alter(c, "ALTER TABLE sales.orders DROP COLUMN id"))
            .expect("preview drop sales.orders.id");
        assert!(
            drop_sales_preview
                .precheck_errors
                .iter()
                .any(|e| e.contains("fk_ev_ord")),
            "sales.orders MUST report incoming FK fk_ev_ord: {:?}",
            drop_sales_preview.precheck_errors
        );

        // Orphan check: default `orders` has 999, `sales.orders` does NOT -> preview ADD FK with
        // an orphan 999 in a second child table MUST fail!
        exec_ok(
            &mut s,
            "CREATE TABLE audit.bad_events (eid INT PRIMARY KEY, oid INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO audit.bad_events VALUES (1, 999)");
        let preview_orphan = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE audit.bad_events ADD FOREIGN KEY (oid) REFERENCES sales.orders(id)",
                )
            })
            .expect("preview orphan");
        assert!(
            !preview_orphan.safe_to_execute,
            "default.orders(999) must NOT mask orphan 999 against sales.orders"
        );

        // Finding #4: verify_integrity() stats.tables must keep ALL 6 tables distinct (zero collisions!)
        let stats = s
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify")
            .expect("persistent stats");
        assert_eq!(
            stats.tables.len(),
            6,
            "all 6 tables including colliding dotted & backtick names must appear distinctly: {:?}",
            stats.tables.keys().collect::<Vec<_>>()
        );
    }

    // Backup -> verify -> restore must preserve ALL 6 tables with zero digest key collisions!
    let bak_target = bak_dir.path().join("bak");
    let rest_target = rest_dir.path().join("rest");
    let manifest = backup_data_dir(src_dir.path(), &bak_target).expect("backup colliding names");
    assert_eq!(
        manifest.table_digests.len(),
        6,
        "manifest must contain all 6 tables without key collision: {:?}",
        manifest.table_digests.keys().collect::<Vec<_>>()
    );
    let ver = verify_backup(&bak_target).expect("verify backup");
    assert!(ver.verified);
    assert_eq!(ver.tables_verified, 6);
    restore_backup(&bak_target, &rest_target).expect("restore backup");
    {
        let mut r = Session::open(&rest_target).expect("open restored");
        assert_eq!(
            query_rows(&mut r, "SELECT id, tag FROM `sales.orders`"),
            vec![vec![Value::Int(1), Value::Text("dotted-in-default".into())]]
        );
        assert_eq!(
            query_rows(&mut r, "SELECT id, tag FROM ```sales``.``orders```"),
            vec![vec![
                Value::Int(2),
                Value::Text("backtick-in-default".into())
            ]]
        );
        assert_eq!(
            query_rows(&mut r, "SELECT id, tag FROM sales.orders"),
            vec![vec![Value::Int(10), Value::Text("in-sales-db".into())]]
        );
    }
}

#[test]
fn block_b4_pr9_case_variant_fk_cascades_wildcards_and_security_privs() {
    // Covers Finding #6 (case-variant parent tables in cascades & renames),
    // Finding #8 (multi-DB unqualified wildcard `SELECT users.*` matching MySQL 8.4),
    // Finding #9 (SEC_0001 FK parent privilege enforcement), and
    // Finding #10 (SEC_0002 ALTER TABLE RENAME privilege enforcement).

    // --- Finding #6: Case-variant parent tables across InMemory, Persistent, SharedCatalog ---
    fn run_case_fk_test(s: &mut Session, label: &str) {
        exec_ok(s, "CREATE TABLE parent (id INT PRIMARY KEY)");
        exec_ok(s, "CREATE TABLE Parent (id INT PRIMARY KEY)");
        exec_ok(
            s,
            "CREATE TABLE child (\
                id INT PRIMARY KEY, \
                pid INT NOT NULL, \
                CONSTRAINT fk_lower FOREIGN KEY (pid) REFERENCES parent(id) ON DELETE CASCADE\
            )",
        );
        exec_ok(s, "INSERT INTO parent VALUES (1)");
        exec_ok(s, "INSERT INTO Parent VALUES (1)");
        exec_ok(s, "INSERT INTO child VALUES (10, 1)");

        // Deleting from `Parent` MUST NOT cascade into `child` (which references `parent`)!
        exec_ok(s, "DELETE FROM Parent WHERE id = 1");
        assert_eq!(
            query_rows(s, "SELECT id, pid FROM child"),
            vec![vec![Value::Int(10), Value::Int(1)]],
            "{label}: DELETE FROM Parent must not cascade into FK referencing lowercase parent"
        );

        // Renaming `Parent` MUST NOT retarget `child`'s FK away from `parent`!
        exec_ok(s, "ALTER TABLE Parent RENAME TO ParentMoved");
        let ddl = match &query_rows(s, "SHOW CREATE TABLE child")[0][1] {
            Value::Text(t) => t.clone(),
            _ => panic!("expected text ddl"),
        };
        assert!(
            ddl.contains("REFERENCES `parent`") && !ddl.contains("ParentMoved"),
            "{label}: renaming Parent must not retarget child FK: {ddl}"
        );

        // Deleting from `parent` DOES cascade and delete `child` row (10, 1)!
        exec_ok(s, "DELETE FROM parent WHERE id = 1");
        assert!(
            query_rows(s, "SELECT id FROM child").is_empty(),
            "{label}: DELETE FROM parent must still cascade"
        );
    }

    let mut mem = Session::new();
    run_case_fk_test(&mut mem, "in_memory");

    let pdir = TempDirGuard::new("pr9_case_fk_p");
    {
        let mut p = Session::open(pdir.path()).expect("open");
        run_case_fk_test(&mut p, "persistent");
    }
    let sdir = TempDirGuard::new("pr9_case_fk_s");
    {
        let sc = SharedCatalog::open(sdir.path()).expect("open shared");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
        run_case_fk_test(&mut s, "shared");
    }

    // --- Finding #8: Unqualified table wildcard `SELECT users.*` across two DBs (MySQL 8.4) ---
    let mut w = Session::new();
    exec_ok(&mut w, "CREATE DATABASE d1");
    exec_ok(&mut w, "CREATE DATABASE d2");
    exec_ok(
        &mut w,
        "CREATE TABLE d1.users (id INT PRIMARY KEY, name VARCHAR(16))",
    );
    exec_ok(
        &mut w,
        "CREATE TABLE d2.users (id INT PRIMARY KEY, role VARCHAR(16))",
    );
    exec_ok(&mut w, "INSERT INTO d1.users VALUES (1, 'alice')");
    exec_ok(&mut w, "INSERT INTO d2.users VALUES (1, 'admin')");

    let wc_sql = "SELECT users.* FROM d1.users JOIN d2.users ON d1.users.id = d2.users.id";
    let QueryOutput::Rows { columns, rows } = w.execute_one(wc_sql).expect("users.* query") else {
        panic!("expected rows");
    };
    let col_info: Vec<(Option<&str>, &str)> = columns
        .iter()
        .map(|c| (c.schema.as_deref(), c.name.as_str()))
        .collect();
    assert_eq!(
        col_info,
        vec![
            (Some("d1"), "id"),
            (Some("d1"), "name"),
            (Some("d2"), "id"),
            (Some("d2"), "role"),
        ],
        "SELECT users.* must expand all matching tables in FROM order (MySQL 8.4 parity)"
    );
    assert_eq!(
        rows,
        vec![vec![
            Value::Int(1),
            Value::Text("alice".into()),
            Value::Int(1),
            Value::Text("admin".into()),
        ]]
    );
    // Prepared column inference MUST return the exact same 4 columns + schemas!
    let (_, prep_cols) = w.prepare_statement(wc_sql).expect("prepare users.*");
    let prep_info: Vec<(Option<&str>, &str)> = prep_cols
        .iter()
        .map(|c| (c.schema.as_deref(), c.name.as_str()))
        .collect();
    assert_eq!(prep_info, col_info);

    // --- Findings #9 (SEC_0001) & #10 (SEC_0002): FK & RENAME privilege boundaries ---
    let sc = SharedCatalog::new();
    let acct = AccountStore::new_in_memory("root", "rootpw").expect("acct");
    let mut root = Session::with_shared_catalog(
        SessionConfig {
            database: Some("default".into()),
            current_user: Some("root".into()),
            ..Default::default()
        },
        sc.clone(),
    )
    .with_account_store(acct.clone());

    for sql in [
        "CREATE DATABASE own_db",
        "CREATE DATABASE secret_db",
        "CREATE DATABASE dest_db",
        "CREATE TABLE secret_db.vault (id INT PRIMARY KEY)",
        "CREATE TABLE own_db.existing (id INT PRIMARY KEY, vid INT)",
        "CREATE TABLE own_db.movable (id INT PRIMARY KEY)",
        "CREATE USER 'limited'@'127.0.0.1' IDENTIFIED BY 'LimSecret#9'",
        "GRANT CREATE, ALTER, SELECT ON own_db.* TO 'limited'@'127.0.0.1'",
        "GRANT CREATE ON dest_db.* TO 'limited'@'127.0.0.1'",
    ] {
        exec_ok(&mut root, sql);
    }

    let mut lim = Session::with_shared_catalog(
        SessionConfig {
            database: Some("own_db".into()),
            current_user: Some("limited".into()),
            ..Default::default()
        },
        sc.clone(),
    )
    .with_account_store(acct);

    // SEC_0001: ALL 4 forms of attaching an FK to unauthorized `secret_db.vault` MUST fail 1142!
    for fk_sql in [
        "CREATE TABLE own_db.c1 (id INT PRIMARY KEY, vid INT, FOREIGN KEY (vid) REFERENCES secret_db.vault(id))",
        "CREATE TABLE own_db.c2 (id INT PRIMARY KEY, vid INT, FOREIGN KEY (vid) REFERENCES secret_db.vault(id))",
        "ALTER TABLE own_db.existing ADD COLUMN vid2 INT, ADD FOREIGN KEY (vid2) REFERENCES secret_db.vault(id)",
        "ALTER TABLE own_db.existing ADD FOREIGN KEY (vid) REFERENCES secret_db.vault(id)",
    ] {
        assert_err_code(&mut lim, fk_sql, 1142, "42000");
    }
    // The REFERENCES of a column makes no foreign key, and MySQL asks for no privilege.
    exec_ok(
        &mut lim,
        "CREATE TABLE own_db.c3 (id INT PRIMARY KEY, vid INT REFERENCES secret_db.vault(id))",
    );
    // As in MySQL, REFERENCES on secret_db.vault is what an FK to it needs.
    exec_ok(
        &mut root,
        "GRANT REFERENCES ON secret_db.vault TO 'limited'@'127.0.0.1'",
    );
    exec_ok(
        &mut lim,
        "CREATE TABLE own_db.c_ok (id INT PRIMARY KEY, vid INT, FOREIGN KEY (vid) REFERENCES secret_db.vault(id))",
    );

    // SEC_0002: ALTER TABLE ... RENAME TO requires ALTER+DROP on source AND CREATE+INSERT on dest!
    // Currently `limited` has ALTER (missing DROP) on own_db.* and CREATE (missing INSERT) on dest_db.*
    assert_err_code(
        &mut lim,
        "ALTER TABLE own_db.movable RENAME TO dest_db.moved",
        1142,
        "42000",
    );
    // Same-DB rename also fails without DROP + INSERT!
    assert_err_code(
        &mut lim,
        "ALTER TABLE own_db.movable RENAME TO own_db.moved_same",
        1142,
        "42000",
    );
    // Grant DROP on own_db.* -> still missing INSERT on dest_db.* -> MUST fail 1142!
    exec_ok(&mut root, "GRANT DROP ON own_db.* TO 'limited'@'127.0.0.1'");
    assert_err_code(
        &mut lim,
        "ALTER TABLE own_db.movable RENAME TO dest_db.moved",
        1142,
        "42000",
    );
    // Grant INSERT on dest_db.* -> now has ALTER+DROP on own_db and CREATE+INSERT on dest_db -> succeeds!
    exec_ok(
        &mut root,
        "GRANT INSERT ON dest_db.* TO 'limited'@'127.0.0.1'",
    );
    exec_ok(
        &mut lim,
        "ALTER TABLE own_db.movable RENAME TO dest_db.moved",
    );
}

#[test]
fn block_b4_pr9_round2_default_db_restart_preview_ci_prep_use_and_self_fk() {
    // Covers all 4 round-2 Devin Review findings on PR #9:
    // 1. Fresh V6 server with `--database default` -> `CREATE TABLE orders` -> restart with
    //    `--database app` keeps `default.orders` in `default` and creates `app` separately
    //    (plus restarting an empty `--database default` server with `--database app`).
    // 2. `preview_alter` matches actual FK resolution by falling back to case-insensitive
    //    parent table lookup within the same resolved database.
    // 3. Prepared `USE db1` executed while live DB is `db2` (with `prepare_db == db1`)
    //    commits the database switch to `db1`.
    // 4. Mixed-case self-referencing FK (`CREATE TABLE Nodes ... REFERENCES nodes(id)`)
    //    canonicalizes to `Nodes` when no exact-case competing `nodes` exists, and still
    //    targets `nodes` when an exact-case competing `nodes` table DOES exist.

    // --- Finding #1 (Case A): V6 `--database default` with tables restarted with `--database app` ---
    {
        let dir = TempDirGuard::new("pr9_r2_def_tables");
        {
            let cfg =
                ServerConfig::new(0, "admin", "AdminSecret#9", "default").with_data_dir(dir.path());
            let mut srv = LoopbackServer::bind(cfg).expect("bind default server");
            let mut c = WireClient::connect(srv.port(), "admin", "AdminSecret#9", Some("default"))
                .expect("connect default");
            assert!(matches!(
                c.query("CREATE TABLE orders (id INT PRIMARY KEY, tag VARCHAR(32) NOT NULL)"),
                WireReply::Ok { .. }
            ));
            assert!(matches!(
                c.query("INSERT INTO orders VALUES (1, 'stays-in-default')"),
                WireReply::Ok { .. }
            ));
            c.quit();
            srv.shutdown();
        }
        {
            let cfg =
                ServerConfig::new(0, "admin", "AdminSecret#9", "app").with_data_dir(dir.path());
            let mut srv = LoopbackServer::bind(cfg).expect("restart with --database app");
            let mut c = WireClient::connect(srv.port(), "admin", "AdminSecret#9", Some("app"))
                .expect("connect app");
            let WireReply::Rows { rows, .. } = c.query("SHOW DATABASES") else {
                panic!("SHOW DATABASES");
            };
            assert_eq!(
                rows,
                vec![
                    vec![Some("information_schema".into())],
                    vec![Some("performance_schema".into())],
                    vec![Some("app".into())],
                    vec![Some("default".into())],
                ],
                "restarting V6 --database default dir with --database app must keep both DBs"
            );
            // `app` must be empty (`orders` was NOT moved from `default` into `app`!)
            assert!(matches!(
                c.query("SELECT * FROM orders"),
                WireReply::Err { errno: 1146, .. }
            ));
            let WireReply::Rows { rows, .. } = c.query("SELECT id, tag FROM `default`.orders")
            else {
                panic!("default.orders must remain intact");
            };
            assert_eq!(
                rows,
                vec![vec![Some("1".into()), Some("stays-in-default".into())]]
            );
            c.quit();
            srv.shutdown();
        }
    }

    // --- Finding #1 (Case A2): V6 `--database default` (empty) restarted with `--database app` ---
    {
        let dir = TempDirGuard::new("pr9_r2_def_empty");
        {
            let cfg =
                ServerConfig::new(0, "admin", "AdminSecret#9", "default").with_data_dir(dir.path());
            let mut srv = LoopbackServer::bind(cfg).expect("bind empty default server");
            srv.shutdown();
        }
        {
            let cfg =
                ServerConfig::new(0, "admin", "AdminSecret#9", "app").with_data_dir(dir.path());
            let mut srv = LoopbackServer::bind(cfg).expect("restart empty default with app");
            let mut c = WireClient::connect(srv.port(), "admin", "AdminSecret#9", Some("app"))
                .expect("connect app");
            let WireReply::Rows { rows, .. } = c.query("SHOW DATABASES") else {
                panic!("SHOW DATABASES");
            };
            assert_eq!(
                rows,
                vec![
                    vec![Some("information_schema".into())],
                    vec![Some("performance_schema".into())],
                    vec![Some("app".into())],
                    vec![Some("default".into())],
                ]
            );
            c.quit();
            srv.shutdown();
        }
    }

    // --- Finding #2: `preview_alter` case-insensitive parent fallback matching `session.rs` ---
    {
        let mut s = Session::new();
        exec_ok(&mut s, "CREATE DATABASE sales");
        exec_ok(&mut s, "CREATE DATABASE audit");
        exec_ok(
            &mut s,
            "CREATE TABLE sales.orders (id INT PRIMARY KEY, total INT)",
        );
        exec_ok(&mut s, "INSERT INTO sales.orders VALUES (10, 500)");
        exec_ok(
            &mut s,
            "CREATE TABLE audit.events (eid INT PRIMARY KEY, oid INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO audit.events VALUES (1, 10)");

        let preview = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE audit.events ADD CONSTRAINT fk_ev_ci FOREIGN KEY (oid) REFERENCES sales.ORDERS(id)",
                )
            })
            .expect("preview mixed-case parent FK");
        assert!(
            preview.safe_to_execute,
            "preview_alter must accept case-insensitive parent match just like ALTER TABLE: {:?}",
            preview.precheck_errors
        );
        // Actual execution must agree and canonicalize `ref_table` to `orders`.
        exec_ok(
            &mut s,
            "ALTER TABLE audit.events ADD CONSTRAINT fk_ev_ci FOREIGN KEY (oid) REFERENCES sales.ORDERS(id)",
        );
        let ddl = match &query_rows(&mut s, "SHOW CREATE TABLE audit.events")[0][1] {
            Value::Text(t) => t.clone(),
            _ => panic!("expected text ddl"),
        };
        assert!(
            ddl.contains("REFERENCES `sales`.`orders`"),
            "FK must canonicalize to sales.orders: {ddl}"
        );
    }

    // --- Finding #3: Prepared `USE db1` (prepared in `db1`) switches live DB from `db2` -> `db1` ---
    {
        let dir = TempDirGuard::new("pr9_r2_prep_use");
        let cfg = ServerConfig::new(0, "admin", "AdminSecret#9", "db1").with_data_dir(dir.path());
        let mut srv = LoopbackServer::bind(cfg).expect("bind server");
        let mut c = WireClient::connect(srv.port(), "admin", "AdminSecret#9", Some("db1"))
            .expect("connect db1");
        assert!(matches!(
            c.query("CREATE DATABASE db2"),
            WireReply::Ok { .. }
        ));

        // Prepare `USE db1` while active DB is `db1` (`prepare_db = Some("db1")`).
        let mut prep_use = vec![COM_STMT_PREPARE];
        prep_use.extend_from_slice(b"USE db1");
        write_packet(&mut c.stream, 0, &prep_use).expect("send prepare USE db1");
        c.stream.flush().expect("flush");
        let (_, pp) = read_packet(&mut c.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(pp[0], 0x00, "prepare USE db1 failed: {pp:?}");
        let use_stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());

        // Switch live DB to `db2`.
        assert!(matches!(c.init_db("db2"), WireReply::Ok { .. }));
        let WireReply::Rows { rows, .. } = c.query("SELECT DATABASE()") else {
            panic!("DATABASE()");
        };
        assert_eq!(rows, vec![vec![Some("db2".into())]]);

        // Execute prepared `USE db1`: MUST switch live DB from `db2` to `db1`!
        let mut exec_use = vec![COM_STMT_EXECUTE];
        exec_use.extend_from_slice(&use_stmt_id.to_le_bytes());
        exec_use.push(0); // flags
        exec_use.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        write_packet(&mut c.stream, 0, &exec_use).expect("send execute USE db1");
        c.stream.flush().expect("flush");
        let (_, ok_pkt) = read_packet(&mut c.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(
            ok_pkt[0], 0x00,
            "execute prepared USE db1 failed: {ok_pkt:?}"
        );

        let WireReply::Rows { rows, .. } = c.query("SELECT DATABASE()") else {
            panic!("DATABASE() after prepared USE db1");
        };
        assert_eq!(
            rows,
            vec![vec![Some("db1".into())]],
            "prepared USE db1 must switch live session DB back to db1"
        );

        c.quit();
        srv.shutdown();
    }

    // --- Finding #4: Mixed-case self-referencing FK across InMemory, Persistent, SharedCatalog ---
    fn run_mixed_case_self_fk_test(s: &mut Session, label: &str) {
        // 4a. No competing `nodes` table: `CREATE TABLE Nodes ... REFERENCES nodes(id)` self-refs `Nodes`!
        exec_ok(
            s,
            "CREATE TABLE Nodes (\
                id INT PRIMARY KEY, \
                parent_id INT, \
                FOREIGN KEY (parent_id) REFERENCES nodes(id) ON DELETE CASCADE\
            )",
        );
        let ddl = match &query_rows(s, "SHOW CREATE TABLE Nodes")[0][1] {
            Value::Text(t) => t.clone(),
            _ => panic!("expected ddl"),
        };
        assert!(
            ddl.contains("REFERENCES `Nodes`"),
            "{label}: mixed-case self-ref must canonicalize to `Nodes`: {ddl}"
        );
        exec_ok(s, "INSERT INTO Nodes VALUES (1, NULL), (2, 1)");
        assert_err_code(s, "INSERT INTO Nodes VALUES (3, 999)", 1452, "23000");
        // Self-cascade works because `ref_table` was canonicalized to `Nodes`!
        exec_ok(s, "DELETE FROM Nodes WHERE id = 1");
        assert!(
            query_rows(s, "SELECT id FROM Nodes").is_empty(),
            "{label}: mixed-case self-ref ON DELETE CASCADE must delete child row"
        );
        // Rename retargets canonical `Nodes` -> `TreeNodes` cleanly!
        exec_ok(s, "ALTER TABLE Nodes RENAME TO TreeNodes");
        let renamed_ddl = match &query_rows(s, "SHOW CREATE TABLE TreeNodes")[0][1] {
            Value::Text(t) => t.clone(),
            _ => panic!("expected ddl"),
        };
        assert!(
            renamed_ddl.contains("REFERENCES `TreeNodes`"),
            "{label}: rename must retarget canonicalized self-FK: {renamed_ddl}"
        );

        // 4b. When exact-case competing `items` EXISTS, `CREATE TABLE Items ... REFERENCES items(id)`
        // MUST reference `items` (NOT self-reference `Items`)!
        exec_ok(s, "CREATE TABLE items (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO items VALUES (100)");
        exec_ok(
            s,
            "CREATE TABLE Items (\
                id INT PRIMARY KEY, \
                item_id INT, \
                FOREIGN KEY (item_id) REFERENCES items(id)\
            )",
        );
        exec_ok(s, "INSERT INTO Items VALUES (1, 100)");
        assert_err_code(s, "INSERT INTO Items VALUES (2, 1)", 1452, "23000");
    }

    let mut mem = Session::new();
    run_mixed_case_self_fk_test(&mut mem, "in_memory");

    let pdir = TempDirGuard::new("pr9_r2_self_fk_p");
    {
        let mut p = Session::open(pdir.path()).expect("open persistent");
        run_mixed_case_self_fk_test(&mut p, "persistent");
    }
    let sdir = TempDirGuard::new("pr9_r2_self_fk_s");
    {
        let sc = SharedCatalog::open(sdir.path()).expect("open shared");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
        run_mixed_case_self_fk_test(&mut s, "shared");
    }
}
