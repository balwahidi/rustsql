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
    read_packet, write_lenenc_int, write_packet,
};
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
            "rustsql_block_b3_{tag}_{}_{seq}",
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
// 1. Window Functions: Ranking, Offset, Frames, CTE Top-N, Grouped+Windowed
// ============================================================================

#[test]
fn block_b3_window_functions_frames_ctes_grouped_and_errors() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE emp (\
            id INT PRIMARY KEY, \
            dept VARCHAR(16), \
            name VARCHAR(32) NOT NULL, \
            salary INT NOT NULL, \
            bonus INT\
        )",
    );
    exec_ok(
        &mut s,
        "INSERT INTO emp VALUES \
            (1, 'eng', 'Alice', 100, 10), \
            (2, 'eng', 'Bob', 120, NULL), \
            (3, 'eng', 'Carol', 120, 20), \
            (4, 'eng', 'Dave', 150, 10), \
            (5, 'sales', 'Eve', 90, 5), \
            (6, 'sales', 'Frank', 90, 5), \
            (7, 'sales', 'Grace', 110, NULL), \
            (8, NULL, 'Heidi', 80, NULL), \
            (9, NULL, 'Ivan', 80, 15)",
    );

    // Ranking + LAG/LEAD across NULL and non-NULL partitions with ties
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, \
                ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC, id ASC), \
                RANK() OVER (PARTITION BY dept ORDER BY salary DESC), \
                DENSE_RANK() OVER (PARTITION BY dept ORDER BY salary DESC), \
                LAG(name) OVER (PARTITION BY dept ORDER BY id ASC), \
                LEAD(name, 1, 'END') OVER (PARTITION BY dept ORDER BY id ASC) \
             FROM emp WHERE dept = 'eng' ORDER BY id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::BigInt(4),
                Value::BigInt(4),
                Value::BigInt(3),
                Value::Null,
                Value::Text("Bob".into())
            ],
            vec![
                Value::Int(2),
                Value::BigInt(2),
                Value::BigInt(2),
                Value::BigInt(2),
                Value::Text("Alice".into()),
                Value::Text("Carol".into())
            ],
            vec![
                Value::Int(3),
                Value::BigInt(3),
                Value::BigInt(2),
                Value::BigInt(2),
                Value::Text("Bob".into()),
                Value::Text("Dave".into())
            ],
            vec![
                Value::Int(4),
                Value::BigInt(1),
                Value::BigInt(1),
                Value::BigInt(1),
                Value::Text("Carol".into()),
                Value::Text("END".into())
            ],
        ]
    );

    // Default RANGE peer-group frame vs ROWS running frame vs whole partition + FIRST/LAST_VALUE
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, \
                SUM(salary) OVER (PARTITION BY dept ORDER BY salary ASC), \
                SUM(salary) OVER (PARTITION BY dept ORDER BY salary ASC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW), \
                SUM(salary) OVER (PARTITION BY dept), \
                FIRST_VALUE(name) OVER (PARTITION BY dept ORDER BY salary ASC, id ASC), \
                LAST_VALUE(name) OVER (PARTITION BY dept ORDER BY salary ASC, id ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) \
             FROM emp WHERE dept = 'eng' ORDER BY id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Decimal(rustsql::DecimalVal::new(100, 0)),
                Value::Decimal(rustsql::DecimalVal::new(100, 0)),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Text("Alice".into()),
                Value::Text("Dave".into())
            ],
            vec![
                Value::Int(2),
                Value::Decimal(rustsql::DecimalVal::new(340, 0)),
                Value::Decimal(rustsql::DecimalVal::new(220, 0)),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Text("Alice".into()),
                Value::Text("Dave".into())
            ],
            vec![
                Value::Int(3),
                Value::Decimal(rustsql::DecimalVal::new(340, 0)),
                Value::Decimal(rustsql::DecimalVal::new(340, 0)),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Text("Alice".into()),
                Value::Text("Dave".into())
            ],
            vec![
                Value::Int(4),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::Text("Alice".into()),
                Value::Text("Dave".into())
            ],
        ]
    );

    // Sliding ROWS frames including empty frames
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, \
                SUM(salary) OVER (PARTITION BY dept ORDER BY id ASC ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING), \
                SUM(salary) OVER (PARTITION BY dept ORDER BY id ASC ROWS BETWEEN 2 FOLLOWING AND 3 FOLLOWING), \
                COUNT(*) OVER (PARTITION BY dept ORDER BY id ASC ROWS BETWEEN 2 FOLLOWING AND 3 FOLLOWING) \
             FROM emp WHERE dept = 'eng' ORDER BY id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Decimal(rustsql::DecimalVal::new(220, 0)),
                Value::Decimal(rustsql::DecimalVal::new(270, 0)),
                Value::BigInt(2)
            ],
            vec![
                Value::Int(2),
                Value::Decimal(rustsql::DecimalVal::new(340, 0)),
                Value::Decimal(rustsql::DecimalVal::new(150, 0)),
                Value::BigInt(1)
            ],
            vec![
                Value::Int(3),
                Value::Decimal(rustsql::DecimalVal::new(390, 0)),
                Value::Null,
                Value::BigInt(0)
            ],
            vec![
                Value::Int(4),
                Value::Decimal(rustsql::DecimalVal::new(270, 0)),
                Value::Null,
                Value::BigInt(0)
            ],
        ]
    );

    // Top-N per group via CTE + ROW_NUMBER
    assert_eq!(
        query_rows(
            &mut s,
            "WITH ranked AS (\
                SELECT id, dept, salary, \
                    ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC, id ASC) AS rn \
                FROM emp\
             ) SELECT id, dept, rn FROM ranked WHERE rn = 1 ORDER BY id"
        ),
        vec![
            vec![Value::Int(4), Value::Text("eng".into()), Value::BigInt(1)],
            vec![Value::Int(7), Value::Text("sales".into()), Value::BigInt(1)],
            vec![Value::Int(8), Value::Null, Value::BigInt(1)],
        ]
    );

    // Window over GROUP BY aggregates
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT dept, SUM(salary), \
                RANK() OVER (ORDER BY SUM(salary) DESC), \
                SUM(SUM(salary)) OVER (ORDER BY dept ASC) \
             FROM emp WHERE dept IS NOT NULL GROUP BY dept ORDER BY dept"
        ),
        vec![
            vec![
                Value::Text("eng".into()),
                Value::Decimal(rustsql::DecimalVal::new(490, 0)),
                Value::BigInt(1),
                Value::Decimal(rustsql::DecimalVal::new(490, 0))
            ],
            vec![
                Value::Text("sales".into()),
                Value::Decimal(rustsql::DecimalVal::new(290, 0)),
                Value::BigInt(2),
                Value::Decimal(rustsql::DecimalVal::new(780, 0))
            ],
        ]
    );

    // Tableless window function
    assert_eq!(
        query_rows(&mut s, "SELECT ROW_NUMBER() OVER (), COUNT(*) OVER ()"),
        vec![vec![Value::BigInt(1), Value::BigInt(1)]]
    );

    // Disallowed contexts (3593), frame errors (3586), and DISTINCT in window (1235)
    assert_err_code(
        &mut s,
        "SELECT id FROM emp WHERE ROW_NUMBER() OVER () = 1",
        3593,
    );
    assert_err_code(
        &mut s,
        "SELECT dept FROM emp GROUP BY dept HAVING RANK() OVER () = 1",
        3593,
    );
    assert_err_code(
        &mut s,
        "SELECT SUM(ROW_NUMBER() OVER ()) OVER () FROM emp",
        3593,
    );
    assert_err_code(
        &mut s,
        "SELECT SUM(salary) OVER (ORDER BY id ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) FROM emp",
        3586,
    );
    assert_err_code(&mut s, "SELECT COUNT(DISTINCT dept) OVER () FROM emp", 1235);
    // Block S1: numeric RANGE frame bounds are now supported (no longer 1235).
    let rows = query_rows(
        &mut s,
        "SELECT id, SUM(salary) OVER (ORDER BY id RANGE BETWEEN 1 PRECEDING AND CURRENT ROW) FROM emp ORDER BY id",
    );
    assert_eq!(rows.len(), 9);
}

// ============================================================================
// 2. Aggregate DISTINCT & RIGHT / CROSS / Comma Joins
// ============================================================================

#[test]
fn block_b3_distinct_aggregates_and_right_cross_comma_joins() {
    let dir = TempDirGuard::new("b3_joins_pers");
    let mut s = Session::open(dir.path()).expect("open persistent");

    exec_ok(
        &mut s,
        "CREATE TABLE sales (id INT PRIMARY KEY, region VARCHAR(16), amt INT)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO sales VALUES \
            (1, 'east', 10), (2, 'east', 10), (3, 'east', 20), (4, 'east', NULL), \
            (5, 'west', NULL), (6, 'west', 30)",
    );

    assert_eq!(
        query_rows(
            &mut s,
            "SELECT COUNT(DISTINCT region), COUNT(DISTINCT amt), SUM(DISTINCT amt), AVG(DISTINCT amt) FROM sales"
        ),
        vec![vec![
            Value::BigInt(2),
            Value::BigInt(3),
            Value::Decimal(rustsql::DecimalVal::new(60, 0)),
            Value::Decimal(rustsql::DecimalVal::new(200_000, 4)),
        ]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT region, COUNT(DISTINCT amt), SUM(DISTINCT amt) FROM sales GROUP BY region ORDER BY region"
        ),
        vec![
            vec![
                Value::Text("east".into()),
                Value::BigInt(2),
                Value::Decimal(rustsql::DecimalVal::new(30, 0))
            ],
            vec![
                Value::Text("west".into()),
                Value::BigInt(1),
                Value::Decimal(rustsql::DecimalVal::new(30, 0))
            ],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT COUNT(DISTINCT amt), SUM(DISTINCT amt), AVG(DISTINCT amt) FROM sales WHERE 1 = 0"
        ),
        vec![vec![Value::BigInt(0), Value::Null, Value::Null]]
    );

    // RIGHT JOIN, WHERE left IS NULL (must not push down!), chained LEFT/RIGHT, CROSS, comma
    exec_ok(
        &mut s,
        "CREATE TABLE ja (id INT PRIMARY KEY, k INT, a_tag VARCHAR(16))",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE jb (id INT PRIMARY KEY, k INT, b_tag VARCHAR(16))",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE jc (id INT PRIMARY KEY, k INT, c_tag VARCHAR(16))",
    );
    exec_ok(&mut s, "INSERT INTO ja VALUES (1, 10, 'a1'), (2, 20, 'a2')");
    exec_ok(
        &mut s,
        "INSERT INTO jb VALUES (10, 20, 'b2'), (11, 30, 'b3')",
    );
    exec_ok(
        &mut s,
        "INSERT INTO jc VALUES (20, 30, 'c3'), (21, 40, 'c4')",
    );

    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id, jb.b_tag FROM ja RIGHT OUTER JOIN jb ON ja.k = jb.k ORDER BY jb.id"
        ),
        vec![
            vec![Value::Int(2), Value::Int(10), Value::Text("b2".into())],
            vec![Value::Null, Value::Int(11), Value::Text("b3".into())],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id FROM ja RIGHT JOIN jb ON ja.k = jb.k WHERE ja.id IS NULL"
        ),
        vec![vec![Value::Null, Value::Int(11)]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id, jc.id FROM ja LEFT JOIN jb ON ja.k = jb.k RIGHT JOIN jc ON jb.k = jc.k ORDER BY jc.id"
        ),
        vec![
            vec![Value::Null, Value::Null, Value::Int(20)],
            vec![Value::Null, Value::Null, Value::Int(21)],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id FROM ja CROSS JOIN jb ORDER BY ja.id, jb.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(1), Value::Int(11)],
            vec![Value::Int(2), Value::Int(10)],
            vec![Value::Int(2), Value::Int(11)],
        ]
    );
    assert_eq!(
        query_rows(&mut s, "SELECT ja.id, jb.id FROM ja, jb WHERE ja.k = jb.k"),
        vec![vec![Value::Int(2), Value::Int(10)]]
    );
    // EXPLAIN on RIGHT JOIN & CROSS JOIN must not panic
    assert!(
        !query_rows(
            &mut s,
            "EXPLAIN SELECT ja.id, jb.id FROM ja RIGHT JOIN jb ON ja.k = jb.k"
        )
        .is_empty()
    );
    assert!(!query_rows(&mut s, "EXPLAIN SELECT ja.id, jb.id FROM ja CROSS JOIN jb").is_empty());
}

// ============================================================================
// 3. INSERT IGNORE, REPLACE INTO, UPDATE/DELETE ORDER BY LIMIT + Persistence
// ============================================================================

fn run_dml_suite(s: &mut Session) {
    exec_ok(s, "CREATE TABLE p_ref (pid INT PRIMARY KEY)");
    exec_ok(s, "INSERT INTO p_ref VALUES (1), (2)");
    exec_ok(
        s,
        "CREATE TABLE items (\
            id INT PRIMARY KEY AUTO_INCREMENT, \
            pid INT NOT NULL, FOREIGN KEY (pid) REFERENCES p_ref (pid), \
            sku VARCHAR(32) NOT NULL UNIQUE, \
            qty INT NOT NULL\
        )",
    );
    exec_ok(
        s,
        "CREATE TABLE child_r (cid INT PRIMARY KEY, item_id INT NOT NULL, FOREIGN KEY (item_id) REFERENCES items (id) ON DELETE RESTRICT)",
    );
    exec_ok(
        s,
        "CREATE TABLE child_c (cid INT PRIMARY KEY, item_id INT NOT NULL, FOREIGN KEY (item_id) REFERENCES items (id) ON DELETE CASCADE)",
    );
    exec_ok(
        s,
        "INSERT INTO items VALUES (1, 1, 'A', 10), (2, 1, 'B', 20)",
    );

    // INSERT IGNORE skips PK dup, UNIQUE dup, FK missing, inserts valid row, records warnings
    let (_, _, aff) = exec_ok(
        s,
        "INSERT IGNORE INTO items (id, pid, sku, qty) VALUES \
            (1, 1, 'DUP_PK', 1), (3, 1, 'B', 2), (4, 99, 'BAD_FK', 3), (5, 2, 'C', 30)",
    );
    assert_eq!(aff, 1);
    assert_eq!(s.last_warnings().len(), 3);
    let warn_rows = query_rows(s, "SHOW WARNINGS");
    assert_eq!(warn_rows.len(), 3);

    // INSERT IGNORE ... SELECT + ON DUPLICATE KEY UPDATE collision ignored
    let (_, _, aff) = exec_ok(
        s,
        "INSERT IGNORE INTO items (id, pid, sku, qty) \
         SELECT 5, 2, 'DUP5', 99 UNION ALL SELECT 6, 2, 'D', 40",
    );
    assert_eq!(aff, 1);
    let (_, _, aff) = exec_ok(
        s,
        "INSERT IGNORE INTO items (id, pid, sku, qty) VALUES (1, 1, 'A', 50) \
         ON DUPLICATE KEY UPDATE sku = 'B', qty = 50",
    );
    assert_eq!(aff, 0);
    assert_eq!(
        query_rows(s, "SELECT sku, qty FROM items WHERE id = 1"),
        vec![vec![Value::Text("A".into()), Value::Int(10)]]
    );

    // REPLACE INTO: pure insert (1), single PK conflict (2), dual PK+UNIQUE conflict (3)
    assert_eq!(exec_ok(s, "REPLACE INTO items VALUES (7, 2, 'E', 50)").2, 1);
    assert_eq!(
        exec_ok(s, "REPLACE INTO items VALUES (7, 2, 'E2', 55)").2,
        2
    );
    // id=5 has sku='C', id=6 has sku='D' -> replacing id=5 with sku='D' deletes BOTH 5 and 6, inserts 5 -> aff=3
    assert_eq!(exec_ok(s, "REPLACE INTO items VALUES (5, 2, 'D', 56)").2, 3);
    assert!(query_rows(s, "SELECT id FROM items WHERE id = 6").is_empty());

    // REPLACE FK RESTRICT (1451) & CASCADE
    exec_ok(s, "INSERT INTO child_r VALUES (1, 1)");
    exec_ok(s, "INSERT INTO child_c VALUES (1, 2)");
    assert_err_code(s, "REPLACE INTO items VALUES (1, 1, 'A', 99)", 1451);
    assert_eq!(
        exec_ok(s, "REPLACE INTO items VALUES (2, 1, 'B', 222)").2,
        2
    );
    assert!(query_rows(s, "SELECT cid FROM child_c").is_empty());

    // UPDATE / DELETE ... ORDER BY ... LIMIT
    exec_ok(
        s,
        "CREATE TABLE nums (id INT PRIMARY KEY, score INT NOT NULL)",
    );
    exec_ok(
        s,
        "INSERT INTO nums VALUES (1, 30), (2, 10), (3, 20), (4, 40)",
    );
    assert_err_code(s, "UPDATE nums SET id = id + 1 ORDER BY id ASC", 1062);
    assert_eq!(
        query_rows(s, "SELECT id FROM nums ORDER BY id"),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(2)],
            vec![Value::Int(3)],
            vec![Value::Int(4)]
        ]
    );
    assert_eq!(
        exec_ok(s, "UPDATE nums SET id = id + 1 ORDER BY id DESC").2,
        4
    );
    assert_eq!(
        query_rows(s, "SELECT id FROM nums ORDER BY id"),
        vec![
            vec![Value::Int(2)],
            vec![Value::Int(3)],
            vec![Value::Int(4)],
            vec![Value::Int(5)]
        ]
    );
    assert_eq!(
        exec_ok(
            s,
            "UPDATE nums SET score = score + 5 ORDER BY score ASC LIMIT 2"
        )
        .2,
        2
    );
    assert_eq!(
        exec_ok(s, "UPDATE nums SET score = 999 ORDER BY id LIMIT 0").2,
        0
    );
    assert_eq!(exec_ok(s, "DELETE FROM nums ORDER BY id DESC LIMIT 2").2, 2);
    assert_eq!(exec_ok(s, "DELETE FROM nums LIMIT 0").2, 0);
    assert_eq!(
        query_rows(s, "SELECT id, score FROM nums ORDER BY id"),
        vec![
            vec![Value::Int(2), Value::Int(30)],
            vec![Value::Int(3), Value::Int(15)],
        ]
    );
}

#[test]
fn block_b3_dml_all_backends_and_persistence() {
    let mut mem = Session::new();
    run_dml_suite(&mut mem);

    let pdir = TempDirGuard::new("b3_dml_pers");
    {
        let mut pers = Session::open(pdir.path()).expect("open persistent");
        run_dml_suite(&mut pers);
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
        query_rows(&mut reopened, "SELECT id, sku, qty FROM items ORDER BY id"),
        query_rows(&mut mem, "SELECT id, sku, qty FROM items ORDER BY id")
    );

    let sdir = TempDirGuard::new("b3_dml_shared");
    {
        let sc = SharedCatalog::open(sdir.path()).expect("open shared");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        run_dml_suite(&mut s);
        sc.flush().expect("flush shared");
        assert!(
            sc.lock()
                .verify_integrity()
                .expect("verify shared")
                .is_some()
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, sku, qty FROM items ORDER BY id"),
            query_rows(&mut mem, "SELECT id, sku, qty FROM items ORDER BY id")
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
// 4. Privileges & Live TCP Binary Prepared Statements
// ============================================================================

#[test]
fn block_b3_replace_privilege_and_live_tcp_binary_prepared() {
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
        "CREATE TABLE kv (k INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(
        &mut root,
        "CREATE USER 'ins_only'@'127.0.0.1' IDENTIFIED BY 'pw'",
    );
    exec_ok(
        &mut root,
        "GRANT INSERT ON appdb.kv TO 'ins_only'@'127.0.0.1'",
    );

    let u_cfg = SessionConfig {
        database: Some("appdb".into()),
        current_user: Some("ins_only".into()),
        ..Default::default()
    };
    let mut u = Session::with_shared_catalog(u_cfg, sc).with_account_store(acct);
    // INSERT IGNORE allowed with INSERT only; REPLACE requires INSERT + DELETE!
    exec_ok(&mut u, "INSERT IGNORE INTO kv VALUES (1, 'a')");
    assert_err_code(&mut u, "REPLACE INTO kv VALUES (1, 'b')", 1142);

    // Live TCP prepared window function + UPDATE ORDER BY LIMIT
    let dir = TempDirGuard::new("b3_wire");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");
    let mut srv = LoopbackServer::bind_with_catalog(
        ServerConfig::new(0, "b3user", "b3password", "b3db"),
        shared,
    )
    .expect("start server");

    let mut stream = TcpStream::connect(("127.0.0.1", srv.port())).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let read_pkt = |st: &mut TcpStream| -> (u8, Vec<u8>) {
        read_packet(st, 1024 * 1024).expect("io").expect("eof")
    };
    let (_, greeting) = read_pkt(&mut stream);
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
    let auth_resp = compute_caching_sha2_scramble("b3password", &scramble);
    let mut hs = Vec::new();
    hs.extend_from_slice(&caps.to_le_bytes());
    hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    hs.push(45);
    hs.extend_from_slice(&[0u8; 23]);
    hs.extend_from_slice(b"b3user\0");
    write_lenenc_int(&mut hs, auth_resp.len() as u64);
    hs.extend_from_slice(&auth_resp);
    hs.extend_from_slice(b"b3db\0");
    hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    hs.push(0);
    write_packet(&mut stream, 1, &hs).expect("handshake");
    let (_, pkt) = read_pkt(&mut stream);
    if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
        let (_, ok) = read_pkt(&mut stream);
        assert_eq!(ok[0], 0x00);
    } else {
        assert_eq!(pkt[0], 0x00);
    }

    for sql in [
        "CREATE TABLE w (id INT PRIMARY KEY, grp VARCHAR(8), v INT)",
        "INSERT INTO w VALUES (1, 'a', 10), (2, 'a', 30), (3, 'b', 20)",
    ] {
        let mut p = vec![COM_QUERY];
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut stream, 0, &p).expect("query");
        let (_, r) = read_pkt(&mut stream);
        assert_eq!(r[0], 0x00, "failed `{sql}`: {r:?}");
    }

    // Prepare & execute windowed SELECT over binary protocol
    let sql = "SELECT id, ROW_NUMBER() OVER (PARTITION BY grp ORDER BY v DESC) FROM w WHERE v >= ? ORDER BY id";
    let mut prep = vec![COM_STMT_PREPARE];
    prep.extend_from_slice(sql.as_bytes());
    write_packet(&mut stream, 0, &prep).expect("prepare");
    let (_, pp) = read_pkt(&mut stream);
    assert_eq!(pp[0], 0x00);
    let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
    let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap());
    let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap());
    assert_eq!((num_cols, num_params), (2, 1));
    for _ in 0..(num_params + num_cols) {
        let _ = read_pkt(&mut stream);
    }

    let mut ex = vec![COM_STMT_EXECUTE];
    ex.extend_from_slice(&stmt_id.to_le_bytes());
    ex.push(0);
    ex.extend_from_slice(&1u32.to_le_bytes());
    ex.push(0);
    ex.push(1);
    ex.push(MYSQL_TYPE_LONGLONG);
    ex.push(0);
    ex.extend_from_slice(&15i64.to_le_bytes());
    write_packet(&mut stream, 0, &ex).expect("exec");
    let (_, cnt) = read_pkt(&mut stream);
    assert_eq!(cnt[0], 2);
    let _ = read_pkt(&mut stream);
    let _ = read_pkt(&mut stream);
    let mut got = Vec::new();
    loop {
        let (_, rp) = read_pkt(&mut stream);
        if rp[0] == 0xFE {
            break;
        }
        assert_eq!(rp[0], 0x00);
        let id = i32::from_le_bytes(rp[2..6].try_into().unwrap());
        let rn = i64::from_le_bytes(rp[6..14].try_into().unwrap());
        got.push((id, rn));
    }
    assert_eq!(got, vec![(2, 1), (3, 1)]);

    // Prepare & execute UPDATE ... ORDER BY ... LIMIT
    let usql = "UPDATE w SET v = v + ? ORDER BY id ASC LIMIT 1";
    let mut up = vec![COM_STMT_PREPARE];
    up.extend_from_slice(usql.as_bytes());
    write_packet(&mut stream, 0, &up).expect("prepare upd");
    let (_, upp) = read_pkt(&mut stream);
    assert_eq!(upp[0], 0x00);
    let ustmt = u32::from_le_bytes(upp[1..5].try_into().unwrap());
    let _ = read_pkt(&mut stream); // 1 param

    let mut uex = vec![COM_STMT_EXECUTE];
    uex.extend_from_slice(&ustmt.to_le_bytes());
    uex.push(0);
    uex.extend_from_slice(&1u32.to_le_bytes());
    uex.push(0);
    uex.push(1);
    uex.push(MYSQL_TYPE_LONGLONG);
    uex.push(0);
    uex.extend_from_slice(&5i64.to_le_bytes());
    write_packet(&mut stream, 0, &uex).expect("exec upd");
    let (_, uok) = read_pkt(&mut stream);
    assert_eq!(uok[0], 0x00);
    let mut upos = 1usize;
    let aff = read_lenenc_int(&uok, &mut upos).expect("aff");
    assert_eq!(aff, 1);

    let mut cl = vec![COM_STMT_CLOSE];
    cl.extend_from_slice(&stmt_id.to_le_bytes());
    write_packet(&mut stream, 0, &cl).expect("close");
    write_packet(&mut stream, 0, &[COM_QUIT]).expect("quit");
    let _ = stream.flush();
    drop(stream);
    srv.shutdown();
}

#[test]
fn block_b3_insert_ignore_auto_inc_and_overflow_safety() {
    fn run_suite(s: &mut Session, label: &str) {
        // Case 1: Skipped explicit i32::MAX must not overflow following NULL row or poison auto_inc.
        exec_ok(
            s,
            "CREATE TABLE ai_ign1 (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(s, "INSERT INTO ai_ign1 (id, email) VALUES (1, 'a@x')");
        assert_eq!(
            exec_ok(
                s,
                "INSERT IGNORE INTO ai_ign1 (id, email) VALUES (2147483647, 'a@x'), (NULL, 'b@x')"
            )
            .2,
            1,
            "{label}: Case 1 affected_rows"
        );
        assert_eq!(s.last_warnings().len(), 1, "{label}: Case 1 warning count");
        assert_eq!(s.last_warnings()[0].code, 1062);
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_ign1 ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
            ],
            "{label}: Case 1 rows"
        );
        exec_ok(s, "INSERT INTO ai_ign1 (email) VALUES ('c@x')");
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_ign1 ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
                vec![Value::Int(3), Value::Text("c@x".into())],
            ],
            "{label}: Case 1 follow-up insert must not be poisoned"
        );

        // Case 2: Skipped explicit 1000 must not bump following NULL row to 1001.
        exec_ok(
            s,
            "CREATE TABLE ai_ign2 (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(s, "INSERT INTO ai_ign2 (id, email) VALUES (1, 'a@x')");
        assert_eq!(
            exec_ok(
                s,
                "INSERT IGNORE INTO ai_ign2 (id, email) VALUES (1000, 'a@x'), (NULL, 'b@x')"
            )
            .2,
            1
        );
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_ign2 ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
            ],
            "{label}: Case 2 skipped 1000 must not advance auto_inc"
        );

        // Case 3: Skipped NULL row on unique conflict must not skip an auto_inc value.
        exec_ok(
            s,
            "CREATE TABLE ai_ign3 (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(s, "INSERT INTO ai_ign3 (id, email) VALUES (1, 'a@x')");
        assert_eq!(
            exec_ok(
                s,
                "INSERT IGNORE INTO ai_ign3 (id, email) VALUES (NULL, 'a@x'), (NULL, 'b@x')"
            )
            .2,
            1
        );
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_ign3 ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
            ],
            "{label}: Case 3 skipped NULL row"
        );

        // Case 4: INSERT IGNORE ... ON DUPLICATE KEY UPDATE with explicit i32::MAX on conflicting row.
        exec_ok(
            s,
            "CREATE TABLE ai_ign4 (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(s, "INSERT INTO ai_ign4 (id, email) VALUES (1, 'a@x')");
        exec_ok(
            s,
            "INSERT IGNORE INTO ai_ign4 (id, email) VALUES (2147483647, 'a@x'), (NULL, 'b@x') \
             ON DUPLICATE KEY UPDATE email = email",
        );
        exec_ok(s, "INSERT INTO ai_ign4 (email) VALUES ('c@x')");
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_ign4 ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
                vec![Value::Int(3), Value::Text("c@x".into())],
            ],
            "{label}: Case 4 INSERT IGNORE upsert must not overflow or poison"
        );

        // Case 5: Failed normal INSERT overflowing INT auto_inc must NOT poison SharedCatalog.
        exec_ok(
            s,
            "CREATE TABLE ai_norm (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(s, "INSERT INTO ai_norm (id, email) VALUES (1, 'a@x')");
        assert_err_code(
            s,
            "INSERT INTO ai_norm (id, email) VALUES (2147483647, 'x@x'), (NULL, 'b@x')",
            1264,
        );
        exec_ok(s, "INSERT INTO ai_norm (email) VALUES ('c@x')");
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_norm ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("c@x".into())],
            ],
            "{label}: Case 5 failed normal insert must not poison next auto_inc"
        );

        // Case 6: INSERT IGNORE (NULL, 'x'), (1, 'y') on empty table -> row 1 gets 1, row 2 skipped.
        exec_ok(
            s,
            "CREATE TABLE ai_mix (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        assert_eq!(
            exec_ok(
                s,
                "INSERT IGNORE INTO ai_mix (id, email) VALUES (NULL, 'x@x'), (1, 'y@x')"
            )
            .2,
            1
        );
        assert_eq!(s.last_warnings().len(), 1);
        assert_eq!(s.last_warnings()[0].code, 1062);
        assert_eq!(
            query_rows(s, "SELECT id, email FROM ai_mix ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("x@x".into())]],
            "{label}: Case 6 NULL before explicit 1"
        );
    }

    // 1. InMemory
    let mut mem = Session::new();
    run_suite(&mut mem, "in_memory");

    // 2. Persistent + Reopen + verify_integrity
    let td = TempDirGuard::new("ai_persist");
    {
        let mut p = Session::open(td.path()).expect("open");
        run_suite(&mut p, "persistent");
    }
    {
        let mut p = Session::open(td.path()).expect("reopen");
        assert!(
            p.with_catalog_mut(|c| c.verify_integrity())
                .expect("integrity")
                .is_some()
        );
        exec_ok(&mut p, "INSERT INTO ai_ign1 (email) VALUES ('d@x')");
        assert_eq!(
            query_rows(&mut p, "SELECT MAX(id) FROM ai_ign1"),
            vec![vec![Value::Int(4)]]
        );
    }

    // 3. Concurrent SharedCatalog (verify across a second session too!)
    let td_c = TempDirGuard::new("ai_conc");
    let sc = SharedCatalog::open(td_c.path()).expect("open shared");
    let mut c1 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    run_suite(&mut c1, "concurrent");
    let mut c2 = Session::with_shared_catalog(SessionConfig::default(), sc);
    exec_ok(&mut c2, "INSERT INTO ai_ign1 (email) VALUES ('d@x')");
    exec_ok(&mut c2, "INSERT INTO ai_norm (email) VALUES ('d@x')");
    assert_eq!(
        query_rows(&mut c2, "SELECT MAX(id) FROM ai_ign1"),
        vec![vec![Value::Int(4)]]
    );
    assert_eq!(
        query_rows(&mut c2, "SELECT MAX(id) FROM ai_norm"),
        vec![vec![Value::Int(3)]]
    );
}

#[test]
fn block_b3_comma_right_join_precedence() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE ja (id INT PRIMARY KEY)");
    exec_ok(&mut s, "CREATE TABLE jb (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut s, "CREATE TABLE jc (id INT PRIMARY KEY, k INT)");
    exec_ok(
        &mut s,
        "CREATE TABLE jd (cid INT PRIMARY KEY, tag VARCHAR(16))",
    );
    exec_ok(&mut s, "INSERT INTO ja VALUES (1), (2)");
    exec_ok(&mut s, "INSERT INTO jb VALUES (10, 1)");
    exec_ok(&mut s, "INSERT INTO jc VALUES (20, 2)");
    exec_ok(&mut s, "INSERT INTO jd VALUES (20, 'hit')");

    // FROM ja, jb RIGHT JOIN jc ON jb.k = jc.k == ja CROSS JOIN (jb RIGHT JOIN jc)
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id, jc.id FROM ja, jb RIGHT JOIN jc ON jb.k = jc.k ORDER BY ja.id"
        ),
        vec![
            vec![Value::Int(1), Value::Null, Value::Int(20)],
            vec![Value::Int(2), Value::Null, Value::Int(20)],
        ]
    );

    // Chained with LEFT JOIN and WHERE jb.id IS NULL
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id, jc.id, jd.tag \
             FROM ja, jb RIGHT JOIN jc ON jb.k = jc.k LEFT JOIN jd ON jc.id = jd.cid \
             WHERE jb.id IS NULL ORDER BY ja.id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Null,
                Value::Int(20),
                Value::Text("hit".into())
            ],
            vec![
                Value::Int(2),
                Value::Null,
                Value::Int(20),
                Value::Text("hit".into())
            ],
        ]
    );

    // SQL comma-join ON-clause scope: `ja` before `,` is NOT visible inside `jb RIGHT JOIN jc ON ...`
    assert_err_code(
        &mut s,
        "SELECT ja.id, jb.id, jc.id FROM ja, jb RIGHT JOIN jc ON ja.id = jc.k",
        1054,
    );

    // Empty ja => 0 rows (ja is NOT null-extended by jb RIGHT JOIN jc!)
    exec_ok(&mut s, "DELETE FROM ja");
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT ja.id, jb.id, jc.id FROM ja, jb RIGHT JOIN jc ON jb.k = jc.k ORDER BY ja.id"
        ),
        Vec::<Vec<Value>>::new()
    );
}

#[test]
fn block_b3_pr7_devin_review_regressions() {
    // -------------------------------------------------------------------------
    // Finding #1 & #5 & #6 across InMemory, Persistent (+reopen), and Concurrent
    // -------------------------------------------------------------------------
    fn run_dml_regressions(s: &mut Session, label: &str) {
        // Finding #1: Self-referencing INSERT IGNORE with AUTO_INCREMENT must succeed!
        exec_ok(
            s,
            "CREATE TABLE self_nodes ( \
                 id INT PRIMARY KEY AUTO_INCREMENT, \
                 parent_id INT, \
                 FOREIGN KEY (parent_id) REFERENCES self_nodes(id) \
             )",
        );
        assert_eq!(
            exec_ok(s, "INSERT IGNORE INTO self_nodes (parent_id) VALUES (1)").2,
            1,
            "{label}: self-referencing INSERT IGNORE pointing to own generated id=1 must insert"
        );
        assert!(
            s.last_warnings().is_empty(),
            "{label}: valid self-referencing INSERT IGNORE must emit 0 warnings"
        );
        // Invalid self-reference (pointing to nonexistent 999) is still skipped with warning 1452.
        assert_eq!(
            exec_ok(s, "INSERT IGNORE INTO self_nodes (parent_id) VALUES (999)").2,
            0,
            "{label}: invalid self-ref must be skipped"
        );
        assert_eq!(s.last_warnings().len(), 1);
        assert_eq!(s.last_warnings()[0].code, 1452);
        // Valid child referencing parent=1 succeeds (on SharedCatalog/InnoDB, checking the
        // self-referencing FK for 999 legitimately materialized & discarded id=2, so id >= 2).
        assert_eq!(
            exec_ok(s, "INSERT IGNORE INTO self_nodes (parent_id) VALUES (1)").2,
            1
        );
        let node_rows = query_rows(s, "SELECT id, parent_id FROM self_nodes ORDER BY id");
        assert_eq!(node_rows.len(), 2, "{label}: self-referencing nodes count");
        assert_eq!(
            node_rows[0],
            vec![Value::Int(1), Value::Int(1)],
            "{label}: first self-referencing row must be (1, 1)"
        );
        assert_eq!(
            node_rows[1][1],
            Value::Int(1),
            "{label}: second self-referencing row parent_id"
        );
        assert!(
            matches!(node_rows[1][0], Value::Int(id) if id >= 2),
            "{label}: second self-referencing row id >= 2, got {:?}",
            node_rows[1][0]
        );

        // Finding #5: Skipped INSERT IGNORE ... ON DUPLICATE KEY UPDATE must not waste generated IDs.
        exec_ok(
            s,
            "CREATE TABLE upsert_ign_ai (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(32) UNIQUE)",
        );
        exec_ok(
            s,
            "INSERT INTO upsert_ign_ai (email) VALUES ('a@x'), ('b@x')",
        );
        // Conflicts on 'a@x', attempts UPDATE email='b@x' -> duplicate 'b@x' -> skipped with warning 1062!
        assert_eq!(
            exec_ok(
                s,
                "INSERT IGNORE INTO upsert_ign_ai (email) VALUES ('a@x') \
                 ON DUPLICATE KEY UPDATE email = 'b@x'"
            )
            .2,
            0,
            "{label}: skipped upsert must report 0 affected rows"
        );
        assert_eq!(s.last_warnings().len(), 1);
        assert_eq!(s.last_warnings()[0].code, 1062);
        // Next insert MUST receive id=3 (zero wasted IDs!).
        exec_ok(s, "INSERT INTO upsert_ign_ai (email) VALUES ('c@x')");
        assert_eq!(
            query_rows(s, "SELECT id, email FROM upsert_ign_ai ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("a@x".into())],
                vec![Value::Int(2), Value::Text("b@x".into())],
                vec![Value::Int(3), Value::Text("c@x".into())],
            ],
            "{label}: skipped INSERT IGNORE upsert must not consume auto_inc id 3"
        );

        // Finding #6: Plain unordered UPDATE supports atomic PK swaps & UNIQUE swaps,
        // while explicit ORDER BY still enforces sequential validation!
        exec_ok(
            s,
            "CREATE TABLE swap_t (id INT PRIMARY KEY, u INT UNIQUE, v VARCHAR(16))",
        );
        exec_ok(
            s,
            "INSERT INTO swap_t VALUES (1, 10, 'one'), (2, 20, 'two')",
        );
        // Atomic PK swap (no ORDER BY)
        assert_eq!(
            exec_ok(
                s,
                "UPDATE swap_t SET id = CASE WHEN id = 1 THEN 2 ELSE 1 END"
            )
            .2,
            2,
            "{label}: plain PK swap must succeed atomically"
        );
        assert_eq!(
            query_rows(s, "SELECT id, u, v FROM swap_t ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(20), Value::Text("two".into())],
                vec![Value::Int(2), Value::Int(10), Value::Text("one".into())],
            ],
            "{label}: rows after plain PK swap"
        );
        // Atomic UNIQUE swap (no ORDER BY)
        assert_eq!(
            exec_ok(
                s,
                "UPDATE swap_t SET u = CASE WHEN id = 1 THEN 10 ELSE 20 END"
            )
            .2,
            2,
            "{label}: plain UNIQUE swap must succeed atomically"
        );
        assert_eq!(
            query_rows(s, "SELECT id, u, v FROM swap_t ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(10), Value::Text("two".into())],
                vec![Value::Int(2), Value::Int(20), Value::Text("one".into())],
            ],
            "{label}: rows after plain UNIQUE swap"
        );
        // Explicit ORDER BY ASC PK bump still fails 1062 and rolls back cleanly!
        assert_err_code(s, "UPDATE swap_t SET id = id + 1 ORDER BY id ASC", 1062);
        // Explicit ORDER BY DESC PK bump succeeds sequentially!
        assert_eq!(
            exec_ok(s, "UPDATE swap_t SET id = id + 1 ORDER BY id DESC").2,
            2
        );
        assert_eq!(
            query_rows(s, "SELECT id, u, v FROM swap_t ORDER BY id"),
            vec![
                vec![Value::Int(2), Value::Int(10), Value::Text("two".into())],
                vec![Value::Int(3), Value::Int(20), Value::Text("one".into())],
            ],
            "{label}: rows after ORDER BY DESC PK bump"
        );
    }

    let mut mem = Session::new();
    run_dml_regressions(&mut mem, "in_memory");

    let td = TempDirGuard::new("pr7_persist");
    {
        let mut p = Session::open(td.path()).expect("open");
        run_dml_regressions(&mut p, "persistent");
    }
    {
        let mut p = Session::open(td.path()).expect("reopen");
        assert!(
            p.with_catalog_mut(|c| c.verify_integrity())
                .expect("verify")
                .is_some()
        );
    }

    let td_c = TempDirGuard::new("pr7_conc");
    let sc = SharedCatalog::open(td_c.path()).expect("open shared");
    let mut conc = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    run_dml_regressions(&mut conc, "concurrent");

    // -------------------------------------------------------------------------
    // Finding #2: Limited concurrent UPDATE / DELETE must only lock <= LIMIT rows
    // -------------------------------------------------------------------------
    exec_ok(
        &mut conc,
        "CREATE TABLE lim_locks (id INT PRIMARY KEY, score INT, tag VARCHAR(16))",
    );
    let mut vals = Vec::with_capacity(200);
    for i in 1..=200 {
        vals.push(format!("({i}, {}, 'r{i}')", 1000 - i));
    }
    exec_ok(
        &mut conc,
        &format!("INSERT INTO lim_locks VALUES {}", vals.join(", ")),
    );

    // LIMIT 0 acquires 0 row locks
    exec_ok(&mut conc, "BEGIN");
    assert_eq!(
        exec_ok(&mut conc, "UPDATE lim_locks SET score = 0 LIMIT 0").2,
        0
    );
    assert_eq!(
        sc.lock_metrics().active_locks,
        0,
        "LIMIT 0 must hold 0 locks"
    );
    exec_ok(&mut conc, "ROLLBACK");

    // Unordered UPDATE ... LIMIT 2 locks ONLY 2 rows out of 200
    exec_ok(&mut conc, "BEGIN");
    assert_eq!(
        exec_ok(&mut conc, "UPDATE lim_locks SET tag = 'upd' LIMIT 2").2,
        2
    );
    assert_eq!(
        sc.lock_metrics().active_locks,
        2,
        "UPDATE LIMIT 2 must acquire at most 2 row locks"
    );
    exec_ok(&mut conc, "ROLLBACK");

    // Ordered UPDATE ... ORDER BY score DESC LIMIT 3 locks ONLY 3 rows out of 200
    exec_ok(&mut conc, "BEGIN");
    assert_eq!(
        exec_ok(
            &mut conc,
            "UPDATE lim_locks SET tag = 'top3' ORDER BY score DESC LIMIT 3"
        )
        .2,
        3
    );
    assert_eq!(
        sc.lock_metrics().active_locks,
        3,
        "UPDATE ORDER BY ... LIMIT 3 must acquire at most 3 row locks"
    );
    // Disjoint row (id=200) is NOT locked and can be updated concurrently by another session!
    let mut conc2 = Session::with_shared_catalog(
        SessionConfig {
            lock_wait_timeout_ms: 200,
            ..SessionConfig::default()
        },
        sc.clone(),
    );
    assert_eq!(
        exec_ok(
            &mut conc2,
            "UPDATE lim_locks SET tag = 'other' WHERE id = 200"
        )
        .2,
        1
    );
    exec_ok(&mut conc, "COMMIT");

    // Ordered DELETE ... ORDER BY id DESC LIMIT 2 locks ONLY 2 rows out of 200
    exec_ok(&mut conc, "BEGIN");
    assert_eq!(
        exec_ok(&mut conc, "DELETE FROM lim_locks ORDER BY id DESC LIMIT 2").2,
        2
    );
    assert_eq!(
        sc.lock_metrics().active_locks,
        2,
        "DELETE ORDER BY ... LIMIT 2 must acquire at most 2 row locks"
    );
    exec_ok(&mut conc, "COMMIT");
    assert_eq!(
        query_rows(&mut conc, "SELECT COUNT(*) FROM lim_locks"),
        vec![vec![Value::BigInt(198)]]
    );

    // -------------------------------------------------------------------------
    // Finding #3: O(P) Window aggregates (20k rows fast + exact sliding frames)
    // -------------------------------------------------------------------------
    let mut w = Session::new();
    exec_ok(&mut w, "CREATE TABLE big_w (id INT PRIMARY KEY, v INT)");
    for start in (1..=10_000).step_by(200) {
        let end = (start + 199).min(10_000);
        let chunk: Vec<String> = (start..=end)
            .map(|i| format!("({i}, {})", (i % 97) - 40))
            .collect();
        exec_ok(
            &mut w,
            &format!("INSERT INTO big_w VALUES {}", chunk.join(", ")),
        );
    }
    let t0 = std::time::Instant::now();
    let w_rows = query_rows(
        &mut w,
        "SELECT id, \
                SUM(v) OVER (ORDER BY id), \
                SUM(v) OVER (ORDER BY id ROWS BETWEEN 200 PRECEDING AND 200 FOLLOWING), \
                MIN(v) OVER (ORDER BY id ROWS BETWEEN 200 PRECEDING AND 200 FOLLOWING), \
                MAX(v) OVER (ORDER BY id ROWS BETWEEN 200 PRECEDING AND 200 FOLLOWING), \
                COUNT(v) OVER (ORDER BY id ROWS BETWEEN 200 PRECEDING AND 200 FOLLOWING) \
         FROM big_w ORDER BY id",
    );
    assert_eq!(w_rows.len(), 10_000);
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "10,000-row O(P) window query must finish quickly, took {:?}",
        t0.elapsed()
    );
    // Spot-check row 1 (id=1, v=-39) and row 10,000 against direct SQL aggregates
    let expected_total = query_rows(&mut w, "SELECT SUM(v) FROM big_w")[0][0].clone();
    assert_eq!(w_rows[9_999][1], expected_total);

    // Sliding window float accuracy (two-stack avoids catastrophic 1e16 - 1e16 cancellation!)
    exec_ok(&mut w, "CREATE TABLE flt_w (id INT PRIMARY KEY, x DOUBLE)");
    exec_ok(
        &mut w,
        "INSERT INTO flt_w VALUES (1, 10000000000000000.0), (2, 1.0), (3, 2.0), (4, 3.0)",
    );
    let flt_rows = query_rows(
        &mut w,
        "SELECT id, SUM(x) OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) \
         FROM flt_w ORDER BY id",
    );
    // Row 3 frame is [row 2 (1.0), row 3 (2.0)] => must be exact 3.0 (not 0.0 from 1e16 cancellation!)
    assert_eq!(flt_rows[2][1], Value::float(3.0));
    assert_eq!(flt_rows[3][1], Value::float(5.0));

    // Empty frame + disjoint RANGE CURRENT ROW jumps
    exec_ok(
        &mut w,
        "CREATE TABLE rng_w (id INT PRIMARY KEY, k INT, v INT)",
    );
    exec_ok(
        &mut w,
        "INSERT INTO rng_w VALUES (1, 1, 10), (2, 1, 20), (3, 2, NULL), (4, 3, 50)",
    );
    let rng_rows = query_rows(
        &mut w,
        "SELECT id, \
                SUM(v) OVER (ORDER BY k RANGE BETWEEN CURRENT ROW AND CURRENT ROW), \
                COUNT(v) OVER (ORDER BY k RANGE BETWEEN CURRENT ROW AND CURRENT ROW), \
                MIN(v) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING) \
         FROM rng_w ORDER BY id",
    );
    assert_eq!(
        rng_rows,
        vec![
            vec![
                Value::Int(1),
                Value::Decimal(rustsql::DecimalVal::new(30, 0)),
                Value::BigInt(2),
                Value::Null
            ],
            vec![
                Value::Int(2),
                Value::Decimal(rustsql::DecimalVal::new(30, 0)),
                Value::BigInt(2),
                Value::Int(10),
            ],
            vec![Value::Int(3), Value::Null, Value::BigInt(0), Value::Int(10)],
            vec![
                Value::Int(4),
                Value::Decimal(rustsql::DecimalVal::new(50, 0)),
                Value::BigInt(1),
                Value::Int(20),
            ],
        ]
    );

    // -------------------------------------------------------------------------
    // Finding #4: Unqualified ON column unique in its join chain, duplicated across comma
    // -------------------------------------------------------------------------
    let mut j = Session::new();
    exec_ok(&mut j, "CREATE TABLE c1 (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut j, "CREATE TABLE c2 (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut j, "CREATE TABLE c3 (id INT PRIMARY KEY, ck INT)");
    exec_ok(&mut j, "INSERT INTO c1 VALUES (1, 999), (2, 888)");
    exec_ok(&mut j, "INSERT INTO c2 VALUES (10, 5)");
    exec_ok(&mut j, "INSERT INTO c3 VALUES (20, 5), (30, 6)");

    // `k` exists in BOTH c1 and c2, but ONLY c2 is in scope for `c2 RIGHT JOIN c3 ON k = ck`!
    assert_eq!(
        query_rows(
            &mut j,
            "SELECT c1.id, c2.id, c3.id \
             FROM c1, c2 RIGHT JOIN c3 ON k = ck \
             ORDER BY c1.id, c3.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(10), Value::Int(20)],
            vec![Value::Int(1), Value::Null, Value::Int(30)],
            vec![Value::Int(2), Value::Int(10), Value::Int(20)],
            vec![Value::Int(2), Value::Null, Value::Int(30)],
        ]
    );
    // Also works with LEFT JOIN after comma!
    assert_eq!(
        query_rows(
            &mut j,
            "SELECT c1.id, c2.id, c3.id \
             FROM c1, c2 LEFT JOIN c3 ON k = ck \
             ORDER BY c1.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(10), Value::Int(20)],
            vec![Value::Int(2), Value::Int(10), Value::Int(20)],
        ]
    );
    // And works when a LATER joined table also shares the same column name `k`!
    exec_ok(&mut j, "CREATE TABLE c4 (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut j, "INSERT INTO c4 VALUES (20, 777)");
    assert_eq!(
        query_rows(
            &mut j,
            "SELECT c2.id, c3.id, c4.id \
             FROM c2 JOIN c3 ON k = ck JOIN c4 ON c3.id = c4.id"
        ),
        vec![vec![Value::Int(10), Value::Int(20), Value::Int(20)]]
    );

    // -------------------------------------------------------------------------
    // PR #7 round-2 Devin Review regressions (exact sliding float/decimal/mixed
    // extrema + unordered LIMIT subquery flip-back while holding lock)
    // -------------------------------------------------------------------------
    // 1. Sliding float SUM preserves strict left-to-right addition order:
    //    (1.0 + 1.0) + 1e16 = 10000000000000002.0 (whereas regrouped 1.0 + (1.0 + 1e16) = 1e16).
    exec_ok(
        &mut w,
        "CREATE TABLE flt_ord (id INT PRIMARY KEY, x DOUBLE)",
    );
    exec_ok(
        &mut w,
        "INSERT INTO flt_ord VALUES (1, 1.0), (2, 1.0), (3, 10000000000000000.0)",
    );
    let flt_ord_rows = query_rows(
        &mut w,
        "SELECT id, SUM(x) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) \
         FROM flt_ord ORDER BY id",
    );
    assert_eq!(
        flt_ord_rows[2][1],
        Value::float((1.0_f64 + 1.0_f64) + 10_000_000_000_000_000.0_f64)
    );

    // 2. A sliding sum of DECIMAL(38,0) is a DECIMAL(60,0), so it can exceed 38 digits.
    exec_ok(
        &mut w,
        "CREATE TABLE dec_ovf (id INT PRIMARY KEY, x DECIMAL(38, 0))",
    );
    exec_ok(
        &mut w,
        "INSERT INTO dec_ovf VALUES \
         (1, 90000000000000000000000000000000000000), \
         (2, 90000000000000000000000000000000000000), \
         (3, -90000000000000000000000000000000000000)",
    );
    let sums = query_rows(
        &mut w,
        "SELECT SUM(x) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) \
         FROM dec_ovf ORDER BY id",
    );
    let sums: Vec<String> = sums.iter().map(|row| row[0].to_string()).collect();
    let nines = "90000000000000000000000000000000000000";
    assert_eq!(
        sums,
        [nines, "180000000000000000000000000000000000000", nines]
    );

    // 3. CASE mixing DECIMAL and DOUBLE is a DOUBLE in every row, so MIN/MAX compare doubles.
    exec_ok(
        &mut w,
        "CREATE TABLE mix_ext (id INT PRIMARY KEY, d DECIMAL(20, 0), f DOUBLE, use_f INT)",
    );
    exec_ok(
        &mut w,
        "INSERT INTO mix_ext VALUES \
         (1, 1000000000000000002, 0.0, 0), \
         (2, 0, 1000000000000000000.0, 1), \
         (3, 1000000000000000001, 0.0, 0)",
    );
    let mix_rows = query_rows(
        &mut w,
        "SELECT id, \
                MAX(CASE WHEN use_f = 1 THEN f ELSE d END) \
                OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) \
         FROM mix_ext ORDER BY id",
    );
    assert_eq!(mix_rows[2][1], Value::float(1e18));

    // 4. Unordered concurrent UPDATE ... LIMIT 1 with subquery predicate flipping
    //    true -> false -> true across lock waits must NOT permanently miss row 1!
    let sc_flip = SharedCatalog::new();
    let mut setup = Session::with_shared_catalog(SessionConfig::default(), sc_flip.clone());
    exec_ok(
        &mut setup,
        "CREATE TABLE t_flip (id INT PRIMARY KEY, v INT)",
    );
    exec_ok(
        &mut setup,
        "CREATE TABLE g_flip (tid INT PRIMARY KEY, open INT)",
    );
    exec_ok(&mut setup, "INSERT INTO t_flip VALUES (1, 0), (2, 0)");
    exec_ok(&mut setup, "INSERT INTO g_flip VALUES (1, 1), (2, 1)");

    let mut tx1 = Session::with_shared_catalog(SessionConfig::default(), sc_flip.clone());
    let mut tx4 = Session::with_shared_catalog(SessionConfig::default(), sc_flip.clone());
    exec_ok(&mut tx1, "BEGIN");
    exec_ok(&mut tx1, "UPDATE t_flip SET v = 0 WHERE id = 1");
    exec_ok(&mut tx4, "BEGIN");
    exec_ok(&mut tx4, "UPDATE t_flip SET v = 0 WHERE id = 2");

    let sc_t2 = sc_flip.clone();
    let t2 = std::thread::spawn(move || {
        let mut tx2 = Session::with_shared_catalog(
            SessionConfig {
                lock_wait_timeout_ms: 5_000,
                ..SessionConfig::default()
            },
            sc_t2,
        );
        exec_ok(
            &mut tx2,
            "UPDATE t_flip SET v = 99 \
             WHERE EXISTS (SELECT 1 FROM g_flip WHERE g_flip.tid = t_flip.id AND g_flip.open = 1) \
             LIMIT 1",
        )
        .2
    });

    // Wait until tx2 is blocked waiting on PrimaryRow(1)
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while sc_flip.lock_metrics().active_waiters == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    // Flip tid=1 off, then release tx1 so tx2 locks row 1, sees false, and blocks on row 2
    exec_ok(&mut setup, "UPDATE g_flip SET open = 0 WHERE tid = 1");
    exec_ok(&mut tx1, "COMMIT");
    let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
    while (sc_flip.lock_metrics().active_waiters == 0 || sc_flip.lock_metrics().active_locks < 2)
        && std::time::Instant::now() < deadline2
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    // Now flip tid=1 back ON and tid=2 OFF, then release tx4!
    exec_ok(&mut setup, "UPDATE g_flip SET open = 1 WHERE tid = 1");
    exec_ok(&mut setup, "UPDATE g_flip SET open = 0 WHERE tid = 2");
    exec_ok(&mut tx4, "COMMIT");

    let aff = t2.join().expect("tx2 thread must succeed");
    assert_eq!(
        aff, 1,
        "tx2 must not miss row 1 after its subquery predicate flipped back to true"
    );
    assert_eq!(
        query_rows(&mut setup, "SELECT id, v FROM t_flip ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Int(99)],
            vec![Value::Int(2), Value::Int(0)],
        ]
    );
}
