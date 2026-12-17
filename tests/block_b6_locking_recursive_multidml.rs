#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::auth::AccountStore;
use rustsql::binary_proto::{
    COM_RESET_CONNECTION, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
};
use rustsql::lexer::split_statements;
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble, read_lenenc_int,
    read_packet, write_lenenc_int, write_lenenc_str, write_packet,
};
use rustsql::{
    LoopbackServer, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING, PersistentStore, QueryOutput,
    ServerConfig, Session, SessionConfig, SharedCatalog, Value,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_b6_{tag}_{}_{seq}",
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

fn shared_session(shared: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), shared.clone())
}

fn verify_store_integrity(dir: &Path) {
    let mut store = PersistentStore::open(dir).expect("reopen persistent store");
    store.verify_integrity().expect("verify integrity");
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
// 1. SELECT ... FOR UPDATE / FOR SHARE / LOCK IN SHARE MODE / NOWAIT / SKIP LOCKED
// ============================================================================

#[test]
fn block_b6_locking_select_single_session_and_concurrent_semantics() {
    // 1a. Single-session InMemory & Persistent execute locking SELECTs cleanly with zero errors.
    for persistent in [false, true] {
        let dir = persistent.then(|| TempDirGuard::new("lock_single"));
        let mut s = match &dir {
            Some(d) => Session::open(d.path()).expect("open persistent"),
            None => Session::new(),
        };
        exec_ok(
            &mut s,
            "CREATE TABLE t (id INT PRIMARY KEY, v INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO t VALUES (1, 10), (2, 20), (3, 30)");
        assert_eq!(
            query_rows(&mut s, "SELECT id, v FROM t WHERE id = 2 FOR UPDATE"),
            vec![vec![Value::Int(2), Value::Int(20)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM t ORDER BY id LIMIT 2 FOR SHARE NOWAIT"
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM t ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED"
            ),
            vec![vec![Value::Int(1)]]
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM t WHERE id = 3 LOCK IN SHARE MODE"),
            vec![vec![Value::Int(3)]]
        );
        if let Some(ref d) = dir {
            drop(s);
            verify_store_integrity(d.path());
        }
    }

    // 1b. Concurrent SharedCatalog: FOR SHARE compatibility, Shared -> Exclusive upgrade deadlock,
    //     NOWAIT (3572), LIMIT non-overlocking, RR current-read vs snapshot read.
    let dir = TempDirGuard::new("lock_concurrent");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");

    let mut setup = shared_session(&shared);
    exec_ok(
        &mut setup,
        "CREATE TABLE items (id INT PRIMARY KEY, val INT NOT NULL, tag VARCHAR(16) NOT NULL)",
    );
    exec_ok(
        &mut setup,
        "INSERT INTO items VALUES (1, 10, 'a'), (2, 20, 'b'), (3, 30, 'c'), (4, 40, 'd')",
    );

    // Multiple FOR SHARE / LOCK IN SHARE MODE readers coexist cleanly.
    let mut s1 = shared_session(&shared);
    let mut s2 = shared_session(&shared);
    let mut s3 = shared_session(&shared);
    exec_ok(&mut s1, "BEGIN");
    exec_ok(&mut s2, "BEGIN");
    exec_ok(&mut s3, "BEGIN");
    assert_eq!(
        query_rows(&mut s1, "SELECT id, val FROM items WHERE id = 1 FOR SHARE"),
        vec![vec![Value::Int(1), Value::Int(10)]]
    );
    assert_eq!(
        query_rows(
            &mut s2,
            "SELECT id, val FROM items WHERE id = 1 LOCK IN SHARE MODE"
        ),
        vec![vec![Value::Int(1), Value::Int(10)]]
    );
    // Exclusive NOWAIT fails immediately with 3572 / HY000 while Shared holders exist!
    let err = s3
        .execute_one("SELECT id FROM items WHERE id = 1 FOR UPDATE NOWAIT")
        .unwrap_err();
    assert_eq!(err.errno, 3572);
    assert_eq!(err.sqlstate, "HY000");

    // Shared -> Exclusive upgrade deadlock (1213 / 40001) when both s1 and s2 upgrade!
    let shared_for_t = shared.clone();
    let b = Arc::new(Barrier::new(2));
    let b_t = Arc::clone(&b);
    let h = thread::spawn(move || {
        let mut t1 = s1;
        b_t.wait();
        let r = t1.execute_one("SELECT id FROM items WHERE id = 1 FOR UPDATE");
        if r.is_ok() {
            exec_ok(&mut t1, "COMMIT");
        }
        r
    });
    b.wait();
    thread::sleep(Duration::from_millis(25));
    let r2 = s2.execute_one("SELECT id FROM items WHERE id = 1 FOR UPDATE");
    if r2.is_ok() {
        exec_ok(&mut s2, "COMMIT");
    }
    let r1 = h.join().unwrap();
    // Exactly one wins the upgrade and the other gets 1213/40001 deadlock!
    match (r1, r2) {
        (Ok(_), Err(e)) | (Err(e), Ok(_)) => {
            assert_eq!(e.errno, 1213);
            assert_eq!(e.sqlstate, "40001");
        }
        other => panic!("expected one upgrade winner and one 1213 deadlock, got {other:?}"),
    }
    exec_ok(&mut s3, "ROLLBACK");

    // LIMIT non-overlocking: `ORDER BY id LIMIT 1 FOR UPDATE` locks ONLY row 1, NOT row 2!
    let mut lim1 = shared_session(&shared_for_t);
    let mut lim2 = shared_session(&shared_for_t);
    exec_ok(&mut lim1, "BEGIN");
    exec_ok(&mut lim2, "BEGIN");
    assert_eq!(
        query_rows(
            &mut lim1,
            "SELECT id FROM items ORDER BY id LIMIT 1 FOR UPDATE"
        ),
        vec![vec![Value::Int(1)]]
    );
    // Row 1 is locked -> NOWAIT fails 3572.
    assert_err_code(
        &mut lim2,
        "SELECT id FROM items WHERE id = 1 FOR UPDATE NOWAIT",
        3572,
    );
    // Row 2 MUST NOT be locked -> NOWAIT succeeds!
    assert_eq!(
        query_rows(
            &mut lim2,
            "SELECT id FROM items WHERE id = 2 FOR UPDATE NOWAIT"
        ),
        vec![vec![Value::Int(2)]]
    );
    // NOWAIT failure on multi-row scan releases newly-acquired locks from that failed statement,
    // keeping locks from earlier statements in lim2 intact!
    assert_err_code(
        &mut lim2,
        "SELECT id FROM items WHERE id IN (3, 1) ORDER BY id FOR UPDATE NOWAIT",
        3572,
    );
    // Row 3 must be free again after lim2's failed NOWAIT statement rolled back its statement locks!
    assert_eq!(
        query_rows(
            &mut lim1,
            "SELECT id FROM items WHERE id = 3 FOR UPDATE NOWAIT"
        ),
        vec![vec![Value::Int(3)]]
    );
    // Row 2 is still held by lim2 from its earlier successful statement -> NOWAIT fails 3572!
    assert_err_code(
        &mut lim1,
        "SELECT id FROM items WHERE id = 2 FOR UPDATE NOWAIT",
        3572,
    );
    exec_ok(&mut lim1, "ROLLBACK");
    exec_ok(&mut lim2, "ROLLBACK");

    // Current-read vs Repeatable-Read snapshot read parity:
    let mut rr = shared_session(&shared_for_t);
    let mut writer = shared_session(&shared_for_t);
    exec_ok(&mut rr, "BEGIN");
    // Establish RR snapshot seeing val=40.
    assert_eq!(
        query_scalar(&mut rr, "SELECT val FROM items WHERE id = 4"),
        Value::Int(40)
    );
    // Writer commits val=400.
    exec_ok(&mut writer, "UPDATE items SET val = 400 WHERE id = 4");
    // Consistent read in RR still sees 40!
    assert_eq!(
        query_scalar(&mut rr, "SELECT val FROM items WHERE id = 4"),
        Value::Int(40)
    );
    // Locking read (FOR UPDATE) uses current read -> sees 400!
    assert_eq!(
        query_scalar(&mut rr, "SELECT val FROM items WHERE id = 4 FOR UPDATE"),
        Value::Int(400)
    );
    // And sees own uncommitted write overlaid on top of current read!
    exec_ok(&mut rr, "UPDATE items SET val = 444 WHERE id = 4");
    assert_eq!(
        query_scalar(&mut rr, "SELECT val FROM items WHERE id = 4 FOR SHARE"),
        Value::Int(444)
    );
    exec_ok(&mut rr, "COMMIT");
    assert_eq!(shared_for_t.lock_mgr().metrics().active_locks, 0);
}

#[test]
fn block_b6_skip_locked_concurrent_job_queue_zero_duplicates() {
    let dir = TempDirGuard::new("skip_locked_queue");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");

    let mut setup = shared_session(&shared);
    exec_ok(
        &mut setup,
        "CREATE TABLE jobs (id INT PRIMARY KEY, status VARCHAR(16) NOT NULL, worker INT NOT NULL)",
    );
    const TOTAL_JOBS: i32 = 60;
    for id in 1..=TOTAL_JOBS {
        exec_ok(
            &mut setup,
            &format!("INSERT INTO jobs VALUES ({id}, 'pending', 0)"),
        );
    }

    const WORKERS: usize = 6;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let claimed: Arc<Mutex<Vec<i32>>> = Arc::new(Mutex::new(Vec::new()));

    let mut handles = Vec::with_capacity(WORKERS);
    for w_id in 1..=WORKERS {
        let sc = shared.clone();
        let bar = Arc::clone(&barrier);
        let claimed_ref = Arc::clone(&claimed);
        handles.push(thread::spawn(move || {
            let mut s = shared_session(&sc);
            bar.wait();
            loop {
                exec_ok(&mut s, "BEGIN");
                let rows = query_rows(
                    &mut s,
                    "SELECT id FROM jobs WHERE status = 'pending' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
                );
                if rows.is_empty() {
                    exec_ok(&mut s, "COMMIT");
                    // Confirm no remaining unlocked pending jobs; if other workers are mid-claim
                    // they already locked them, so break once zero unlocked pending remain.
                    let rem = query_scalar(
                        &mut s,
                        "SELECT COUNT(*) FROM jobs WHERE status = 'pending'",
                    );
                    if rem == Value::BigInt(0) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                let Value::Int(job_id) = rows[0][0] else {
                    panic!("expected Int job id");
                };
                // Simulate brief work while holding the row lock so sibling threads hit SKIP LOCKED!
                thread::sleep(Duration::from_millis(2));
                exec_ok(
                    &mut s,
                    &format!(
                        "UPDATE jobs SET status = 'done', worker = {w_id} WHERE id = {job_id}"
                    ),
                );
                exec_ok(&mut s, "COMMIT");
                claimed_ref.lock().unwrap().push(job_id);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let claimed_ids = claimed.lock().unwrap().clone();
    assert_eq!(claimed_ids.len(), TOTAL_JOBS as usize);
    let unique: HashSet<i32> = claimed_ids.into_iter().collect();
    assert_eq!(
        unique.len(),
        TOTAL_JOBS as usize,
        "duplicate job claim detected!"
    );
    assert_eq!(
        query_scalar(
            &mut setup,
            "SELECT COUNT(*) FROM jobs WHERE status = 'done'"
        ),
        Value::BigInt(i64::from(TOTAL_JOBS))
    );
    assert_eq!(shared.lock_mgr().metrics().active_locks, 0);
}

// ============================================================================
// 2. WITH RECURSIVE CTEs (all 3 backends + depth cap + error codes + INSERT + EXPLAIN)
// ============================================================================

fn run_with_recursive_suite(s: &mut Session) {
    // Basic sequence 1..=10
    assert_eq!(
        query_rows(
            s,
            "WITH RECURSIVE seq(n) AS (\
                SELECT 1 \
                UNION ALL \
                SELECT n + 1 FROM seq WHERE n < 10\
             ) SELECT SUM(n), COUNT(*) FROM seq"
        ),
        vec![vec![Value::BigInt(55), Value::BigInt(10)]]
    );

    // Org chart / tree traversal with path & depth
    exec_ok(
        s,
        "CREATE TABLE org (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL, mgr_id INT)",
    );
    exec_ok(
        s,
        "INSERT INTO org VALUES \
            (1, 'CEO', NULL), \
            (2, 'VP_Eng', 1), \
            (3, 'VP_Sales', 1), \
            (4, 'Lead', 2), \
            (5, 'IC', 4)",
    );
    let tree = query_rows(
        s,
        "WITH RECURSIVE chain(id, name, depth, path) AS (\
            SELECT id, name, 0, CAST(name AS CHAR(128)) FROM org WHERE mgr_id IS NULL \
            UNION ALL \
            SELECT o.id, o.name, c.depth + 1, CONCAT(c.path, '->', o.name) \
            FROM org o JOIN chain c ON o.mgr_id = c.id\
         ) SELECT id, depth, path FROM chain ORDER BY id",
    );
    assert_eq!(
        tree,
        vec![
            vec![Value::Int(1), Value::BigInt(0), Value::Text("CEO".into())],
            vec![
                Value::Int(2),
                Value::BigInt(1),
                Value::Text("CEO->VP_Eng".into())
            ],
            vec![
                Value::Int(3),
                Value::BigInt(1),
                Value::Text("CEO->VP_Sales".into())
            ],
            vec![
                Value::Int(4),
                Value::BigInt(2),
                Value::Text("CEO->VP_Eng->Lead".into())
            ],
            vec![
                Value::Int(5),
                Value::BigInt(3),
                Value::Text("CEO->VP_Eng->Lead->IC".into())
            ],
        ]
    );

    // Cyclic graph terminates cleanly under UNION (deduplicated) and aborts 3636 under UNION ALL!
    exec_ok(
        s,
        "CREATE TABLE edges (src INT NOT NULL, dst INT NOT NULL, PRIMARY KEY (src, dst))",
    );
    exec_ok(s, "INSERT INTO edges VALUES (1, 2), (2, 3), (3, 1), (3, 4)");
    assert_eq!(
        query_rows(
            s,
            "WITH RECURSIVE reach(node) AS (\
                SELECT 1 \
                UNION \
                SELECT e.dst FROM edges e JOIN reach r ON e.src = r.node\
             ) SELECT node FROM reach ORDER BY node"
        ),
        vec![
            vec![Value::BigInt(1)],
            vec![Value::BigInt(2)],
            vec![Value::BigInt(3)],
            vec![Value::BigInt(4)],
        ]
    );

    // cte_max_recursion_depth default 1000, configurable via SET SESSION, returns 3636 / HY000!
    assert_eq!(
        query_scalar(s, "SELECT @@cte_max_recursion_depth"),
        Value::BigInt(1000)
    );
    exec_ok(s, "SET SESSION cte_max_recursion_depth = 5");
    assert_eq!(
        query_scalar(s, "SELECT @@SESSION.cte_max_recursion_depth"),
        Value::BigInt(5)
    );
    assert_eq!(
        query_rows(
            s,
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) \
             SELECT MAX(n) FROM r"
        ),
        vec![vec![Value::BigInt(5)]]
    );
    let err = s
        .execute_one(
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 20) \
             SELECT * FROM r",
        )
        .unwrap_err();
    assert_eq!(err.errno, 3636);
    assert_eq!(err.sqlstate, "HY000");
    exec_ok(s, "SET SESSION cte_max_recursion_depth = 1000");

    // INSERT INTO ... WITH RECURSIVE ... SELECT
    exec_ok(s, "CREATE TABLE nums (n INT PRIMARY KEY)");
    let (_, _, aff) = exec_ok(
        s,
        "INSERT INTO nums WITH RECURSIVE s(n) AS (\
            SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 6\
         ) SELECT n FROM s",
    );
    assert_eq!(aff, 6);
    assert_eq!(
        query_scalar(s, "SELECT SUM(n) FROM nums"),
        Value::BigInt(21)
    );

    // EXPLAIN WITH RECURSIVE
    let exp = query_rows(
        s,
        "EXPLAIN WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 4) \
         SELECT * FROM s",
    );
    assert!(exp.len() >= 2, "expected EXPLAIN rows, got {exp:?}");

    // Structural rejection rules (MySQL 8.4):
    // - Non-UNION self reference -> 3573
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT n + 1 FROM r) SELECT * FROM r",
        3573,
    );
    // - Recursive first branch (no anchor) -> 3574
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT n FROM r UNION ALL SELECT 1) SELECT * FROM r",
        3574,
    );
    // - Aggregate / GROUP BY / DISTINCT / window inside recursive branch -> 3575
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT SUM(n) FROM r) SELECT * FROM r",
        3575,
    );
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5 GROUP BY n) SELECT * FROM r",
        3575,
    );
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT DISTINCT n + 1 FROM r WHERE n < 5) SELECT * FROM r",
        1235,
    );
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5 HAVING n < 5) SELECT * FROM r",
        3575,
    );
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT ROW_NUMBER() OVER () FROM r) SELECT * FROM r",
        3575,
    );
    // Outer UNION LIMIT bounds an unbounded recursive CTE cleanly (MySQL 8.4 parity)!
    assert_eq!(
        query_rows(
            s,
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r LIMIT 3) SELECT * FROM r"
        ),
        vec![
            vec![Value::BigInt(1)],
            vec![Value::BigInt(2)],
            vec![Value::BigInt(3)],
        ]
    );
    // - Multiple self references in recursive branch -> 3577
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT a.n + b.n FROM r a JOIN r b ON a.n = b.n) SELECT * FROM r",
        3577,
    );
    // - Recursive table on nullable side of LEFT JOIN -> 3576
    assert_err_code(
        s,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT o.id FROM org o LEFT JOIN r ON o.id = r.n) SELECT * FROM r",
        3576,
    );
}

#[test]
fn block_b6_with_recursive_ctes_all_backends() {
    // InMemory
    let mut mem = Session::new();
    run_with_recursive_suite(&mut mem);

    // Persistent + reopen + verify_integrity
    let dir = TempDirGuard::new("recursive_pers");
    {
        let mut pers = Session::open(dir.path()).expect("open persistent");
        run_with_recursive_suite(&mut pers);
    }
    verify_store_integrity(dir.path());
    let mut reopened = Session::open(dir.path()).expect("reopen persistent");
    assert_eq!(
        query_scalar(&mut reopened, "SELECT SUM(n) FROM nums"),
        Value::BigInt(21)
    );

    // Concurrent SharedCatalog
    let dir_c = TempDirGuard::new("recursive_shared");
    let shared = SharedCatalog::open(dir_c.path()).expect("open shared");
    let mut conc = shared_session(&shared);
    run_with_recursive_suite(&mut conc);
}

// ============================================================================
// 3. Multi-Table UPDATE ... JOIN & DELETE ... JOIN (all backends + FKs + privs)
// ============================================================================

fn run_multi_dml_suite(s: &mut Session) {
    exec_ok(
        s,
        "CREATE TABLE accounts (id INT PRIMARY KEY, grp VARCHAR(8) NOT NULL, bal INT NOT NULL, code VARCHAR(16) UNIQUE)",
    );
    exec_ok(
        s,
        "CREATE TABLE bonus (aid INT PRIMARY KEY, delta INT NOT NULL, active TINYINT NOT NULL)",
    );
    exec_ok(
        s,
        "INSERT INTO accounts VALUES \
            (1, 'A', 100, 'c1'), \
            (2, 'A', 200, 'c2'), \
            (3, 'B', 300, 'c3'), \
            (4, 'B', 400, 'c4')",
    );
    exec_ok(
        s,
        "INSERT INTO bonus VALUES (1, 25, 1), (2, 0, 1), (3, 50, 0)",
    );

    // Multi-table UPDATE modifying BOTH tables via INNER JOIN
    let (matched, changed, aff) = exec_ok(
        s,
        "UPDATE accounts a INNER JOIN bonus b ON a.id = b.aid \
         SET a.bal = a.bal + b.delta, b.active = 2 \
         WHERE b.active = 1",
    );
    // Row (1): a.bal 100->125 (changed), b.active 1->2 (changed)
    // Row (2): a.bal 200->200 (unchanged), b.active 1->2 (changed)
    assert_eq!(matched, 4);
    assert_eq!(changed, 3);
    assert_eq!(aff, 3);
    assert_eq!(
        s.last_info(),
        Some("Rows matched: 4  Changed: 3  Warnings: 0")
    );
    assert_eq!(
        query_rows(s, "SELECT id, bal FROM accounts ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Int(125)],
            vec![Value::Int(2), Value::Int(200)],
            vec![Value::Int(3), Value::Int(300)],
            vec![Value::Int(4), Value::Int(400)],
        ]
    );

    // LEFT JOIN UPDATE: NULL-extended right side (account 4 has no bonus) skips bonus update
    // without crashing while still updating account 4!
    let (m2, c2, _) = exec_ok(
        s,
        "UPDATE accounts a LEFT JOIN bonus b ON a.id = b.aid \
         SET a.bal = a.bal + COALESCE(b.delta, 5), b.delta = 999 \
         WHERE a.id = 4",
    );
    assert_eq!(m2, 1);
    assert_eq!(c2, 1);
    assert_eq!(
        query_scalar(s, "SELECT bal FROM accounts WHERE id = 4"),
        Value::Int(405)
    );

    // Self-join updating same physical row via two aliases merges both column changes!
    exec_ok(
        s,
        "UPDATE accounts a JOIN accounts b ON a.id = b.id \
         SET a.bal = a.bal + 1, b.grp = 'Z' \
         WHERE a.id = 4",
    );
    assert_eq!(
        query_rows(s, "SELECT grp, bal FROM accounts WHERE id = 4"),
        vec![vec![Value::Text("Z".into()), Value::Int(406)]]
    );

    // Atomic PK swap via multi-table UPDATE!
    exec_ok(s, "CREATE TABLE sw (id INT PRIMARY KEY, v VARCHAR(8))");
    exec_ok(s, "INSERT INTO sw VALUES (1, 'one'), (2, 'two')");
    exec_ok(
        s,
        "UPDATE sw a JOIN sw b ON a.id + b.id = 3 SET a.id = 3 - a.id",
    );
    assert_eq!(
        query_rows(s, "SELECT id, v FROM sw ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("two".into())],
            vec![Value::Int(2), Value::Text("one".into())],
        ]
    );

    // UNIQUE collision rolls back ALL modified tables atomically!
    assert_err_code(
        s,
        "UPDATE accounts a JOIN bonus b ON a.id = b.aid \
         SET a.code = 'c2', b.delta = 777 \
         WHERE a.id = 1",
        1062,
    );
    // Neither accounts nor bonus changed!
    assert_eq!(
        query_scalar(s, "SELECT delta FROM bonus WHERE aid = 1"),
        Value::Int(25)
    );

    // Foreign-key multi-table UPDATE & DELETE!
    exec_ok(
        s,
        "CREATE TABLE dept (id INT PRIMARY KEY, name VARCHAR(16))",
    );
    exec_ok(
        s,
        "CREATE TABLE emp (\
            id INT PRIMARY KEY, \
            dept_id INT NOT NULL REFERENCES dept(id) ON DELETE RESTRICT, \
            ename VARCHAR(16)\
        )",
    );
    exec_ok(
        s,
        "CREATE TABLE audit_log (\
            id INT PRIMARY KEY, \
            emp_id INT NOT NULL REFERENCES emp(id) ON DELETE CASCADE\
        )",
    );
    exec_ok(s, "INSERT INTO dept VALUES (10, 'Eng'), (20, 'Ops')");
    exec_ok(
        s,
        "INSERT INTO emp VALUES (1, 10, 'Alice'), (2, 10, 'Bob'), (3, 20, 'Carol')",
    );
    exec_ok(s, "INSERT INTO audit_log VALUES (100, 1), (101, 3)");

    // Simultaneous parent PK + child FK update succeeds atomically!
    exec_ok(
        s,
        "UPDATE dept d JOIN emp e ON d.id = e.dept_id \
         SET d.id = 200, e.dept_id = 200 \
         WHERE d.id = 20",
    );
    assert_eq!(
        query_rows(s, "SELECT id, name FROM dept ORDER BY id"),
        vec![
            vec![Value::Int(10), Value::Text("Eng".into())],
            vec![Value::Int(200), Value::Text("Ops".into())],
        ]
    );
    assert_eq!(
        query_scalar(s, "SELECT dept_id FROM emp WHERE id = 3"),
        Value::Int(200)
    );

    // Updating parent PK without updating all referencing children fails 1451 atomically!
    assert_err_code(
        s,
        "UPDATE dept d JOIN emp e ON d.id = e.dept_id \
         SET d.id = 100, e.ename = 'Changed' \
         WHERE d.id = 10",
        1451,
    );
    assert_eq!(
        query_scalar(s, "SELECT ename FROM emp WHERE id = 1"),
        Value::Text("Alice".into())
    );

    // DELETE parent + child together under ON DELETE RESTRICT succeeds when ALL children of that
    // parent are included, and triggers ON DELETE CASCADE on audit_log!
    let (_, _, del_aff) = exec_ok(
        s,
        "DELETE d, e FROM dept d JOIN emp e ON d.id = e.dept_id WHERE d.id = 200",
    );
    assert_eq!(del_aff, 2); // 1 dept + 1 emp (audit_log cascade not counted in affected_rows)
    assert_eq!(
        query_scalar(s, "SELECT COUNT(*) FROM audit_log WHERE emp_id = 3"),
        Value::BigInt(0)
    );

    // DELETE parent + only ONE of its 2 children fails 1451 because Bob still references dept 10!
    assert_err_code(
        s,
        "DELETE d, e FROM dept d JOIN emp e ON d.id = e.dept_id WHERE e.id = 1",
        1451,
    );
    assert_eq!(
        query_scalar(s, "SELECT COUNT(*) FROM emp WHERE dept_id = 10"),
        Value::BigInt(2)
    );

    // DELETE ... USING syntax!
    let (_, _, del_using) = exec_ok(
        s,
        "DELETE FROM b USING accounts a JOIN bonus b ON a.id = b.aid WHERE a.id = 3",
    );
    assert_eq!(del_using, 1);
    assert_eq!(
        query_scalar(s, "SELECT COUNT(*) FROM bonus WHERE aid = 3"),
        Value::BigInt(0)
    );

    // Error codes: derived table target -> 1288, unknown MULTI DELETE target -> 1109,
    // ORDER BY/LIMIT on multi-table UPDATE/DELETE -> 1221.
    assert_err_code(
        s,
        "UPDATE (SELECT id FROM accounts) sub JOIN accounts a ON sub.id = a.id SET sub.id = 99",
        1288,
    );
    assert_err_code(
        s,
        "DELETE ghost FROM accounts a JOIN bonus b ON a.id = b.aid",
        1109,
    );
    assert_err_code(
        s,
        "UPDATE accounts a JOIN bonus b ON a.id = b.aid SET a.bal = 0 ORDER BY a.id",
        1221,
    );
    assert_err_code(
        s,
        "DELETE a FROM accounts a JOIN bonus b ON a.id = b.aid LIMIT 1",
        1064,
    );
}

#[test]
fn block_b6_multi_table_dml_all_backends_and_privileges() {
    // 1. InMemory
    let mut mem = Session::new();
    run_multi_dml_suite(&mut mem);

    // 2. Persistent + reopen + verify_integrity
    let dir = TempDirGuard::new("multidml_pers");
    {
        let mut pers = Session::open(dir.path()).expect("open persistent");
        run_multi_dml_suite(&mut pers);
    }
    verify_store_integrity(dir.path());
    let mut reopened = Session::open(dir.path()).expect("reopen persistent");
    assert_eq!(
        query_scalar(&mut reopened, "SELECT bal FROM accounts WHERE id = 1"),
        Value::Int(125)
    );

    // 3. Concurrent SharedCatalog + multi-threaded multi-table UPDATE invariant check
    let dir_c = TempDirGuard::new("multidml_shared");
    let shared = SharedCatalog::open(dir_c.path()).expect("open shared");
    {
        let mut conc = shared_session(&shared);
        run_multi_dml_suite(&mut conc);
    }
    // 4 threads concurrently transferring 1 unit between src_tbl and dst_tbl via multi-table UPDATE!
    let mut setup = shared_session(&shared);
    exec_ok(
        &mut setup,
        "CREATE TABLE p1 (id INT PRIMARY KEY, v INT NOT NULL)",
    );
    exec_ok(
        &mut setup,
        "CREATE TABLE p2 (id INT PRIMARY KEY, v INT NOT NULL)",
    );
    exec_ok(&mut setup, "INSERT INTO p1 VALUES (1, 1000)");
    exec_ok(&mut setup, "INSERT INTO p2 VALUES (1, 1000)");

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let sc = shared.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut s = shared_session(&sc);
            b.wait();
            for _ in 0..25 {
                exec_ok(
                    &mut s,
                    "UPDATE p1 JOIN p2 ON p1.id = p2.id SET p1.v = p1.v - 1, p2.v = p2.v + 1 WHERE p1.id = 1",
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("multi-update thread panicked");
    }
    assert_eq!(
        query_scalar(&mut setup, "SELECT v FROM p1 WHERE id = 1"),
        Value::Int(900)
    );
    assert_eq!(
        query_scalar(&mut setup, "SELECT v FROM p2 WHERE id = 1"),
        Value::Int(1100)
    );
    assert_eq!(shared.lock_mgr().metrics().active_locks, 0);

    // 4. Per-table privileges for multi-table UPDATE and DELETE!
    let acct = AccountStore::new_in_memory("root", "rootpw").expect("account store");
    let shared_priv = SharedCatalog::new();
    let mut adm_s = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".into()),
            current_user: Some("root".into()),
            ..SessionConfig::default()
        },
        shared_priv.clone(),
    )
    .with_account_store(acct.clone());
    exec_ok(&mut adm_s, "CREATE TABLE t_rw (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut adm_s, "CREATE TABLE t_ro (id INT PRIMARY KEY, v INT)");
    exec_ok(
        &mut adm_s,
        "CREATE TABLE t_secret (id INT PRIMARY KEY, v INT)",
    );
    exec_ok(&mut adm_s, "INSERT INTO t_rw VALUES (1, 10)");
    exec_ok(&mut adm_s, "INSERT INTO t_ro VALUES (1, 5)");
    exec_ok(&mut adm_s, "INSERT INTO t_secret VALUES (1, 99)");
    exec_ok(&mut adm_s, "CREATE USER 'worker'@'%' IDENTIFIED BY 'pw'");
    exec_ok(
        &mut adm_s,
        "GRANT SELECT, UPDATE, DELETE ON app.t_rw TO 'worker'@'%'",
    );
    exec_ok(&mut adm_s, "GRANT SELECT ON app.t_ro TO 'worker'@'%'");

    let mut worker = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".into()),
            current_user: Some("worker".into()),
            ..SessionConfig::default()
        },
        shared_priv,
    )
    .with_account_store(acct);

    // Allowed: UPDATE t_rw reading t_ro
    exec_ok(
        &mut worker,
        "UPDATE t_rw a JOIN t_ro b ON a.id = b.id SET a.v = a.v + b.v",
    );
    assert_eq!(
        query_scalar(&mut worker, "SELECT v FROM t_rw WHERE id = 1"),
        Value::Int(15)
    );
    // Denied (1142): UPDATE t_ro (only SELECT granted)
    assert_err_code(
        &mut worker,
        "UPDATE t_rw a JOIN t_ro b ON a.id = b.id SET b.v = 0",
        1142,
    );
    // Denied (1142): reading t_secret without SELECT
    assert_err_code(
        &mut worker,
        "UPDATE t_rw a JOIN t_secret s ON a.id = s.id SET a.v = s.v",
        1142,
    );
    // Denied (1142): DELETE t_ro without DELETE privilege
    assert_err_code(
        &mut worker,
        "DELETE a, b FROM t_rw a JOIN t_ro b ON a.id = b.id",
        1142,
    );
    // Allowed: DELETE t_rw reading t_ro
    exec_ok(
        &mut worker,
        "DELETE a FROM t_rw a JOIN t_ro b ON a.id = b.id WHERE b.v = 5",
    );
    assert_eq!(
        query_scalar(&mut worker, "SELECT COUNT(*) FROM t_rw"),
        Value::BigInt(0)
    );
}

// ============================================================================
// 4. Executable Comments, REGEXP / RLIKE / REGEXP_LIKE (incl. ReDoS), and @user_vars
// ============================================================================

#[test]
fn block_b6_executable_comments_regex_and_user_vars() {
    let dir = TempDirGuard::new("comments_regex_vars");
    let mut s = Session::open(dir.path()).expect("open persistent");

    // 4a. MySQL executable comments (`/*!...*/`, `/*!NNNNN ... */`)
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*! + 2 */"),
        Value::BigInt(3)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!40101 + 2 */"),
        Value::BigInt(3)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!80000 + 2 */"),
        Value::BigInt(3)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!80409 + 2 */"),
        Value::BigInt(3)
    );
    // Future versions (> 80409) skipped cleanly!
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!80410 + 99 */"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!99999 + 99 */"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 1 /*!100000 + 99 */"),
        Value::BigInt(1)
    );
    // MariaDB /*M!...*/ remains rejected with 1235
    assert_err_code(&mut s, "SELECT 1 /*M! + 2 */", 1235);
    // Multi-statement mysqldump snippet executes cleanly
    let dump_stmts = split_statements(
        "/*!40101 SET NAMES utf8mb4 */;\n\
         CREATE TABLE dump_t (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);\n\
         /*!80000 INSERT INTO dump_t VALUES (1, 'Alice'), (2, 'bob'), (3, 'Charlie123') */;\n\
         /*!99999 INSERT INTO dump_t VALUES (99, 'skipped') */;",
        false,
    );
    assert_eq!(dump_stmts.len(), 3);
    for stmt_sql in dump_stmts {
        exec_ok(&mut s, stmt_sql);
    }
    assert_eq!(
        query_scalar(&mut s, "SELECT COUNT(*) FROM dump_t"),
        Value::BigInt(3)
    );

    // 4b. REGEXP / RLIKE / NOT REGEXP / REGEXP_LIKE + modes + collation + NULL + ReDoS
    // After `SET NAMES utf8mb4` above, collation_connection is utf8mb4_0900_ai_ci (case-insensitive)!
    assert_eq!(
        query_scalar(&mut s, "SELECT 'Hello' REGEXP '^hel+o$'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'Hello' RLIKE '^[a-z]{5}$'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'Hello' NOT REGEXP '[0-9]'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'abc123' NOT RLIKE '^abc$'"),
        Value::BigInt(1)
    );
    // Explicit case-sensitive ('c') vs case-insensitive ('i') modes in REGEXP_LIKE
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('Hello', '^hello$', 'c')"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('Hello', '^hello$', 'i')"),
        Value::BigInt(1)
    );
    // Multiline ('m') and dotall ('n') modes
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('a\nb', '^b$', 'm')"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('a\nb', 'a.b', 'c')"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('a\nb', 'a.b', 'n')"),
        Value::BigInt(1)
    );
    // Escapes and character classes in WHERE clause (double backslash for SQL string + regex \d)
    assert_eq!(
        query_rows(
            &mut s,
            r"SELECT id, name FROM dump_t WHERE name REGEXP '^[a-z]+\\d+$' ORDER BY id"
        ),
        vec![vec![Value::Int(3), Value::Text("Charlie123".into())]]
    );
    // NULL propagation
    assert_eq!(query_scalar(&mut s, "SELECT NULL REGEXP 'a'"), Value::Null);
    assert_eq!(query_scalar(&mut s, "SELECT 'a' REGEXP NULL"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT REGEXP_LIKE('a', 'a', NULL)"),
        Value::Null
    );
    // Invalid regex & invalid match_type return 3685 / HY000
    assert_err_code(&mut s, "SELECT 'abc' REGEXP '[unclosed'", 3685);
    assert_err_code(&mut s, "SELECT REGEXP_LIKE('abc', 'a', 'z')", 3685);
    // ReDoS linear-time immunity check!
    let t0 = Instant::now();
    let redos_sql = format!("SELECT '{}' REGEXP '(a+)+b'", "a".repeat(3000));
    assert_eq!(query_scalar(&mut s, &redos_sql), Value::BigInt(0));
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "ReDoS pattern took too long: {:?}",
        t0.elapsed()
    );

    // 4c. Session User Variables (`@var`)
    // Unset user variable evaluates to NULL
    assert_eq!(query_scalar(&mut s, "SELECT @never_set"), Value::Null);
    // SET @a = expr, @b := expr evaluates RHS against pre-statement snapshot (MySQL 8.4 parity,
    // enabling atomic swap `SET @x = @y, @y = @x`), while sequential SET statements read prior vars.
    exec_ok(&mut s, "SET @base = 10");
    exec_ok(&mut s, "SET @STEP := @BASE + 5");
    assert_eq!(
        query_rows(&mut s, "SELECT @Base, @step"),
        vec![vec![Value::BigInt(10), Value::BigInt(15)]]
    );
    exec_ok(&mut s, "SET @base = @step, @step = @base");
    assert_eq!(
        query_rows(&mut s, "SELECT @base, @step"),
        vec![vec![Value::BigInt(15), Value::BigInt(10)]]
    );
    // Scalar subquery inside SET @var
    exec_ok(&mut s, "SET @max_id = (SELECT MAX(id) FROM dump_t)");
    assert_eq!(query_scalar(&mut s, "SELECT @max_id"), Value::BigInt(3));
    // Inline assignment `@rn := @rn + 1` in SELECT!
    exec_ok(&mut s, "SET @rn = 0");
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, (@rn := @rn + 1) AS rn FROM dump_t ORDER BY id"
        ),
        vec![
            vec![Value::Int(1), Value::BigInt(1)],
            vec![Value::Int(2), Value::BigInt(2)],
            vec![Value::Int(3), Value::BigInt(3)],
        ]
    );
    assert_eq!(query_scalar(&mut s, "SELECT @rn"), Value::BigInt(3));
    // Using @var inside WHERE and UPDATE
    exec_ok(&mut s, "SET @pat = '^a'");
    assert_eq!(
        query_rows(&mut s, "SELECT name FROM dump_t WHERE name REGEXP @pat"),
        vec![vec![Value::Text("Alice".into())]]
    );

    drop(s);
    verify_store_integrity(dir.path());
}

// ============================================================================
// 5. Live TCP: SHOW [FULL] PROCESSLIST, KILL [CONNECTION], COM_RESET_CONNECTION,
//    and Binary Prepared Statements for WITH RECURSIVE / Locking / Multi-DML
// ============================================================================

fn read_pkt(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    read_packet(stream, 1024 * 1024)
        .expect("read packet io")
        .expect("unexpected eof reading packet")
}

fn wire_connect(port: u16, user: &str, password: &str, database: &str) -> (TcpStream, u32) {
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
    pos += 1;
    let conn_id = u32::from_le_bytes(greeting[pos..pos + 4].try_into().unwrap());
    pos += 4;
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
    (stream, conn_id)
}

enum WireReply {
    Ok,
    Err(u16),
    Rows(Vec<String>, Vec<Vec<Option<String>>>),
}

fn wire_query(stream: &mut TcpStream, sql: &str) -> WireReply {
    let mut payload = Vec::with_capacity(1 + sql.len());
    payload.push(COM_QUERY);
    payload.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &payload).expect("send COM_QUERY");
    let (_, pkt) = read_pkt(stream);
    match pkt[0] {
        0x00 => WireReply::Ok,
        0xFF => {
            let code = u16::from_le_bytes([pkt[1], pkt[2]]);
            WireReply::Err(code)
        }
        _ => {
            let mut off = 0usize;
            let num_cols = read_lenenc_int(&pkt, &mut off).expect("col count") as usize;
            let mut col_names = Vec::with_capacity(num_cols);
            for _ in 0..num_cols {
                let (_, col_pkt) = read_pkt(stream);
                let mut cp = 0usize;
                // Skip catalog, schema, table, org_table, then read name
                for _ in 0..4 {
                    let l = read_lenenc_int(&col_pkt, &mut cp).expect("skip col field") as usize;
                    cp += l;
                }
                let name_len = read_lenenc_int(&col_pkt, &mut cp).expect("col name len") as usize;
                col_names.push(String::from_utf8_lossy(&col_pkt[cp..cp + name_len]).into_owned());
            }
            let mut rows = Vec::new();
            loop {
                let (_, row_pkt) = read_pkt(stream);
                if row_pkt[0] == 0xFE && row_pkt.len() < 9 {
                    break;
                }
                if row_pkt[0] == 0xFF {
                    let code = u16::from_le_bytes([row_pkt[1], row_pkt[2]]);
                    return WireReply::Err(code);
                }
                let mut rp = 0usize;
                let mut row = Vec::with_capacity(num_cols);
                for _ in 0..num_cols {
                    if row_pkt[rp] == 0xFB {
                        rp += 1;
                        row.push(None);
                    } else {
                        let l = read_lenenc_int(&row_pkt, &mut rp).expect("cell len") as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&row_pkt[rp..rp + l]).into_owned(),
                        ));
                        rp += l;
                    }
                }
                rows.push(row);
            }
            WireReply::Rows(col_names, rows)
        }
    }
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
fn block_b6_live_tcp_processlist_kill_reset_and_prepared() {
    let dir = TempDirGuard::new("tcp_b6");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");
    let mut srv = LoopbackServer::bind_with_catalog(
        ServerConfig::new(0, "admin", "adminpw", "b6db"),
        shared.clone(),
    )
    .expect("start server");
    let port = srv.port();

    let (mut admin, admin_id) = wire_connect(port, "admin", "adminpw", "b6db");
    assert!(matches!(
        wire_query(
            &mut admin,
            "CREATE TABLE q (id INT PRIMARY KEY, label VARCHAR(32) NOT NULL, v INT NOT NULL)"
        ),
        WireReply::Ok
    ));
    assert!(matches!(
        wire_query(
            &mut admin,
            "INSERT INTO q VALUES (1, 'alpha_1', 10), (2, 'beta_2', 20), (3, 'alpha_3', 30)"
        ),
        WireReply::Ok
    ));
    assert!(matches!(
        wire_query(
            &mut admin,
            "CREATE TABLE q_delta (id INT PRIMARY KEY, d INT NOT NULL)"
        ),
        WireReply::Ok
    ));
    assert!(matches!(
        wire_query(&mut admin, "INSERT INTO q_delta VALUES (1, 5), (2, 7)"),
        WireReply::Ok
    ));
    // Create non-admin user alice
    assert!(matches!(
        wire_query(
            &mut admin,
            "CREATE USER 'alice'@'%' IDENTIFIED BY 'alicepw'"
        ),
        WireReply::Ok
    ));
    assert!(matches!(
        wire_query(&mut admin, "GRANT SELECT, UPDATE ON b6db.* TO 'alice'@'%'"),
        WireReply::Ok
    ));

    let (mut alice, alice_id) = wire_connect(port, "alice", "alicepw", "b6db");

    // 1. SHOW [FULL] PROCESSLIST columns, visibility, and truncation
    let WireReply::Rows(cols, rows) = wire_query(&mut admin, "SHOW PROCESSLIST") else {
        panic!("expected rows for SHOW PROCESSLIST");
    };
    assert_eq!(
        cols,
        vec![
            "Id", "User", "Host", "db", "Command", "Time", "State", "Info"
        ]
    );
    assert!(
        rows.len() >= 2,
        "admin should see both admin and alice connections, got {rows:?}"
    );
    let ids: HashSet<u32> = rows
        .iter()
        .map(|r| r[0].as_deref().unwrap().parse::<u32>().unwrap())
        .collect();
    assert!(ids.contains(&admin_id));
    assert!(ids.contains(&alice_id));

    // Non-admin alice sees ONLY her own connection!
    let WireReply::Rows(_, alice_pl) = wire_query(&mut alice, "SHOW FULL PROCESSLIST") else {
        panic!("expected rows for alice SHOW FULL PROCESSLIST");
    };
    assert_eq!(alice_pl.len(), 1);
    assert_eq!(
        alice_pl[0][0].as_deref(),
        Some(alice_id.to_string().as_str())
    );
    assert_eq!(alice_pl[0][1].as_deref(), Some("alice"));

    // 2. KILL error codes: 1094 unknown thread, 1095 non-owner!
    assert!(matches!(
        wire_query(&mut admin, "KILL 999999"),
        WireReply::Err(1094)
    ));
    assert!(matches!(
        wire_query(&mut alice, &format!("KILL CONNECTION {admin_id}")),
        WireReply::Err(1095)
    ));

    // 3. KILL CONNECTION on an IDLE session holding a `FOR UPDATE` row lock immediately
    //    disconnects the holder, releases its row lock, and unblocks a waiting connection!
    assert!(matches!(wire_query(&mut alice, "BEGIN"), WireReply::Ok));
    assert!(matches!(
        wire_query(&mut alice, "SELECT id, v FROM q WHERE id = 1 FOR UPDATE"),
        WireReply::Rows(_, _)
    ));

    // Spawn waiter connection that blocks on row 1's FOR UPDATE lock.
    let waiter_handle = thread::spawn(move || {
        let (mut waiter, _) = wire_connect(port, "admin", "adminpw", "b6db");
        assert!(matches!(wire_query(&mut waiter, "BEGIN"), WireReply::Ok));
        let reply = wire_query(&mut waiter, "SELECT id, v FROM q WHERE id = 1 FOR UPDATE");
        assert!(matches!(wire_query(&mut waiter, "COMMIT"), WireReply::Ok));
        write_packet(&mut waiter, 0, &[COM_QUIT]).ok();
        reply
    });

    // Give waiter a moment to block on row 1, then KILL alice's connection from admin!
    thread::sleep(Duration::from_millis(60));
    assert!(matches!(
        wire_query(&mut admin, &format!("KILL CONNECTION {alice_id}")),
        WireReply::Ok
    ));

    // Waiter MUST unblock immediately and receive row 1!
    let waiter_reply = waiter_handle.join().expect("waiter panicked");
    let WireReply::Rows(_, wrows) = waiter_reply else {
        panic!("expected waiter to unblock with row 1");
    };
    assert_eq!(wrows, vec![vec![Some("1".into()), Some("10".into())]]);
    drop(alice);

    // 4. COM_RESET_CONNECTION clears @user_vars and resets cte_max_recursion_depth!
    assert!(matches!(
        wire_query(&mut admin, "SET @keep_me = 42"),
        WireReply::Ok
    ));
    assert!(matches!(
        wire_query(&mut admin, "SET SESSION cte_max_recursion_depth = 7"),
        WireReply::Ok
    ));
    write_packet(&mut admin, 0, &[COM_RESET_CONNECTION]).expect("send reset");
    let (_, reset_ok) = read_pkt(&mut admin);
    assert_eq!(reset_ok[0], 0x00, "COM_RESET_CONNECTION failed");
    let WireReply::Rows(_, after_reset) =
        wire_query(&mut admin, "SELECT @keep_me, @@cte_max_recursion_depth")
    else {
        panic!("expected rows after reset");
    };
    assert_eq!(after_reset, vec![vec![None, Some("1000".into())]]);

    // 5. Binary prepared statements: WITH RECURSIVE, REGEXP + FOR UPDATE SKIP LOCKED, Multi-UPDATE!
    // 5a. Prepared WITH RECURSIVE
    let (rec_stmt, rec_cols, rec_params) = wire_prepare(
        &mut admin,
        "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?) \
         SELECT SUM(n) FROM seq",
    );
    assert_eq!(rec_cols, 1);
    assert_eq!(rec_params, 1);
    let mut exec_rec = Vec::new();
    exec_rec.push(COM_STMT_EXECUTE);
    exec_rec.extend_from_slice(&rec_stmt.to_le_bytes());
    exec_rec.push(0x00);
    exec_rec.extend_from_slice(&1u32.to_le_bytes());
    exec_rec.push(0x00);
    exec_rec.push(0x01);
    exec_rec.push(MYSQL_TYPE_LONGLONG);
    exec_rec.push(0x00);
    exec_rec.extend_from_slice(&5i64.to_le_bytes());
    write_packet(&mut admin, 0, &exec_rec).expect("exec prepared recursive");
    let (_, cnt_pkt) = read_pkt(&mut admin);
    assert_eq!(cnt_pkt[0], 1);
    let _ = read_pkt(&mut admin); // col def
    let (_, bin_row) = read_pkt(&mut admin);
    assert_eq!(bin_row[0], 0x00);
    // 0x00 + 1-byte null bitmap + i64 LE
    let sum_val = i64::from_le_bytes(bin_row[2..10].try_into().unwrap());
    assert_eq!(sum_val, 15);
    let (_, eof_pkt) = read_pkt(&mut admin);
    assert_eq!(eof_pkt[0], 0xFE);

    // 5b. Prepared REGEXP + FOR UPDATE SKIP LOCKED
    let (rx_stmt, rx_cols, rx_params) = wire_prepare(
        &mut admin,
        "SELECT id FROM q WHERE label REGEXP ? ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
    );
    assert_eq!(rx_cols, 1);
    assert_eq!(rx_params, 1);
    let mut exec_rx = Vec::new();
    exec_rx.push(COM_STMT_EXECUTE);
    exec_rx.extend_from_slice(&rx_stmt.to_le_bytes());
    exec_rx.push(0x00);
    exec_rx.extend_from_slice(&1u32.to_le_bytes());
    exec_rx.push(0x00);
    exec_rx.push(0x01);
    exec_rx.push(MYSQL_TYPE_VAR_STRING);
    exec_rx.push(0x00);
    write_lenenc_str(&mut exec_rx, b"^beta_");
    write_packet(&mut admin, 0, &exec_rx).expect("exec prepared regexp lock");
    let (_, rx_cnt) = read_pkt(&mut admin);
    assert_eq!(rx_cnt[0], 1);
    let _ = read_pkt(&mut admin);
    let (_, rx_row) = read_pkt(&mut admin);
    assert_eq!(rx_row[0], 0x00);
    let matched_id = i32::from_le_bytes(rx_row[2..6].try_into().unwrap());
    assert_eq!(matched_id, 2);
    let (_, rx_eof) = read_pkt(&mut admin);
    assert_eq!(rx_eof[0], 0xFE);

    // 5c. Prepared multi-table UPDATE ... JOIN
    let (mu_stmt, mu_cols, mu_params) = wire_prepare(
        &mut admin,
        "UPDATE q JOIN q_delta d ON q.id = d.id SET q.v = q.v + d.d + ? WHERE q.id = ?",
    );
    assert_eq!(mu_cols, 0);
    assert_eq!(mu_params, 2);
    let mut exec_mu = Vec::new();
    exec_mu.push(COM_STMT_EXECUTE);
    exec_mu.extend_from_slice(&mu_stmt.to_le_bytes());
    exec_mu.push(0x00);
    exec_mu.extend_from_slice(&1u32.to_le_bytes());
    exec_mu.push(0x00); // null bitmap (2 params -> 1 byte)
    exec_mu.push(0x01);
    exec_mu.push(MYSQL_TYPE_LONGLONG);
    exec_mu.push(0x00);
    exec_mu.push(MYSQL_TYPE_LONGLONG);
    exec_mu.push(0x00);
    exec_mu.extend_from_slice(&100i64.to_le_bytes());
    exec_mu.extend_from_slice(&1i64.to_le_bytes());
    write_packet(&mut admin, 0, &exec_mu).expect("exec prepared multi-update");
    let (_, mu_ok) = read_pkt(&mut admin);
    assert_eq!(mu_ok[0], 0x00);

    let WireReply::Rows(_, vrows) = wire_query(&mut admin, "SELECT v FROM q WHERE id = 1") else {
        panic!("expected updated v");
    };
    assert_eq!(vrows, vec![vec![Some("115".into())]]);

    // Close prepared statements & disconnect cleanly
    for sid in [rec_stmt, rx_stmt, mu_stmt] {
        let mut close = Vec::with_capacity(5);
        close.push(COM_STMT_CLOSE);
        close.extend_from_slice(&sid.to_le_bytes());
        write_packet(&mut admin, 0, &close).ok();
    }
    write_packet(&mut admin, 0, &[COM_QUIT]).ok();
    let _ = admin.flush();
    drop(admin);
    srv.shutdown();
    assert_eq!(shared.lock_mgr().metrics().active_locks, 0);
}
