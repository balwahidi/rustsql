#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::auth::AccountStore;
use rustsql::binary_proto::{
    COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, MYSQL_TYPE_BLOB, MYSQL_TYPE_LONG,
    MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING,
};
use rustsql::json::{JsonKey, JsonValue, parse_json};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, FIELD_FLAG_NOT_NULL, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::{
    Catalog, ErrorCategory, LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig,
    SharedCatalog, Value,
};

const MAX_WIRE_PKT: usize = 16 * 1024 * 1024;
const TRADITIONAL_EXPLAIN_COLS: [&str; 12] = [
    "id",
    "select_type",
    "table",
    "partitions",
    "type",
    "possible_keys",
    "key",
    "key_len",
    "ref",
    "rows",
    "filtered",
    "Extra",
];

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_p_{tag}_{}_{seq}",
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

fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
    // 1. Owned InMemory
    let mut s_mem = Session::new();
    f(&mut s_mem, "owned_in_memory");

    // 2. Owned Persistent (+ verify_integrity after flush & reopen)
    let dir_pers = TempDirGuard::new(&format!("{tag}_owned_pers"));
    {
        let mut s_pers = Session::open(dir_pers.path()).expect("open persistent session");
        f(&mut s_pers, "owned_persistent");
        s_pers.flush().expect("flush persistent session");
    }
    Catalog::open(dir_pers.path())
        .expect("reopen persistent catalog")
        .verify_integrity()
        .expect("persistent catalog integrity");

    // 3. SharedCatalog Persistent (+ verify_integrity)
    let dir_shared_pers = TempDirGuard::new(&format!("{tag}_shared_pers"));
    {
        let sc = SharedCatalog::open(dir_shared_pers.path()).expect("open shared persistent");
        let mut s_shared_pers = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        f(&mut s_shared_pers, "shared_persistent");
        sc.lock()
            .verify_integrity()
            .expect("shared persistent integrity");
    }

    // 4. SharedCatalog InMemory
    {
        let sc = SharedCatalog::new();
        let mut s_shared_mem = Session::with_shared_catalog(SessionConfig::default(), sc);
        f(&mut s_shared_mem, "shared_in_memory");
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

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    query_cols_and_rows(session, sql).1
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for `{sql}`, got {rows:?}");
    assert_eq!(
        rows[0].len(),
        1,
        "expected 1 col for `{sql}`, got {:?}",
        rows[0]
    );
    rows[0][0].clone()
}

fn query_single_explain_text(session: &mut Session, sql: &str) -> String {
    let (cols, rows) = query_cols_and_rows(session, sql);
    assert_eq!(cols, ["EXPLAIN"], "wrong EXPLAIN header for `{sql}`");
    assert_eq!(rows.len(), 1, "expected 1 EXPLAIN row for `{sql}`");
    assert_eq!(rows[0].len(), 1, "expected 1 EXPLAIN cell for `{sql}`");
    match &rows[0][0] {
        Value::Text(s) => s.clone(),
        other => panic!("expected Text EXPLAIN cell for `{sql}`, got {other:?}"),
    }
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16) {
    let err = match session.execute_one(sql) {
        Ok(out) => panic!("expected error {expected_errno} for `{sql}`, got {out:?}"),
        Err(err) => err,
    };
    assert_eq!(
        err.errno, expected_errno,
        "wrong errno for `{sql}`: got {} ({})",
        err.errno, err.message
    );
}

fn assert_hash_join_oracle_eq(session: &mut Session, sql: &str, backend: &str) -> Vec<Vec<Value>> {
    session.config_mut().force_full_scan = false;
    let mut opt_rows = query_rows(session, sql);
    session.config_mut().force_full_scan = true;
    let mut scan_rows = query_rows(session, sql);
    session.config_mut().force_full_scan = false;

    opt_rows.sort();
    scan_rows.sort();
    assert_eq!(
        opt_rows, scan_rows,
        "[{backend}] hash-join oracle mismatch for `{sql}`"
    );
    opt_rows
}

fn assert_hash_join_oracle_err(session: &mut Session, sql: &str, backend: &str) {
    session.config_mut().force_full_scan = false;
    let opt_err = match session.execute_one(sql) {
        Ok(out) => panic!("[{backend}] expected error (opt) for `{sql}`, got {out:?}"),
        Err(err) => err,
    };
    session.config_mut().force_full_scan = true;
    let scan_err = match session.execute_one(sql) {
        Ok(out) => panic!("[{backend}] expected error (full_scan) for `{sql}`, got {out:?}"),
        Err(err) => err,
    };
    session.config_mut().force_full_scan = false;

    assert_eq!(
        opt_err.errno, scan_err.errno,
        "[{backend}] error parity mismatch for `{sql}`: opt={opt_err:?} vs scan={scan_err:?}"
    );
    assert_eq!(
        opt_err.category, scan_err.category,
        "[{backend}] error category mismatch for `{sql}`: opt={opt_err:?} vs scan={scan_err:?}"
    );
}

fn assert_explain_uses_hash_join(session: &mut Session, select_sql: &str, backend: &str) {
    session.config_mut().force_full_scan = false;
    let exp_sql = format!("EXPLAIN {select_sql}");
    let (cols, rows) = query_cols_and_rows(session, &exp_sql);
    assert_eq!(cols.len(), 12, "[{backend}] expected 12 EXPLAIN cols");
    let has_hj = rows.iter().any(|r| {
        r[11]
            .as_str()
            .is_some_and(|extra| extra.contains("Using join buffer (hash join)"))
    });
    assert!(
        has_hj,
        "[{backend}] expected hash join in EXPLAIN for `{select_sql}`, got {rows:?}"
    );
}

fn find_line_containing<'a>(tree: &'a str, needle: &str, ctx: &str) -> &'a str {
    tree.lines()
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("{ctx}: missing line containing `{needle}` in:\n{tree}"))
}

fn json_obj_get<'a>(val: &'a JsonValue, key: &str, ctx: &str) -> &'a JsonValue {
    match val {
        JsonValue::Object(map) => map
            .get(&JsonKey(key.to_owned()))
            .unwrap_or_else(|| panic!("{ctx}: missing JSON key `{key}` in {val:?}")),
        other => panic!("{ctx}: expected JSON object for `{key}`, got {other:?}"),
    }
}

// ============================================================================
// 1. Hash Join Differential Oracle Across All Join Kinds, Sources, Types & Aggs
// ============================================================================

#[test]
fn hash_join_differential_oracle_all_types_and_join_kinds() {
    run_on_all_backends("hj_oracle", |s, backend| {
        // Core unindexed join tables with NULL keys, duplicate keys (many-to-many),
        // non-matching keys, composite keys, and filterable status/score columns.
        exec_ok(
            s,
            "CREATE TABLE a (\
                id INT PRIMARY KEY, \
                k INT, \
                k2 VARCHAR(16), \
                score INT, \
                tag VARCHAR(16)\
            )",
        );
        exec_ok(
            s,
            "CREATE TABLE b (\
                id INT PRIMARY KEY, \
                k INT, \
                k2 VARCHAR(16), \
                val INT, \
                status VARCHAR(16)\
            )",
        );
        exec_ok(
            s,
            "CREATE TABLE c (\
                id INT PRIMARY KEY, \
                k INT, \
                note VARCHAR(16)\
            )",
        );
        exec_ok(s, "CREATE TABLE empty_l (id INT PRIMARY KEY, k INT)");
        exec_ok(s, "CREATE TABLE empty_r (id INT PRIMARY KEY, k INT)");

        exec_ok(
            s,
            "INSERT INTO a VALUES \
                (1, 1, 'x', 50, 'a1'), \
                (2, 2, 'x', 10, 'a2'), \
                (3, 2, 'x', 30, 'a3'), \
                (4, 2, 'y', 40, 'a4'), \
                (5, 3, 'z', 25, 'a5'), \
                (6, NULL, 'x', 99, 'a6'), \
                (7, NULL, NULL, NULL, 'a7'), \
                (8, 4, 'w', 15, 'a8')",
        );
        exec_ok(
            s,
            "INSERT INTO b VALUES \
                (10, 1, 'x', 20, 'active'), \
                (11, 2, 'x', 5,  'active'), \
                (12, 2, 'x', 25, 'inactive'), \
                (13, 2, 'x', 35, 'active'), \
                (14, 2, 'y', 15, 'active'), \
                (15, 5, 'q', 10, 'active'), \
                (16, NULL, 'x', 1, 'active'), \
                (17, NULL, NULL, NULL, 'inactive')",
        );
        exec_ok(
            s,
            "INSERT INTO c VALUES \
                (100, 1, 'c1'), \
                (101, 2, 'c2a'), \
                (102, 2, 'c2b'), \
                (103, 5, 'c5'), \
                (104, 9, 'c9'), \
                (105, NULL, 'cnull')",
        );

        // Verify unindexed equi-joins actually plan as HashJoin.
        assert_explain_uses_hash_join(s, "SELECT a.id, b.id FROM a JOIN b ON a.k = b.k", backend);
        assert_explain_uses_hash_join(
            s,
            "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k = b.k",
            backend,
        );
        assert_explain_uses_hash_join(
            s,
            "SELECT a.id, b.id FROM a RIGHT JOIN b ON a.k = b.k",
            backend,
        );

        // Join kinds: INNER, LEFT, LEFT ANTI-JOIN, RIGHT, CROSS, comma WHERE,
        // 3-way joins, comma-then-LEFT, comma-then-RIGHT.
        let join_queries = [
            "SELECT a.id, b.id, a.k, b.k FROM a INNER JOIN b ON a.k = b.k",
            "SELECT a.id, b.id, a.k, b.k FROM a LEFT JOIN b ON a.k = b.k",
            "SELECT a.id, a.k FROM a LEFT JOIN b ON a.k = b.k WHERE b.id IS NULL",
            "SELECT a.id, b.id, a.k, b.k FROM a RIGHT JOIN b ON a.k = b.k",
            "SELECT a.id, c.id FROM a CROSS JOIN c",
            "SELECT a.id, b.id FROM a, b WHERE a.k = b.k",
            "SELECT a.id, b.id, c.id FROM a JOIN b ON a.k = b.k JOIN c ON b.k = c.k",
            "SELECT a.id, b.id, c.id FROM a LEFT JOIN b ON a.k = b.k LEFT JOIN c ON b.k = c.k",
            "SELECT a.id, b.id, c.id FROM a, b LEFT JOIN c ON b.k = c.k",
            "SELECT a.id, b.id, c.id FROM a, b RIGHT JOIN c ON b.k = c.k",
            // Composite equi-join keys
            "SELECT a.id, b.id FROM a INNER JOIN b ON a.k = b.k AND a.k2 = b.k2",
            "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k = b.k AND a.k2 = b.k2",
            "SELECT a.id, b.id FROM a RIGHT JOIN b ON a.k = b.k AND a.k2 = b.k2",
            // Residual non-equi ON predicates
            "SELECT a.id, b.id FROM a INNER JOIN b ON a.k = b.k AND a.score > b.val",
            "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k = b.k AND a.score > b.val",
            "SELECT a.id, b.id FROM a RIGHT JOIN b ON a.k = b.k AND a.score > b.val",
            "SELECT a.id FROM a LEFT JOIN b ON a.k = b.k AND a.score > b.val WHERE b.id IS NULL",
            // Selective inner-table WHERE pushdown
            "SELECT a.id, b.id, b.status FROM a INNER JOIN b ON a.k = b.k WHERE b.status = 'active'",
            "SELECT a.id, b.id, b.status FROM a, b WHERE a.k = b.k AND b.status = 'active'",
            // Expression outer keys
            "SELECT a.id, b.id FROM a INNER JOIN b ON a.k + 1 = b.k",
            "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k + 1 = b.k",
            "SELECT a.id, b.id FROM a RIGHT JOIN b ON a.k + 1 = b.k",
            // Empty left / empty right tables
            "SELECT l.id, b.id FROM empty_l l INNER JOIN b ON l.k = b.k",
            "SELECT l.id, b.id FROM empty_l l LEFT JOIN b ON l.k = b.k",
            "SELECT l.id, b.id FROM empty_l l RIGHT JOIN b ON l.k = b.k",
            "SELECT a.id, r.id FROM a INNER JOIN empty_r r ON a.k = r.k",
            "SELECT a.id, r.id FROM a LEFT JOIN empty_r r ON a.k = r.k",
            "SELECT a.id FROM a LEFT JOIN empty_r r ON a.k = r.k WHERE r.id IS NULL",
            "SELECT a.id, r.id FROM a RIGHT JOIN empty_r r ON a.k = r.k",
        ];
        for sql in join_queries {
            assert_hash_join_oracle_eq(s, sql, backend);
        }

        // Verify NULL keys NEVER matched in INNER JOIN, and duplicates produced exact Cartesian bucket.
        let inner_rows = assert_hash_join_oracle_eq(
            s,
            "SELECT a.id, b.id FROM a INNER JOIN b ON a.k = b.k",
            backend,
        );
        // k=1: 1x1=1; k=2: 3x4=12 -> total 13 rows (NULL rows 6,7,16,17 never match!).
        assert_eq!(
            inner_rows.len(),
            13,
            "[{backend}] expected 13 inner matches"
        );
        assert!(
            !inner_rows
                .iter()
                .any(|r| matches!(r[0], Value::Int(6 | 7)) || matches!(r[1], Value::Int(16 | 17))),
            "[{backend}] NULL join keys must never match"
        );

        // Derived table, non-recursive CTE, recursive CTE, and View joins.
        exec_ok(s, "CREATE VIEW v_a AS SELECT id, k, score FROM a");
        exec_ok(
            s,
            "CREATE VIEW v_b AS SELECT id, k, val, status FROM b WHERE status = 'active'",
        );
        let source_queries = [
            "SELECT d1.id, d2.id \
             FROM (SELECT id, k, score FROM a WHERE id <= 6) d1 \
             JOIN (SELECT id, k, val FROM b WHERE status = 'active') d2 ON d1.k = d2.k",
            "SELECT d1.id, d2.id \
             FROM (SELECT id, k FROM a) d1 \
             LEFT JOIN (SELECT id, k FROM b) d2 ON d1.k = d2.k",
            "WITH ca AS (SELECT id, k, score FROM a), \
                  cb AS (SELECT id, k, val FROM b WHERE status = 'active') \
             SELECT ca.id, cb.id FROM ca JOIN cb ON ca.k = cb.k",
            "WITH ca AS (SELECT id, k FROM a), \
                  cb AS (SELECT id, k FROM b) \
             SELECT ca.id, cb.id FROM ca RIGHT JOIN cb ON ca.k = cb.k",
            "WITH RECURSIVE seq(n) AS ( \
                SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 6 \
             ) \
             SELECT seq.n, a.id FROM seq LEFT JOIN a ON seq.n = a.k",
            "WITH RECURSIVE seq(n) AS ( \
                SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 6 \
             ) \
             SELECT a.id, seq.n FROM a JOIN seq ON a.k = seq.n",
            "SELECT va.id, vb.id FROM v_a va INNER JOIN v_b vb ON va.k = vb.k",
            "SELECT va.id, vb.id FROM v_a va LEFT JOIN v_b vb ON va.k = vb.k",
            "SELECT va.id, vb.id FROM v_a va RIGHT JOIN v_b vb ON va.k = vb.k",
        ];
        for sql in source_queries {
            assert_hash_join_oracle_eq(s, sql, backend);
        }

        // Edge data types: TinyInt / Int / BigInt cross-width.
        exec_ok(s, "CREATE TABLE ti_t (id INT PRIMARY KEY, k TINYINT)");
        exec_ok(s, "CREATE TABLE in_t (id INT PRIMARY KEY, k INT)");
        exec_ok(s, "CREATE TABLE bi_t (id INT PRIMARY KEY, k BIGINT)");
        exec_ok(
            s,
            "INSERT INTO ti_t VALUES (1, -5), (2, 0), (3, 127), (4, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO in_t VALUES (10, -5), (11, 0), (12, 127), (13, 100000), (14, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO bi_t VALUES (20, -5), (21, 127), (22, 100000), (23, 5000000000), (24, NULL)",
        );
        for sql in [
            "SELECT ti_t.id, in_t.id FROM ti_t JOIN in_t ON ti_t.k = in_t.k",
            "SELECT ti_t.id, bi_t.id FROM ti_t LEFT JOIN bi_t ON ti_t.k = bi_t.k",
            "SELECT in_t.id, bi_t.id FROM in_t RIGHT JOIN bi_t ON in_t.k = bi_t.k",
        ] {
            assert_hash_join_oracle_eq(s, sql, backend);
        }

        // Decimal(10,2) vs Decimal(10,1) vs Int (`1.50` == `1.5`, `1.00` == `1`, `0.00` == `0`).
        exec_ok(
            s,
            "CREATE TABLE dec2_t (id INT PRIMARY KEY, k DECIMAL(10, 2))",
        );
        exec_ok(
            s,
            "CREATE TABLE dec1_t (id INT PRIMARY KEY, k DECIMAL(10, 1))",
        );
        exec_ok(s, "CREATE TABLE int1_t (id INT PRIMARY KEY, k INT)");
        exec_ok(
            s,
            "INSERT INTO dec2_t VALUES (1, 1.50), (2, 1.00), (3, 0.00), (4, -2.50), (5, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO dec1_t VALUES (10, 1.5), (11, 1.0), (12, 0.0), (13, -2.5), (14, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO int1_t VALUES (20, 1), (21, 0), (22, 2), (23, NULL)",
        );
        let d2_d1 = assert_hash_join_oracle_eq(
            s,
            "SELECT dec2_t.id, dec1_t.id FROM dec2_t JOIN dec1_t ON dec2_t.k = dec1_t.k",
            backend,
        );
        assert_eq!(d2_d1.len(), 4, "[{backend}] 1.50/1.00/0.00/-2.50 match");
        let d2_int = assert_hash_join_oracle_eq(
            s,
            "SELECT dec2_t.id, int1_t.id FROM dec2_t JOIN int1_t ON dec2_t.k = int1_t.k",
            backend,
        );
        assert_eq!(d2_int.len(), 2, "[{backend}] 1.00==1 and 0.00==0 match");
        assert_hash_join_oracle_eq(
            s,
            "SELECT dec1_t.id, int1_t.id FROM dec1_t LEFT JOIN int1_t ON dec1_t.k = int1_t.k",
            backend,
        );

        // Double `-0.0` == `+0.0`!
        exec_ok(s, "CREATE TABLE dbl_l (id INT PRIMARY KEY, k DOUBLE)");
        exec_ok(s, "CREATE TABLE dbl_r (id INT PRIMARY KEY, k DOUBLE)");
        exec_ok(
            s,
            "INSERT INTO dbl_l VALUES (1, -0.0), (2, 2.25), (3, -3.5), (4, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO dbl_r VALUES (10, 0.0), (11, 2.25), (12, 9.5), (13, NULL)",
        );
        let dbl_matches = assert_hash_join_oracle_eq(
            s,
            "SELECT dbl_l.id, dbl_r.id FROM dbl_l JOIN dbl_r ON dbl_l.k = dbl_r.k",
            backend,
        );
        assert_eq!(
            dbl_matches,
            vec![
                vec![Value::Int(1), Value::Int(10)],
                vec![Value::Int(2), Value::Int(11)],
            ],
            "[{backend}] -0.0 must match +0.0 in Double hash join"
        );

        // Temporal: Date ('2025-01-01') vs DateTime ('2025-01-01 00:00:00').
        exec_ok(s, "CREATE TABLE dt_date (id INT PRIMARY KEY, k DATE)");
        exec_ok(s, "CREATE TABLE dt_ts (id INT PRIMARY KEY, k DATETIME)");
        exec_ok(
            s,
            "INSERT INTO dt_date VALUES (1, '2025-01-01'), (2, '2025-06-15'), (3, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO dt_ts VALUES \
                (10, '2025-01-01 00:00:00'), \
                (11, '2025-01-01 12:30:00'), \
                (12, '2025-06-15 00:00:00'), \
                (13, NULL)",
        );
        let temporal_matches = assert_hash_join_oracle_eq(
            s,
            "SELECT dt_date.id, dt_ts.id FROM dt_date JOIN dt_ts ON dt_date.k = dt_ts.k",
            backend,
        );
        assert_eq!(
            temporal_matches,
            vec![
                vec![Value::Int(1), Value::Int(10)],
                vec![Value::Int(2), Value::Int(12)],
            ],
            "[{backend}] DATE must match midnight DATETIME only"
        );

        // VARCHAR / TEXT vs VARBINARY / BLOB.
        exec_ok(
            s,
            "CREATE TABLE str_t (id INT PRIMARY KEY, vc VARCHAR(32), txt TEXT)",
        );
        exec_ok(
            s,
            "CREATE TABLE bin_t (id INT PRIMARY KEY, vb VARBINARY(32), bl BLOB)",
        );
        exec_ok(
            s,
            "INSERT INTO str_t VALUES (1, 'hello', 'world'), (2, 'rust', 'sql'), (3, NULL, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO bin_t VALUES \
                (10, 0x68656C6C6F, X'776F726C64'), \
                (11, X'72757374', 0x00FF), \
                (12, NULL, NULL)",
        );
        let vc_vb = assert_hash_join_oracle_eq(
            s,
            "SELECT str_t.id, bin_t.id FROM str_t JOIN bin_t ON str_t.vc = bin_t.vb",
            backend,
        );
        assert_eq!(vc_vb.len(), 2, "[{backend}] VARCHAR == VARBINARY match");
        let txt_bl = assert_hash_join_oracle_eq(
            s,
            "SELECT str_t.id, bin_t.id FROM str_t JOIN bin_t ON str_t.txt = bin_t.bl",
            backend,
        );
        assert_eq!(
            txt_bl,
            vec![vec![Value::Int(1), Value::Int(10)]],
            "[{backend}] TEXT == BLOB match"
        );

        // VARCHAR vs INT: numeric string matches equally on both paths, non-numeric string
        // raises the exact same runtime TypeError on both paths!
        exec_ok(s, "CREATE TABLE vc_num (id INT PRIMARY KEY, k VARCHAR(16))");
        exec_ok(s, "CREATE TABLE vc_bad (id INT PRIMARY KEY, k VARCHAR(16))");
        exec_ok(s, "INSERT INTO vc_num VALUES (1, '1'), (2, '2'), (3, NULL)");
        exec_ok(s, "INSERT INTO vc_bad VALUES (1, 'not_a_number')");
        assert_hash_join_oracle_eq(
            s,
            "SELECT vc_num.id, int1_t.id FROM vc_num JOIN int1_t ON vc_num.k = int1_t.k",
            backend,
        );
        assert_hash_join_oracle_err(
            s,
            "SELECT vc_bad.id, int1_t.id FROM vc_bad JOIN int1_t ON vc_bad.k = int1_t.k",
            backend,
        );

        // Streaming ungrouped aggregates over hash joins: non-empty, all-NULL column, and 0-match!
        exec_ok(
            s,
            "CREATE TABLE agg_l (id INT PRIMARY KEY, k INT, m INT, all_null INT)",
        );
        exec_ok(
            s,
            "CREATE TABLE agg_r (id INT PRIMARY KEY, k INT, n INT, all_null INT)",
        );
        exec_ok(
            s,
            "INSERT INTO agg_l VALUES (1, 10, 5, NULL), (2, 10, 15, NULL), (3, 20, NULL, NULL), (4, 30, 7, NULL)",
        );
        exec_ok(
            s,
            "INSERT INTO agg_r VALUES (10, 10, 2, NULL), (11, 10, 8, NULL), (12, 20, 4, NULL), (13, 99, 100, NULL)",
        );

        for sql in [
            "SELECT COUNT(*), COUNT(agg_l.m), SUM(agg_l.m), AVG(agg_r.n), MIN(agg_l.m), MAX(agg_r.n) \
             FROM agg_l INNER JOIN agg_r ON agg_l.k = agg_r.k",
            "SELECT COUNT(*), COUNT(agg_r.n), SUM(agg_r.n), AVG(agg_r.n), MIN(agg_r.n), MAX(agg_r.n) \
             FROM agg_l LEFT JOIN agg_r ON agg_l.k = agg_r.k",
            "SELECT COUNT(*), COUNT(agg_l.m), SUM(agg_l.m), AVG(agg_l.m), MIN(agg_l.m), MAX(agg_l.m) \
             FROM agg_l LEFT JOIN agg_r ON agg_l.k = agg_r.k WHERE agg_r.id IS NULL",
            "SELECT COUNT(*), COUNT(agg_l.m), SUM(agg_l.m), AVG(agg_r.n), MIN(agg_r.n), MAX(agg_r.n) \
             FROM agg_l RIGHT JOIN agg_r ON agg_l.k = agg_r.k",
        ] {
            assert_hash_join_oracle_eq(s, sql, backend);
        }

        // All-NULL aggregated column over non-empty matches: COUNT(*) > 0, COUNT(col)=0, SUM/AVG/MIN/MAX=NULL.
        let all_null_agg = assert_hash_join_oracle_eq(
            s,
            "SELECT COUNT(*), COUNT(agg_l.all_null), SUM(agg_l.all_null), AVG(agg_r.all_null), MIN(agg_l.all_null), MAX(agg_r.all_null) \
             FROM agg_l INNER JOIN agg_r ON agg_l.k = agg_r.k",
            backend,
        );
        assert_eq!(
            all_null_agg,
            vec![vec![
                Value::BigInt(5),
                Value::BigInt(0),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
            ]],
            "[{backend}] all-NULL column aggregate over hash join"
        );

        // 0-match join result: COUNT(*) = 0, COUNT(col) = 0, SUM/AVG/MIN/MAX = NULL!
        let zero_match_agg = assert_hash_join_oracle_eq(
            s,
            "SELECT COUNT(*), COUNT(agg_l.m), SUM(agg_l.m), AVG(agg_r.n), MIN(agg_l.m), MAX(agg_r.n) \
             FROM agg_l INNER JOIN agg_r ON agg_l.k = agg_r.k WHERE agg_l.k = 999",
            backend,
        );
        assert_eq!(
            zero_match_agg,
            vec![vec![
                Value::BigInt(0),
                Value::BigInt(0),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
            ]],
            "[{backend}] 0-match aggregate over hash join"
        );
    });
}

// ============================================================================
// 2. Top-K ORDER BY ... LIMIT [OFFSET] Differential Oracle (2,000+ rows)
// ============================================================================

#[test]
fn top_k_order_limit_differential_oracle() {
    run_on_all_backends("topk_oracle", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE topk_items (\
                id INT PRIMARY KEY, \
                grp INT, \
                score INT, \
                tag VARCHAR(16)\
            )",
        );
        exec_ok(s, "CREATE TABLE topk_extra (id INT PRIMARY KEY, score INT)");

        // Populate 2,160 deterministic rows (24 batches x 90 rows inside 1 tx -> fast & < 4KB SQL).
        exec_ok(s, "BEGIN");
        for batch in 0..24i32 {
            let mut sql = String::from("INSERT INTO topk_items VALUES ");
            for offset in 0..90i32 {
                let id = batch * 90 + offset + 1;
                if offset > 0 {
                    sql.push(',');
                }
                let grp_sql = if id % 11 == 0 {
                    "NULL".to_owned()
                } else {
                    ((id * 17 + 3) % 19).to_string()
                };
                let score_sql = if id % 7 == 0 {
                    "NULL".to_owned()
                } else {
                    (((id * 73 + 19) % 401) - 200).to_string()
                };
                let tag_sql = if id % 13 == 0 {
                    "NULL".to_owned()
                } else {
                    format!("'t{:02}'", (id * 31) % 23)
                };
                let _ = write!(sql, "({id},{grp_sql},{score_sql},{tag_sql})");
            }
            exec_ok(s, &sql);
        }
        // Populate 360 rows into topk_extra (4 batches x 90 rows) with overlapping & unique values.
        for batch in 0..4i32 {
            let mut sql = String::from("INSERT INTO topk_extra VALUES ");
            for offset in 0..90i32 {
                let id = batch * 90 + offset + 1;
                if offset > 0 {
                    sql.push(',');
                }
                let score_sql = if id % 9 == 0 {
                    "NULL".to_owned()
                } else {
                    (((id * 53 + 7) % 401) - 200).to_string()
                };
                let _ = write!(sql, "({},{score_sql})", id + 1800);
            }
            exec_ok(s, &sql);
        }
        exec_ok(s, "COMMIT");

        // Confirm Top-K sort is actually planned for small LIMIT on 2,160 rows.
        let topk_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT id, score FROM topk_items ORDER BY score DESC, id ASC LIMIT 25",
        );
        assert!(
            topk_tree.contains("-> Top-K sort (limit=25)"),
            "[{backend}] expected Top-K sort in plan:\n{topk_tree}"
        );

        let check_slices = |session: &mut Session, base_sql: &str| {
            let full = query_rows(session, base_sql);
            assert!(
                !full.is_empty(),
                "[{backend}] expected non-empty full result for `{base_sql}`"
            );
            let cases: [(usize, usize); 6] = [
                (0, 0),     // LIMIT 0
                (1, 0),     // LIMIT 1
                (25, 0),    // LIMIT 25
                (50, 0),    // LIMIT 50
                (25, 10),   // LIMIT 25 OFFSET 10
                (15, 5000), // OFFSET > N
            ];
            for (limit, offset) in cases {
                let lim_sql = if offset == 0 {
                    format!("{base_sql} LIMIT {limit}")
                } else {
                    format!("{base_sql} LIMIT {limit} OFFSET {offset}")
                };
                let got = query_rows(session, &lim_sql);
                let expected: Vec<Vec<Value>> =
                    full.iter().skip(offset).take(limit).cloned().collect();
                assert_eq!(
                    got, expected,
                    "[{backend}] Top-K slice mismatch for `{lim_sql}`"
                );
            }
            full
        };

        // 1. ASC (NULL-first) & DESC (NULL-last).
        let asc_full = check_slices(
            s,
            "SELECT id, score FROM topk_items ORDER BY score ASC, id ASC",
        );
        assert_eq!(
            asc_full[0][1],
            Value::Null,
            "[{backend}] ASC must place NULLs first"
        );
        let desc_full = check_slices(
            s,
            "SELECT id, score FROM topk_items ORDER BY score DESC, id ASC",
        );
        assert_ne!(
            desc_full[0][1],
            Value::Null,
            "[{backend}] DESC must place non-NULLs first"
        );
        assert_eq!(
            desc_full.last().expect("non-empty")[1],
            Value::Null,
            "[{backend}] DESC must place NULLs last"
        );
        // Verify trailing NULLs via high OFFSET on DESC as well.
        let tail_got = query_rows(
            s,
            "SELECT id, score FROM topk_items ORDER BY score DESC, id ASC LIMIT 25 OFFSET 2140",
        );
        let tail_exp: Vec<Vec<Value>> = desc_full.iter().skip(2140).take(25).cloned().collect();
        assert_eq!(tail_got, tail_exp, "[{backend}] DESC tail NULL slice");

        // 2. Multi-column mixed DESC/ASC.
        check_slices(
            s,
            "SELECT id, grp, score, tag FROM topk_items ORDER BY grp DESC, score ASC, id DESC",
        );

        // 3. Expression sort keys (`score * -1, id`).
        check_slices(
            s,
            "SELECT id, score FROM topk_items ORDER BY score * -1, id ASC",
        );
        check_slices(
            s,
            "SELECT id, score FROM topk_items ORDER BY COALESCE(score, 0) * -1 DESC, id ASC",
        );

        // 4. DISTINCT + ORDER BY ... LIMIT.
        check_slices(
            s,
            "SELECT DISTINCT grp, score FROM topk_items ORDER BY score DESC, grp ASC",
        );

        // 5. UNION & UNION ALL + ORDER BY ... LIMIT.
        check_slices(
            s,
            "SELECT score, id FROM topk_items UNION SELECT score, id FROM topk_extra ORDER BY score ASC, id DESC",
        );
        check_slices(
            s,
            "SELECT score, id FROM topk_items UNION ALL SELECT score, id FROM topk_extra ORDER BY score DESC, id ASC",
        );
    });
}

// ============================================================================
// 3. EXPLAIN Traditional, TREE, JSON, ANALYZE Parity + @u & Autocommit MVCC
// ============================================================================

#[test]
fn explain_traditional_tree_json_and_analyze_parity() {
    run_on_all_backends("explain_parity", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE ea (\
                id INT PRIMARY KEY, \
                k INT, \
                score INT, \
                payload VARCHAR(32)\
            )",
        );
        exec_ok(
            s,
            "CREATE TABLE eb (\
                id INT PRIMARY KEY, \
                k INT, \
                score INT, \
                payload VARCHAR(32)\
            )",
        );
        exec_ok(s, "CREATE TABLE disj_l (id INT PRIMARY KEY, k INT)");
        exec_ok(s, "CREATE TABLE disj_r (id INT PRIMARY KEY, k INT)");

        // Insert 40 rows into ea and 20 rows into eb so Top-K sort triggers on LIMIT 5.
        exec_ok(s, "BEGIN");
        let mut ins_a = String::from("INSERT INTO ea VALUES ");
        for i in 1..=40i32 {
            if i > 1 {
                ins_a.push(',');
            }
            let k = (i % 15) + 1;
            let score = (i * 29) % 100;
            let _ = write!(ins_a, "({i},{k},{score},'pa{i}')");
        }
        exec_ok(s, &ins_a);

        let mut ins_b = String::from("INSERT INTO eb VALUES ");
        for i in 1..=20i32 {
            if i > 1 {
                ins_b.push(',');
            }
            let k = (i % 10) + 1; // keys 1..=10 (keys 11..=15 in ea have no match -> anti-join!)
            let score = (i * 17) % 100;
            let _ = write!(ins_b, "({i},{k},{score},'pb{i}')");
        }
        exec_ok(s, &ins_b);
        exec_ok(s, "INSERT INTO disj_l VALUES (1, 1), (2, 2), (3, 3)");
        exec_ok(s, "INSERT INTO disj_r VALUES (10, 100), (11, 200)");
        exec_ok(s, "COMMIT");

        // --- A. Traditional EXPLAIN and EXPLAIN FORMAT=TRADITIONAL ---
        for sql in [
            "SELECT ea.id, eb.id FROM ea INNER JOIN eb ON ea.k = eb.k",
            "SELECT ea.id, eb.id FROM ea LEFT JOIN eb ON ea.k = eb.k",
            "SELECT ea.id, eb.id FROM ea RIGHT JOIN eb ON ea.k = eb.k",
            "SELECT ea.id, eb.id FROM ea, eb WHERE ea.k = eb.k",
            "WITH c AS (SELECT id, k FROM eb) SELECT ea.id, c.id FROM ea JOIN c ON ea.k = c.k",
        ] {
            let (cols_def, rows_def) = query_cols_and_rows(s, &format!("EXPLAIN {sql}"));
            let (cols_fmt, rows_fmt) =
                query_cols_and_rows(s, &format!("EXPLAIN FORMAT=TRADITIONAL {sql}"));
            assert_eq!(cols_def, TRADITIONAL_EXPLAIN_COLS, "[{backend}] 10 cols");
            assert_eq!(
                cols_fmt, TRADITIONAL_EXPLAIN_COLS,
                "[{backend}] 10 cols fmt"
            );
            assert_eq!(
                rows_def, rows_fmt,
                "[{backend}] EXPLAIN == EXPLAIN FORMAT=TRADITIONAL for `{sql}`"
            );
            assert!(
                rows_def.iter().any(|r| {
                    r[11]
                        .as_str()
                        .is_some_and(|e| e.contains("Using join buffer (hash join)"))
                }),
                "[{backend}] expected hash join buffer in Traditional EXPLAIN for `{sql}`, got {rows_def:?}"
            );
        }

        // Anti-join Traditional EXPLAIN reports `Not exists; Using join buffer (hash join)`.
        let anti_sql = "SELECT ea.id FROM ea LEFT JOIN eb ON ea.k = eb.k WHERE eb.id IS NULL";
        let (anti_cols, anti_rows) = query_cols_and_rows(s, &format!("EXPLAIN {anti_sql}"));
        assert_eq!(anti_cols, TRADITIONAL_EXPLAIN_COLS);
        assert!(
            anti_rows.iter().any(|r| {
                r[11]
                    .as_str()
                    .is_some_and(|e| e.contains("Not exists; Using join buffer (hash join)"))
            }),
            "[{backend}] expected Not exists + hash join in Traditional EXPLAIN, got {anti_rows:?}"
        );

        // --- B. EXPLAIN FORMAT=TREE and DESCRIBE FORMAT=TREE ---
        let inner_sql = "SELECT ea.id, eb.id FROM ea INNER JOIN eb ON ea.k = eb.k";
        let inner_tree = query_single_explain_text(s, &format!("EXPLAIN FORMAT=TREE {inner_sql}"));
        let inner_desc = query_single_explain_text(s, &format!("DESCRIBE FORMAT=TREE {inner_sql}"));
        assert_eq!(
            inner_tree, inner_desc,
            "[{backend}] EXPLAIN FORMAT=TREE == DESCRIBE FORMAT=TREE"
        );
        assert!(inner_tree.contains("-> Inner hash join"), "{inner_tree}");
        assert!(inner_tree.contains("-> Hash"), "{inner_tree}");
        assert!(inner_tree.contains("-> Table scan on ea"), "{inner_tree}");
        assert!(inner_tree.contains("-> Table scan on eb"), "{inner_tree}");

        let left_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT ea.id, eb.id FROM ea LEFT JOIN eb ON ea.k = eb.k",
        );
        assert!(left_tree.contains("-> Left hash join"), "{left_tree}");
        assert!(left_tree.contains("-> Hash"), "{left_tree}");

        let right_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT ea.id, eb.id FROM ea RIGHT JOIN eb ON ea.k = eb.k",
        );
        assert!(right_tree.contains("-> Right hash join"), "{right_tree}");
        assert!(right_tree.contains("-> Hash"), "{right_tree}");

        let anti_tree = query_single_explain_text(s, &format!("EXPLAIN FORMAT=TREE {anti_sql}"));
        assert!(anti_tree.contains("-> Anti hash join"), "{anti_tree}");
        assert!(anti_tree.contains("-> Hash"), "{anti_tree}");

        let idx_lookup_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT id, payload FROM ea WHERE id = 1",
        );
        assert!(
            idx_lookup_tree.contains("-> Index lookup on ea"),
            "{idx_lookup_tree}"
        );

        let topk_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT id, score FROM ea ORDER BY score DESC, id ASC LIMIT 5",
        );
        assert!(topk_tree.contains("-> Limit"), "{topk_tree}");
        assert!(topk_tree.contains("-> Top-K sort"), "{topk_tree}");

        let sort_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT id, score FROM ea ORDER BY score DESC, id ASC",
        );
        assert!(sort_tree.contains("-> Sort"), "{sort_tree}");
        assert!(!sort_tree.contains("-> Top-K sort"), "{sort_tree}");

        let const_tree = query_single_explain_text(s, "EXPLAIN FORMAT=TREE SELECT 1");
        assert!(
            const_tree.contains("-> Rows fetched before execution"),
            "{const_tree}"
        );

        let union_distinct_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT k FROM ea UNION SELECT k FROM eb",
        );
        assert!(
            union_distinct_tree.contains("-> Union distinct"),
            "{union_distinct_tree}"
        );

        let union_all_tree = query_single_explain_text(
            s,
            "EXPLAIN FORMAT=TREE SELECT k FROM ea UNION ALL SELECT k FROM eb",
        );
        assert!(union_all_tree.contains("-> Union all"), "{union_all_tree}");

        // --- C. EXPLAIN FORMAT=JSON ---
        for (sql, expect_hash_join_buf) in [
            ("SELECT id, payload FROM ea WHERE score > 50", false),
            (inner_sql, true),
            (
                "WITH c AS (SELECT id, k FROM eb) SELECT ea.id, c.id FROM ea JOIN c ON ea.k = c.k",
                true,
            ),
            ("SELECT k FROM ea UNION SELECT k FROM eb", false),
        ] {
            let json_text = query_single_explain_text(s, &format!("EXPLAIN FORMAT=JSON {sql}"));
            let parsed = parse_json(&json_text, None).unwrap_or_else(|e| {
                panic!("[{backend}] invalid JSON for `{sql}`: {e:?}\n{json_text}")
            });
            let qb = json_obj_get(&parsed, "query_block", sql);
            let _ = json_obj_get(qb, "select_id", sql);
            let _ = json_obj_get(qb, "cost_info", sql);
            if expect_hash_join_buf {
                assert!(
                    json_text.contains("\"using_join_buffer\": \"hash join\""),
                    "[{backend}] expected hash join buffer in JSON for `{sql}`:\n{json_text}"
                );
            }
        }

        // --- D. EXPLAIN ANALYZE and EXPLAIN ANALYZE FORMAT=TREE ---
        let expected_inner_cnt = query_rows(s, inner_sql).len();
        let analyze_inner = query_single_explain_text(s, &format!("EXPLAIN ANALYZE {inner_sql}"));
        let analyze_inner_fmt =
            query_single_explain_text(s, &format!("EXPLAIN ANALYZE FORMAT=TREE {inner_sql}"));
        for out in [&analyze_inner, &analyze_inner_fmt] {
            let line = find_line_containing(out, "-> Inner hash join", backend);
            assert!(line.contains("(actual time="), "{out}");
            assert!(
                line.contains(&format!("rows={expected_inner_cnt} loops=1")),
                "[{backend}] expected rows={expected_inner_cnt} loops=1 in:\n{out}"
            );
        }

        let expected_anti_cnt = query_rows(s, anti_sql).len();
        assert!(expected_anti_cnt > 0);
        let analyze_anti = query_single_explain_text(s, &format!("EXPLAIN ANALYZE {anti_sql}"));
        let anti_line = find_line_containing(&analyze_anti, "-> Anti hash join", backend);
        assert!(anti_line.contains("(actual time="), "{analyze_anti}");
        assert!(
            anti_line.contains(&format!("rows={expected_anti_cnt} loops=1")),
            "[{backend}] expected anti rows={expected_anti_cnt} loops=1 in:\n{analyze_anti}"
        );

        let analyze_topk = query_single_explain_text(
            s,
            "EXPLAIN ANALYZE SELECT id, score FROM ea ORDER BY score DESC, id ASC LIMIT 5",
        );
        let lim_line = find_line_containing(&analyze_topk, "-> Limit: 5 row(s)", backend);
        assert!(lim_line.contains("(actual time="), "{analyze_topk}");
        assert!(lim_line.contains("rows=5 loops=1"), "{analyze_topk}");
        let topk_line = find_line_containing(&analyze_topk, "-> Top-K sort", backend);
        assert!(topk_line.contains("(actual time="), "{analyze_topk}");
        assert!(topk_line.contains("rows=5 loops=1"), "{analyze_topk}");

        let analyze_empty = query_single_explain_text(
            s,
            "EXPLAIN ANALYZE SELECT l.id, r.id FROM disj_l l JOIN disj_r r ON l.k = r.k",
        );
        let empty_line = find_line_containing(&analyze_empty, "-> Inner hash join", backend);
        assert!(empty_line.contains("(actual time="), "{analyze_empty}");
        assert!(empty_line.contains("rows=0 loops=1"), "{analyze_empty}");

        let analyze_one = query_single_explain_text(s, "EXPLAIN ANALYZE SELECT 1");
        let one_line =
            find_line_containing(&analyze_one, "-> Rows fetched before execution", backend);
        assert!(one_line.contains("(actual time="), "{analyze_one}");
        assert!(one_line.contains("rows=1 loops=1"), "{analyze_one}");

        let u_distinct_sql = "SELECT k FROM ea UNION SELECT k FROM eb";
        let expected_u_distinct = query_rows(s, u_distinct_sql).len();
        let analyze_union =
            query_single_explain_text(s, &format!("EXPLAIN ANALYZE {u_distinct_sql}"));
        let u_line = find_line_containing(&analyze_union, "-> Union distinct", backend);
        assert!(u_line.contains("(actual time="), "{analyze_union}");
        assert!(
            u_line.contains(&format!("rows={expected_u_distinct} loops=1")),
            "[{backend}] expected union distinct rows={expected_u_distinct} in:\n{analyze_union}"
        );

        let u_all_sql = "SELECT k FROM ea UNION ALL SELECT k FROM eb";
        let expected_u_all = query_rows(s, u_all_sql).len();
        let analyze_uall = query_single_explain_text(s, &format!("EXPLAIN ANALYZE {u_all_sql}"));
        let uall_line = find_line_containing(&analyze_uall, "-> Union all", backend);
        assert!(uall_line.contains("(actual time="), "{analyze_uall}");
        assert!(
            uall_line.contains(&format!("rows={expected_u_all} loops=1")),
            "[{backend}] expected union all rows={expected_u_all} in:\n{analyze_uall}"
        );

        // --- E. Non-analyze EXPLAIN does NOT mutate @u or open an implicit tx under autocommit=0 ---
        exec_ok(s, "SET @u = 10");
        let _ = query_rows(s, "EXPLAIN SELECT (@u := @u + 1) FROM ea");
        let _ = query_single_explain_text(s, "EXPLAIN FORMAT=TREE SELECT (@u := @u + 1) FROM ea");
        let _ = query_single_explain_text(s, "EXPLAIN FORMAT=JSON SELECT (@u := @u + 1) FROM ea");
        assert_eq!(
            query_scalar(s, "SELECT @u").as_i64(),
            Some(10),
            "[{backend}] non-analyze EXPLAIN must not mutate @u"
        );
        // EXPLAIN ANALYZE actually executes the query and updates @u!
        let _ = query_single_explain_text(s, "EXPLAIN ANALYZE SELECT (@u := @u + 1) FROM ea");
        assert_eq!(
            query_scalar(s, "SELECT @u").as_i64(),
            Some(50),
            "[{backend}] EXPLAIN ANALYZE must execute query and update @u"
        );

        exec_ok(s, "SET autocommit = 0");
        assert!(!s.in_transaction(), "[{backend}] no tx before EXPLAIN");
        let _ = query_rows(s, "EXPLAIN SELECT * FROM ea");
        let _ = query_single_explain_text(s, "EXPLAIN FORMAT=TREE SELECT * FROM ea");
        let _ = query_single_explain_text(s, "EXPLAIN FORMAT=JSON SELECT * FROM ea");
        assert!(
            !s.in_transaction(),
            "[{backend}] non-analyze EXPLAIN must not open implicit tx under autocommit=0"
        );
        exec_ok(s, "SET autocommit = 1");
    });

    // Dedicated MVCC snapshot test on SharedCatalog (both InMemory and Persistent):
    // Under autocommit=0, EXPLAIN does NOT open a tx, whereas EXPLAIN ANALYZE opens an implicit
    // tx and pins a consistent REPEATABLE READ MVCC ReadView snapshot!
    let verify_mvcc_snapshot = |sc: SharedCatalog, label: &str| {
        let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        let mut s2 = Session::with_shared_catalog(SessionConfig::default(), sc);
        exec_ok(
            &mut s1,
            "CREATE TABLE snap_t (id INT PRIMARY KEY, v VARCHAR(16))",
        );
        exec_ok(&mut s1, "INSERT INTO snap_t VALUES (1, 'init')");

        exec_ok(&mut s1, "SET autocommit = 0");
        let _ = query_rows(&mut s1, "EXPLAIN SELECT * FROM snap_t");
        let _ = query_single_explain_text(&mut s1, "EXPLAIN FORMAT=TREE SELECT * FROM snap_t");
        let _ = query_single_explain_text(&mut s1, "EXPLAIN FORMAT=JSON SELECT * FROM snap_t");
        assert!(
            !s1.in_transaction(),
            "[{label}] non-analyze EXPLAIN must not start implicit tx"
        );

        // Concurrent writer commits row 2 before s1 acquires a snapshot.
        exec_ok(&mut s2, "INSERT INTO snap_t VALUES (2, 'before_snap')");

        // First EXPLAIN ANALYZE opens implicit tx & pins MVCC snapshot (sees 2 rows).
        let snap_out1 = query_single_explain_text(&mut s1, "EXPLAIN ANALYZE SELECT * FROM snap_t");
        assert!(
            s1.in_transaction(),
            "[{label}] EXPLAIN ANALYZE under autocommit=0 must open implicit tx"
        );
        assert!(
            snap_out1.contains("rows=2 loops=1"),
            "[{label}] expected 2 rows at snapshot start:\n{snap_out1}"
        );

        // Concurrent writer commits row 3 AFTER s1 pinned its REPEATABLE READ snapshot.
        exec_ok(&mut s2, "INSERT INTO snap_t VALUES (3, 'after_snap')");

        // s1 MUST continue to observe its pinned 2-row snapshot in both SELECT and EXPLAIN ANALYZE!
        assert_eq!(
            query_scalar(&mut s1, "SELECT COUNT(*) FROM snap_t").as_i64(),
            Some(2),
            "[{label}] SELECT must honor snapshot pinned by EXPLAIN ANALYZE"
        );
        let snap_out2 = query_single_explain_text(&mut s1, "EXPLAIN ANALYZE SELECT * FROM snap_t");
        assert!(
            snap_out2.contains("rows=2 loops=1"),
            "[{label}] repeated EXPLAIN ANALYZE must stay on same MVCC snapshot:\n{snap_out2}"
        );

        exec_ok(&mut s1, "COMMIT");
        assert!(!s1.in_transaction());
        let snap_out3 = query_single_explain_text(&mut s1, "EXPLAIN ANALYZE SELECT * FROM snap_t");
        assert!(
            snap_out3.contains("rows=3 loops=1"),
            "[{label}] after COMMIT, EXPLAIN ANALYZE must see all 3 rows:\n{snap_out3}"
        );
        exec_ok(&mut s1, "COMMIT");
    };

    verify_mvcc_snapshot(SharedCatalog::new(), "mvcc_in_memory");
    let mvcc_dir = TempDirGuard::new("explain_mvcc_pers");
    let sc_pers = SharedCatalog::open(mvcc_dir.path()).expect("open shared pers");
    verify_mvcc_snapshot(sc_pers.clone(), "mvcc_persistent");
    sc_pers.lock().verify_integrity().expect("verify integrity");
}

// ============================================================================
// 4. EXPLAIN Error Codes, Keyword Disambiguation, Security & Cancellation
// ============================================================================

#[test]
fn explain_error_codes_disambiguation_and_security_isolation() {
    // --- A. Error codes, backtick/bare disambiguation, and locking-read rejection ---
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(16))");
    exec_ok(&mut s, "INSERT INTO t VALUES (1, 'one')");
    exec_ok(
        &mut s,
        "CREATE TABLE `analyze` (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE `format` (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(&mut s, "INSERT INTO `analyze` VALUES (1, 'a_row')");
    exec_ok(&mut s, "INSERT INTO `format` VALUES (1, 'f_row')");

    // Unsupported format combinations -> 1235
    assert_err_code(&mut s, "EXPLAIN ANALYZE FORMAT=JSON SELECT 1", 1235);
    assert_err_code(&mut s, "EXPLAIN ANALYZE FORMAT=TRADITIONAL SELECT 1", 1235);
    // Unknown format -> 1791
    assert_err_code(&mut s, "EXPLAIN FORMAT=BOGUS SELECT 1", 1791);
    assert_err_code(&mut s, "EXPLAIN ANALYZE FORMAT=BOGUS SELECT 1", 1791);

    // Table named `analyze` and `format` disambiguation
    assert_err_code(&mut s, "EXPLAIN analyze", 1064);
    let (desc_a_cols, desc_a_rows) = query_cols_and_rows(&mut s, "EXPLAIN `analyze`");
    assert_eq!(desc_a_cols[0], "Field");
    assert_eq!(desc_a_rows.len(), 2);
    assert_eq!(desc_a_rows[0][0], Value::Text("id".to_owned()));
    assert_eq!(desc_a_rows[1][0], Value::Text("v".to_owned()));

    let (desc_f_cols, desc_f_rows) = query_cols_and_rows(&mut s, "EXPLAIN format");
    assert_eq!(desc_f_cols[0], "Field");
    assert_eq!(desc_f_rows.len(), 2);
    assert_eq!(desc_f_rows[0][0], Value::Text("id".to_owned()));

    let analyze_tbl_out =
        query_single_explain_text(&mut s, "EXPLAIN ANALYZE SELECT * FROM `analyze`");
    assert!(
        analyze_tbl_out.contains("(actual time="),
        "{analyze_tbl_out}"
    );
    assert!(
        analyze_tbl_out.contains("rows=1 loops=1"),
        "{analyze_tbl_out}"
    );

    // Locking reads forbidden under EXPLAIN ANALYZE -> 1235
    assert_err_code(&mut s, "EXPLAIN ANALYZE SELECT * FROM t FOR UPDATE", 1235);
    assert_err_code(&mut s, "EXPLAIN ANALYZE SELECT * FROM t FOR SHARE", 1235);

    // --- B. Privileges (1142) & View Privacy Isolation ---
    let sc = SharedCatalog::new();
    let accounts = AccountStore::new_in_memory("root", "rootpw").expect("accounts");
    let mut root = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            ..SessionConfig::default()
        },
        sc.clone(),
    )
    .with_account_store(accounts.clone());

    exec_ok(
        &mut root,
        "CREATE TABLE app.secret_base_tbl (\
            id INT PRIMARY KEY, \
            pub_label VARCHAR(32), \
            secret_salary INT, \
            secret_ssn VARCHAR(32)\
        )",
    );
    exec_ok(
        &mut root,
        "INSERT INTO app.secret_base_tbl VALUES \
            (1, 'alice', 250000, '999-00-1111'), \
            (2, 'bob',   195000, '999-00-2222')",
    );
    exec_ok(
        &mut root,
        "CREATE VIEW app.v_pub AS SELECT id, pub_label FROM app.secret_base_tbl",
    );
    exec_ok(&mut root, "CREATE USER 'nopriv'@'%' IDENTIFIED BY 'npw'");
    exec_ok(
        &mut root,
        "CREATE USER 'view_reader'@'%' IDENTIFIED BY 'vpw'",
    );
    exec_ok(&mut root, "GRANT SELECT ON app.v_pub TO 'view_reader'@'%'");

    // Unauthorized user gets 1142 on all EXPLAIN modes.
    let mut nopriv = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("nopriv".to_owned()),
            current_host: "%".to_owned(),
            ..SessionConfig::default()
        },
        sc.clone(),
    )
    .with_account_store(accounts.clone());
    for denied_sql in [
        "EXPLAIN SELECT * FROM app.secret_base_tbl",
        "EXPLAIN FORMAT=TREE SELECT * FROM app.secret_base_tbl",
        "EXPLAIN FORMAT=JSON SELECT * FROM app.secret_base_tbl",
        "EXPLAIN ANALYZE SELECT * FROM app.secret_base_tbl",
        "EXPLAIN SELECT * FROM app.v_pub",
        "EXPLAIN ANALYZE SELECT * FROM app.v_pub",
    ] {
        assert_err_code(&mut nopriv, denied_sql, 1142);
    }

    // View reader has SELECT on app.v_pub ONLY (NO grant on app.secret_base_tbl).
    let mut reader = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("view_reader".to_owned()),
            current_host: "%".to_owned(),
            ..SessionConfig::default()
        },
        sc,
    )
    .with_account_store(accounts);

    assert_err_code(
        &mut reader,
        "EXPLAIN SELECT * FROM app.secret_base_tbl",
        1142,
    );
    assert_err_code(
        &mut reader,
        "EXPLAIN ANALYZE SELECT * FROM app.secret_base_tbl",
        1142,
    );

    let trad_rows = query_rows(&mut reader, "EXPLAIN SELECT * FROM v_pub");
    let trad_serialized = format!("{trad_rows:?}");
    let tree_out =
        query_single_explain_text(&mut reader, "EXPLAIN FORMAT=TREE SELECT * FROM v_pub");
    let json_out =
        query_single_explain_text(&mut reader, "EXPLAIN FORMAT=JSON SELECT * FROM v_pub");
    let analyze_out = query_single_explain_text(&mut reader, "EXPLAIN ANALYZE SELECT * FROM v_pub");

    // Validate JSON parses cleanly and ANALYZE reports exact row count.
    parse_json(&json_out, None).expect("view EXPLAIN FORMAT=JSON valid");
    assert!(
        analyze_out.contains("rows=2 loops=1"),
        "expected rows=2 loops=1 on view EXPLAIN ANALYZE:\n{analyze_out}"
    );
    assert!(
        tree_out.contains("v_pub") && json_out.contains("v_pub") && analyze_out.contains("v_pub"),
        "expected view name v_pub in EXPLAIN outputs"
    );

    // NONE of the 4 EXPLAIN outputs may leak underlying table or hidden column names/values!
    for (mode, output) in [
        ("TRADITIONAL", trad_serialized.as_str()),
        ("TREE", tree_out.as_str()),
        ("JSON", json_out.as_str()),
        ("ANALYZE", analyze_out.as_str()),
    ] {
        let lower = output.to_ascii_lowercase();
        for forbidden in [
            "secret_base_tbl",
            "secret_salary",
            "secret_ssn",
            "999-00-1111",
            "250000",
        ] {
            assert!(
                !lower.contains(forbidden),
                "EXPLAIN {mode} leaked `{forbidden}` through view privacy boundary:\n{output}"
            );
        }
    }

    // --- C. Cooperative cancellation flag & max_execution_time_ms timeout ---
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let mut cs = Session::new().with_cancel_flag(Arc::clone(&cancel_flag));
    exec_ok(&mut cs, "CREATE TABLE cx_l (id INT PRIMARY KEY, k INT)");
    exec_ok(&mut cs, "CREATE TABLE cx_r (id INT PRIMARY KEY, k INT)");
    // 4,000 rows each with k=1 -> 16,000,000 matched pairs in O(1) memory with residual ON check.
    exec_ok(
        &mut cs,
        "INSERT INTO cx_l \
         WITH RECURSIVE a(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM a WHERE n < 80), \
                        b(m) AS (SELECT 1 UNION ALL SELECT m + 1 FROM b WHERE m < 50) \
         SELECT (a.n - 1) * 50 + b.m, 1 FROM a CROSS JOIN b",
    );
    exec_ok(
        &mut cs,
        "INSERT INTO cx_r \
         WITH RECURSIVE a(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM a WHERE n < 80), \
                        b(m) AS (SELECT 1 UNION ALL SELECT m + 1 FROM b WHERE m < 50) \
         SELECT (a.n - 1) * 50 + b.m, 1 FROM a CROSS JOIN b",
    );

    let heavy_hj_sql = "SELECT COUNT(*) FROM cx_l l JOIN cx_r r ON l.k = r.k AND l.id + r.id >= 0";
    assert_explain_uses_hash_join(&mut cs, heavy_hj_sql, "cancel_test");

    // 1. Immediate cancel_flag interruption on hash join & EXPLAIN ANALYZE.
    cancel_flag.store(true, Ordering::Relaxed);
    let err_hj = cs
        .execute_one(heavy_hj_sql)
        .expect_err("expected cancel on hash join");
    assert_eq!(err_hj.errno, 1317);
    assert_eq!(err_hj.category, ErrorCategory::QueryInterrupted);

    let err_ea = cs
        .execute_one(&format!("EXPLAIN ANALYZE {heavy_hj_sql}"))
        .expect_err("expected cancel on EXPLAIN ANALYZE");
    assert_eq!(err_ea.errno, 1317);
    assert_eq!(err_ea.category, ErrorCategory::QueryInterrupted);
    cancel_flag.store(false, Ordering::Relaxed);

    // 2. Mid-flight cooperative cancellation via background thread during hash join probe.
    let flag_bg = Arc::clone(&cancel_flag);
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        flag_bg.store(true, Ordering::Relaxed);
    });
    let t_cancel = Instant::now();
    let mid_err = cs
        .execute_one(heavy_hj_sql)
        .expect_err("expected mid-flight cancellation");
    handle.join().expect("join cancel thread");
    assert_eq!(mid_err.errno, 1317);
    assert!(
        t_cancel.elapsed() < Duration::from_secs(3),
        "cancellation took too long: {:?}",
        t_cancel.elapsed()
    );
    cancel_flag.store(false, Ordering::Relaxed);

    // 3. `max_execution_time_ms` deadline aborts both hash join and EXPLAIN ANALYZE cleanly!
    exec_ok(&mut cs, "SET SESSION max_execution_time = 15");
    let t_to1 = Instant::now();
    assert_err_code(&mut cs, heavy_hj_sql, 1317);
    assert!(
        t_to1.elapsed() < Duration::from_secs(3),
        "hash join timeout took too long: {:?}",
        t_to1.elapsed()
    );

    let t_to2 = Instant::now();
    assert_err_code(&mut cs, &format!("EXPLAIN ANALYZE {heavy_hj_sql}"), 1317);
    assert!(
        t_to2.elapsed() < Duration::from_secs(3),
        "EXPLAIN ANALYZE timeout took too long: {:?}",
        t_to2.elapsed()
    );

    // Resetting max_execution_time = 0 restores normal execution.
    exec_ok(&mut cs, "SET SESSION max_execution_time = 0");
    assert_eq!(query_scalar(&mut cs, "SELECT 1").as_i64(), Some(1));
}

// ============================================================================
// 5. Live TCP Wire Protocol & Binary Prepared Statements (LoopbackServer)
// ============================================================================

type WireColMeta = (String, u8, u16);
type WireResultSet = (Vec<String>, Vec<Vec<Option<String>>>);
type WireMetaResultSet = (Vec<WireColMeta>, Vec<Vec<Option<String>>>);

fn read_wire_pkt(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    read_packet(stream, MAX_WIRE_PKT)
        .expect("wire io")
        .expect("unexpected eof")
}

fn parse_col_def_meta(pkt: &[u8]) -> WireColMeta {
    let mut pos = 0usize;
    let mut name = String::new();
    for field_idx in 0..6 {
        let len = read_lenenc_int(pkt, &mut pos).expect("lenenc str") as usize;
        if field_idx == 4 {
            name = String::from_utf8(pkt[pos..pos + len].to_vec()).expect("utf8 col name");
        }
        pos += len;
    }
    let fixed_len = read_lenenc_int(pkt, &mut pos).expect("fixed len");
    assert_eq!(fixed_len, 0x0C);
    let col_type = pkt[pos + 6];
    let flags = u16::from_le_bytes([pkt[pos + 7], pkt[pos + 8]]);
    (name, col_type, flags)
}

fn parse_col_def_name_and_type(pkt: &[u8]) -> (String, u8) {
    let (name, col_type, _) = parse_col_def_meta(pkt);
    (name, col_type)
}

fn connect_wire_client(port: u16, user: &str, pass: &str, db: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");

    let (_, greeting) = read_wire_pkt(&mut stream);
    let mut pos = 1usize;
    while greeting[pos] != 0 {
        pos += 1;
    }
    pos += 1 + 4; // NUL + conn_id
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
    let auth_resp = compute_caching_sha2_scramble(pass, &scramble);
    let mut hs = Vec::new();
    hs.extend_from_slice(&caps.to_le_bytes());
    hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    hs.push(45); // utf8mb4
    hs.extend_from_slice(&[0u8; 23]);
    hs.extend_from_slice(user.as_bytes());
    hs.push(0);
    write_lenenc_int(&mut hs, auth_resp.len() as u64);
    hs.extend_from_slice(&auth_resp);
    hs.extend_from_slice(db.as_bytes());
    hs.push(0);
    hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    hs.push(0);
    write_packet(&mut stream, 1, &hs).expect("write handshake");

    let (_, pkt) = read_wire_pkt(&mut stream);
    if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
        let (_, ok) = read_wire_pkt(&mut stream);
        assert_eq!(ok[0], 0x00, "auth ok after fast auth");
    } else {
        assert_eq!(pkt[0], 0x00, "auth ok");
    }
    stream
}

fn wire_exec_ok(stream: &mut TcpStream, sql: &str) {
    let mut p = Vec::with_capacity(1 + sql.len());
    p.push(COM_QUERY);
    p.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &p).expect("write COM_QUERY");
    let (_, r) = read_wire_pkt(stream);
    assert_eq!(r[0], 0x00, "expected OK for `{sql}`, got {r:?}");
}

fn wire_text_query(stream: &mut TcpStream, sql: &str) -> WireResultSet {
    let mut p = Vec::with_capacity(1 + sql.len());
    p.push(COM_QUERY);
    p.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &p).expect("write COM_QUERY");

    let (_, cnt_pkt) = read_wire_pkt(stream);
    assert_ne!(
        cnt_pkt[0], 0xFF,
        "unexpected ERR packet for `{sql}`: {cnt_pkt:?}"
    );
    let mut cpos = 0usize;
    let num_cols = read_lenenc_int(&cnt_pkt, &mut cpos).expect("col count") as usize;

    let mut col_names = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let (_, cdef) = read_wire_pkt(stream);
        let (name, _) = parse_col_def_name_and_type(&cdef);
        col_names.push(name);
    }

    let mut rows = Vec::new();
    loop {
        let (_, rp) = read_wire_pkt(stream);
        if rp[0] == 0xFE && rp.len() < 9 {
            break;
        }
        let mut rpos = 0usize;
        let mut row = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            if rp[rpos] == 0xFB {
                rpos += 1;
                row.push(None);
            } else {
                let len = read_lenenc_int(&rp, &mut rpos).expect("text cell len") as usize;
                let s = String::from_utf8(rp[rpos..rpos + len].to_vec()).expect("utf8 cell");
                rpos += len;
                row.push(Some(s));
            }
        }
        rows.push(row);
    }
    (col_names, rows)
}

fn wire_stmt_prepare_with_meta(stream: &mut TcpStream, sql: &str) -> (u32, Vec<WireColMeta>, u16) {
    let mut prep = Vec::with_capacity(1 + sql.len());
    prep.push(COM_STMT_PREPARE);
    prep.extend_from_slice(sql.as_bytes());
    write_packet(stream, 0, &prep).expect("write COM_STMT_PREPARE");

    let (_, pp) = read_wire_pkt(stream);
    assert_eq!(pp[0], 0x00, "COM_STMT_PREPARE failed for `{sql}`: {pp:?}");
    let stmt_id = u32::from_le_bytes(pp[1..5].try_into().expect("stmt_id"));
    let num_cols = u16::from_le_bytes(pp[5..7].try_into().expect("num_cols"));
    let num_params = u16::from_le_bytes(pp[7..9].try_into().expect("num_params"));

    for _ in 0..num_params {
        let _ = read_wire_pkt(stream);
    }
    let mut cols = Vec::with_capacity(usize::from(num_cols));
    for _ in 0..num_cols {
        let (_, cdef) = read_wire_pkt(stream);
        cols.push(parse_col_def_meta(&cdef));
    }
    (stmt_id, cols, num_params)
}

fn wire_stmt_prepare(stream: &mut TcpStream, sql: &str) -> (u32, Vec<String>, u16) {
    let (stmt_id, cols, num_params) = wire_stmt_prepare_with_meta(stream, sql);
    (
        stmt_id,
        cols.into_iter().map(|(name, _, _)| name).collect(),
        num_params,
    )
}

fn wire_stmt_execute_i64_params_with_meta(
    stream: &mut TcpStream,
    stmt_id: u32,
    params: &[i64],
) -> WireMetaResultSet {
    let mut ex = Vec::new();
    ex.push(COM_STMT_EXECUTE);
    ex.extend_from_slice(&stmt_id.to_le_bytes());
    ex.push(0); // flags
    ex.extend_from_slice(&1u32.to_le_bytes()); // iter_count
    if !params.is_empty() {
        let null_bitmap_len = params.len().div_ceil(8);
        ex.resize(ex.len() + null_bitmap_len, 0u8);
        ex.push(1); // new_params_bind_flag = 1
        for _ in params {
            ex.push(MYSQL_TYPE_LONGLONG);
            ex.push(0);
        }
        for &v in params {
            ex.extend_from_slice(&v.to_le_bytes());
        }
    }
    write_packet(stream, 0, &ex).expect("write COM_STMT_EXECUTE");

    let (_, cnt_pkt) = read_wire_pkt(stream);
    assert_ne!(
        cnt_pkt[0], 0xFF,
        "COM_STMT_EXECUTE ERR for stmt {stmt_id}: {cnt_pkt:?}"
    );
    let mut cpos = 0usize;
    let num_cols = read_lenenc_int(&cnt_pkt, &mut cpos).expect("col count") as usize;

    let mut col_meta = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let (_, cdef) = read_wire_pkt(stream);
        col_meta.push(parse_col_def_meta(&cdef));
    }

    let bitmap_len = (num_cols + 2).div_ceil(8);
    let mut rows = Vec::new();
    loop {
        let (_, rp) = read_wire_pkt(stream);
        if rp[0] == 0xFE && rp.len() < 9 {
            break;
        }
        assert_eq!(rp[0], 0x00, "expected binary row header 0x00");
        let bitmap = &rp[1..1 + bitmap_len];
        let mut rpos = 1 + bitmap_len;
        let mut row = Vec::with_capacity(num_cols);
        for (idx, &(_, ctype, _)) in col_meta.iter().enumerate() {
            let bit_pos = idx + 2;
            let is_null = (bitmap[bit_pos / 8] & (1u8 << (bit_pos % 8))) != 0;
            if is_null {
                row.push(None);
                continue;
            }
            let val_str = match ctype {
                MYSQL_TYPE_LONG => {
                    let v = i32::from_le_bytes(rp[rpos..rpos + 4].try_into().expect("i32"));
                    rpos += 4;
                    v.to_string()
                }
                MYSQL_TYPE_LONGLONG => {
                    let v = i64::from_le_bytes(rp[rpos..rpos + 8].try_into().expect("i64"));
                    rpos += 8;
                    v.to_string()
                }
                MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_BLOB => {
                    let len = read_lenenc_int(&rp, &mut rpos).expect("bin str len") as usize;
                    let s = String::from_utf8(rp[rpos..rpos + len].to_vec()).expect("utf8");
                    rpos += len;
                    s
                }
                other => panic!("unexpected binary wire column type 0x{other:02X}"),
            };
            row.push(Some(val_str));
        }
        rows.push(row);
    }
    (col_meta, rows)
}

fn wire_stmt_execute_i64_params(
    stream: &mut TcpStream,
    stmt_id: u32,
    params: &[i64],
) -> WireResultSet {
    let (cols, rows) = wire_stmt_execute_i64_params_with_meta(stream, stmt_id, params);
    (cols.into_iter().map(|(name, _, _)| name).collect(), rows)
}

fn wire_stmt_close(stream: &mut TcpStream, stmt_id: u32) {
    let mut cl = Vec::with_capacity(5);
    cl.push(COM_STMT_CLOSE);
    cl.extend_from_slice(&stmt_id.to_le_bytes());
    write_packet(stream, 0, &cl).expect("write COM_STMT_CLOSE");
}

#[test]
fn block_p_wire_protocol_and_prepared_explain() {
    let dir = TempDirGuard::new("wire_explain");
    let shared = SharedCatalog::open(dir.path()).expect("open shared catalog");
    let mut srv = LoopbackServer::bind_with_catalog(
        ServerConfig::new(0, "puser", "ppassword", "pdb"),
        shared,
    )
    .expect("start loopback server");

    let mut stream = connect_wire_client(srv.port(), "puser", "ppassword", "pdb");

    wire_exec_ok(
        &mut stream,
        "CREATE TABLE hj_a (id INT PRIMARY KEY, k INT, score INT, label VARCHAR(16))",
    );
    wire_exec_ok(
        &mut stream,
        "CREATE TABLE hj_b (id INT PRIMARY KEY, k INT, tag VARCHAR(16))",
    );

    // Populate 25 rows in hj_a and 10 rows in hj_b (unindexed k -> hash join, 25 rows -> Top-K on LIMIT 3).
    let mut ins_a = String::from("INSERT INTO hj_a VALUES ");
    for i in 1..=25i32 {
        if i > 1 {
            ins_a.push(',');
        }
        let k = (i % 8) + 1;
        let score = (i * 19) % 100;
        let _ = write!(ins_a, "({i},{k},{score},'la{i}')");
    }
    wire_exec_ok(&mut stream, &ins_a);

    let mut ins_b = String::from("INSERT INTO hj_b VALUES ");
    for i in 1..=10i32 {
        if i > 1 {
            ins_b.push(',');
        }
        let k = (i % 5) + 1; // keys 1..=5, 2 rows per key
        let _ = write!(ins_b, "({i},{k},'tb{i}')");
    }
    wire_exec_ok(&mut stream, &ins_b);

    // --- 1. Text COM_QUERY: Hash Join, Top-K, and all 4 EXPLAIN variants ---
    let join_sql = "SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k ORDER BY a.id, b.id";
    let (j_cols, j_rows) = wire_text_query(&mut stream, join_sql);
    assert_eq!(j_cols, ["id", "tag"]);
    assert!(!j_rows.is_empty());
    let expected_join_cnt = j_rows.len();

    let (exp_cols, exp_rows) = wire_text_query(
        &mut stream,
        "EXPLAIN SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k",
    );
    assert_eq!(exp_cols, TRADITIONAL_EXPLAIN_COLS);
    assert!(
        exp_rows.iter().any(|r| {
            r[11]
                .as_deref()
                .is_some_and(|e| e.contains("Using join buffer (hash join)"))
        }),
        "expected hash join in text EXPLAIN: {exp_rows:?}"
    );

    let (tree_cols, tree_rows) = wire_text_query(
        &mut stream,
        "EXPLAIN FORMAT=TREE SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k",
    );
    assert_eq!(tree_cols, ["EXPLAIN"]);
    let tree_txt = tree_rows[0][0].as_deref().expect("tree text");
    assert!(tree_txt.contains("-> Inner hash join"), "{tree_txt}");
    assert!(tree_txt.contains("-> Hash"), "{tree_txt}");

    let (json_cols, json_rows) = wire_text_query(
        &mut stream,
        "EXPLAIN FORMAT=JSON SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k",
    );
    assert_eq!(json_cols, ["EXPLAIN"]);
    let json_txt = json_rows[0][0].as_deref().expect("json text");
    let parsed_wire_json = parse_json(json_txt, None).expect("parse wire EXPLAIN JSON");
    let _ = json_obj_get(&parsed_wire_json, "query_block", "wire_json");
    assert!(
        json_txt.contains("\"using_join_buffer\": \"hash join\""),
        "{json_txt}"
    );

    let (an_cols, an_rows) = wire_text_query(
        &mut stream,
        "EXPLAIN ANALYZE SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k",
    );
    assert_eq!(an_cols, ["EXPLAIN"]);
    let an_txt = an_rows[0][0].as_deref().expect("analyze text");
    let hj_line = find_line_containing(an_txt, "-> Inner hash join", "wire_text_analyze");
    assert!(hj_line.contains("(actual time="), "{an_txt}");
    assert!(
        hj_line.contains(&format!("rows={expected_join_cnt} loops=1")),
        "{an_txt}"
    );

    // Text Top-K query & EXPLAIN ANALYZE
    let (tk_cols, tk_rows) = wire_text_query(
        &mut stream,
        "SELECT id, score FROM hj_a ORDER BY score DESC, id ASC LIMIT 3",
    );
    assert_eq!(tk_cols, ["id", "score"]);
    assert_eq!(tk_rows.len(), 3);
    let (_, all_a_sorted) = wire_text_query(
        &mut stream,
        "SELECT id, score FROM hj_a ORDER BY score DESC, id ASC",
    );
    assert_eq!(tk_rows.as_slice(), &all_a_sorted[..3]);

    let (_, tk_an_rows) = wire_text_query(
        &mut stream,
        "EXPLAIN ANALYZE SELECT id, score FROM hj_a ORDER BY score DESC, id ASC LIMIT 3",
    );
    let tk_an_txt = tk_an_rows[0][0].as_deref().expect("topk analyze text");
    assert!(tk_an_txt.contains("-> Top-K sort (limit=3)"), "{tk_an_txt}");
    assert!(tk_an_txt.contains("rows=3 loops=1"), "{tk_an_txt}");

    // --- 2. Binary Prepared COM_STMT_PREPARE / COM_STMT_EXECUTE ---
    // 2a. Prepared Hash Join SELECT
    let (s_hj, hj_pcols, hj_nparams) = wire_stmt_prepare(
        &mut stream,
        "SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= ? ORDER BY a.id, b.id",
    );
    assert_eq!(hj_pcols, ["id", "tag"]);
    assert_eq!(hj_nparams, 1);
    let (hj_ecols, hj_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_hj, &[40]);
    assert_eq!(hj_ecols, ["id", "tag"]);
    let (_, hj_text_filtered) = wire_text_query(
        &mut stream,
        "SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= 40 ORDER BY a.id, b.id",
    );
    assert_eq!(hj_bin_rows, hj_text_filtered);
    let expected_filtered_cnt = hj_bin_rows.len();

    // 2b. Prepared Traditional EXPLAIN -> 10-column metadata!
    let (s_exp, exp_pcols, exp_nparams) = wire_stmt_prepare(
        &mut stream,
        "EXPLAIN SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= ?",
    );
    assert_eq!(exp_pcols, TRADITIONAL_EXPLAIN_COLS);
    assert_eq!(exp_nparams, 1);
    let (exp_ecols, exp_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_exp, &[40]);
    assert_eq!(exp_ecols, TRADITIONAL_EXPLAIN_COLS);
    assert!(
        exp_bin_rows.iter().any(|r| {
            r[11]
                .as_deref()
                .is_some_and(|e| e.contains("Using join buffer (hash join)"))
        }),
        "expected hash join in prepared Traditional EXPLAIN: {exp_bin_rows:?}"
    );

    // 2c. Prepared EXPLAIN FORMAT=TREE -> 1-column `EXPLAIN` metadata!
    let (s_tree, tree_pcols, tree_nparams) = wire_stmt_prepare(
        &mut stream,
        "EXPLAIN FORMAT=TREE SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= ?",
    );
    assert_eq!(tree_pcols, ["EXPLAIN"]);
    assert_eq!(tree_nparams, 1);
    let (tree_ecols, tree_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_tree, &[40]);
    assert_eq!(tree_ecols, ["EXPLAIN"]);
    let bin_tree_txt = tree_bin_rows[0][0].as_deref().expect("bin tree text");
    assert!(
        bin_tree_txt.contains("-> Inner hash join"),
        "{bin_tree_txt}"
    );
    assert!(bin_tree_txt.contains("-> Hash"), "{bin_tree_txt}");

    // 2d. Prepared EXPLAIN FORMAT=JSON -> 1-column `EXPLAIN` metadata!
    let (s_json, json_pcols, json_nparams) = wire_stmt_prepare(
        &mut stream,
        "EXPLAIN FORMAT=JSON SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= ?",
    );
    assert_eq!(json_pcols, ["EXPLAIN"]);
    assert_eq!(json_nparams, 1);
    let (json_ecols, json_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_json, &[40]);
    assert_eq!(json_ecols, ["EXPLAIN"]);
    let bin_json_txt = json_bin_rows[0][0].as_deref().expect("bin json text");
    parse_json(bin_json_txt, None).expect("parse prepared EXPLAIN JSON");
    assert!(
        bin_json_txt.contains("\"using_join_buffer\": \"hash join\""),
        "{bin_json_txt}"
    );

    // 2e. Prepared EXPLAIN ANALYZE -> 1-column `EXPLAIN` metadata + exact filtered row count!
    let (s_an, an_pcols, an_nparams) = wire_stmt_prepare(
        &mut stream,
        "EXPLAIN ANALYZE SELECT a.id, b.tag FROM hj_a a JOIN hj_b b ON a.k = b.k WHERE a.score >= ?",
    );
    assert_eq!(an_pcols, ["EXPLAIN"]);
    assert_eq!(an_nparams, 1);
    let (an_ecols, an_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_an, &[40]);
    assert_eq!(an_ecols, ["EXPLAIN"]);
    let bin_an_txt = an_bin_rows[0][0].as_deref().expect("bin analyze text");
    let bin_hj_line = find_line_containing(bin_an_txt, "-> Inner hash join", "wire_bin_analyze");
    assert!(bin_hj_line.contains("(actual time="), "{bin_an_txt}");
    assert!(
        bin_hj_line.contains(&format!("rows={expected_filtered_cnt} loops=1")),
        "{bin_an_txt}"
    );

    // 2f. Prepared Top-K query
    let (s_tk, tk_pcols, tk_nparams) = wire_stmt_prepare(
        &mut stream,
        "SELECT id, score FROM hj_a WHERE score >= ? ORDER BY score DESC, id ASC LIMIT 3",
    );
    assert_eq!(tk_pcols, ["id", "score"]);
    assert_eq!(tk_nparams, 1);
    let (tk_ecols, tk_bin_rows) = wire_stmt_execute_i64_params(&mut stream, s_tk, &[20]);
    assert_eq!(tk_ecols, ["id", "score"]);
    let (_, tk_text_filtered) = wire_text_query(
        &mut stream,
        "SELECT id, score FROM hj_a WHERE score >= 20 ORDER BY score DESC, id ASC LIMIT 3",
    );
    assert_eq!(tk_bin_rows, tk_text_filtered);

    for sid in [s_hj, s_exp, s_tree, s_json, s_an, s_tk] {
        wire_stmt_close(&mut stream, sid);
    }
    write_packet(&mut stream, 0, &[COM_QUIT]).expect("write COM_QUIT");
    let _ = stream.flush();
    drop(stream);
    srv.shutdown();
}

// ============================================================================
// 6. Pre-PR Audit Regressions (All 8 Findings)
// ============================================================================

#[test]
fn block_p_audit_regressions_all_8_findings() {
    let mut s = Session::new();

    // --- Finding 1: EXPLAIN analyze.tbl / DESCRIBE analyze.tbl disambiguation ---
    exec_ok(&mut s, "CREATE DATABASE analyze");
    exec_ok(
        &mut s,
        "CREATE TABLE analyze.tbl (id INT PRIMARY KEY, v VARCHAR(16))",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE `analyze` (id INT PRIMARY KEY, v VARCHAR(16))",
    );

    let (exp_db_cols, exp_db_rows) = query_cols_and_rows(&mut s, "EXPLAIN analyze.tbl");
    let (desc_db_cols, desc_db_rows) = query_cols_and_rows(&mut s, "DESCRIBE analyze.tbl");
    assert_eq!(exp_db_cols[0], "Field");
    assert_eq!(exp_db_cols, desc_db_cols);
    assert_eq!(exp_db_rows, desc_db_rows);
    assert_eq!(exp_db_rows.len(), 2);
    assert_eq!(exp_db_rows[0][0], Value::Text("id".to_owned()));
    assert_eq!(exp_db_rows[1][0], Value::Text("v".to_owned()));

    // Bare `EXPLAIN analyze` stays 1064, while backtick `` EXPLAIN `analyze` `` succeeds as DESCRIBE.
    assert_err_code(&mut s, "EXPLAIN analyze", 1064);
    let (bt_cols, bt_rows) = query_cols_and_rows(&mut s, "EXPLAIN `analyze`");
    assert_eq!(bt_cols[0], "Field");
    assert_eq!(bt_rows.len(), 2);
    assert_eq!(bt_rows[0][0], Value::Text("id".to_owned()));

    // --- Finding 2: Constant inner filter on indexed column must NOT hijack HashJoin ---
    exec_ok(&mut s, "CREATE TABLE o_const (id INT PRIMARY KEY, cid INT)");
    exec_ok(
        &mut s,
        "CREATE TABLE c_const (id INT, active TINYINT, INDEX idx_active (active))",
    );
    exec_ok(
        &mut s,
        "INSERT INTO o_const VALUES \
            (1, 1), (2, 1), (3, 2), (4, 3), (5, 4), (6, 5), (7, NULL), (8, 99)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO c_const VALUES \
            (1, 1), (1, 0), (2, 1), (2, 1), (3, 0), (4, 1), (5, NULL), (6, 1)",
    );

    let const_cnt_sql =
        "SELECT COUNT(*) FROM o_const o JOIN c_const c ON o.cid = c.id WHERE c.active = 1";
    let (c_exp_cols, c_exp_rows) = query_cols_and_rows(&mut s, &format!("EXPLAIN {const_cnt_sql}"));
    assert_eq!(c_exp_cols, TRADITIONAL_EXPLAIN_COLS);
    let c_row = c_exp_rows
        .iter()
        .find(|r| r[2] == Value::Text("c".to_owned()))
        .unwrap_or_else(|| panic!("missing inner table `c` row in EXPLAIN: {c_exp_rows:?}"));
    assert_eq!(
        c_row[4],
        Value::Text("ALL".to_owned()),
        "constant filter must not hijack join with ref on idx_active: {c_exp_rows:?}"
    );
    assert_eq!(
        c_row[6],
        Value::Null,
        "expected no index key hijacking HashJoin on `c`: {c_exp_rows:?}"
    );
    assert!(
        c_row[11]
            .as_str()
            .is_some_and(|e| e.contains("Using join buffer (hash join)")),
        "expected HashJoin on `c`, got {c_exp_rows:?}"
    );
    let const_cnt = assert_hash_join_oracle_eq(&mut s, const_cnt_sql, "audit_2_const_count");
    assert_eq!(const_cnt, vec![vec![Value::BigInt(5)]]);

    let const_rows_sql =
        "SELECT o.id, c.id FROM o_const o JOIN c_const c ON o.cid = c.id WHERE c.active = 1";
    assert_explain_uses_hash_join(&mut s, const_rows_sql, "audit_2_const_rows");
    assert_hash_join_oracle_eq(&mut s, const_rows_sql, "audit_2_const_rows");

    // --- Finding 3: Derived/CTE heterogeneous CASE column comma/WHERE join vs VARCHAR PK ---
    exec_ok(&mut s, "CREATE TABLE t1_het (id INT)");
    exec_ok(
        &mut s,
        "CREATE TABLE b_het (id VARCHAR(20) PRIMARY KEY, v INT)",
    );
    exec_ok(&mut s, "INSERT INTO t1_het VALUES (1), (2)");
    exec_ok(&mut s, "INSERT INTO b_het VALUES ('1', 10), ('2', 20)");

    let het_non_covering = "SELECT d.k, b.id, b.v \
        FROM (SELECT CASE WHEN id = 1 THEN 1 ELSE '2' END AS k FROM t1_het) AS d, b_het b \
        WHERE d.k = b.id";
    let het_nc_rows = assert_hash_join_oracle_eq(&mut s, het_non_covering, "audit_3_het_nc");
    assert_eq!(
        het_nc_rows.len(),
        2,
        "expected both heterogeneous rows in non-covering join, got {het_nc_rows:?}"
    );
    assert!(
        het_nc_rows
            .iter()
            .any(|r| r[1] == Value::Text("1".to_owned()) && r[2] == Value::Int(10)),
        "missing (1, '1', 10) in {het_nc_rows:?}"
    );
    assert!(
        het_nc_rows
            .iter()
            .any(|r| r[1] == Value::Text("2".to_owned()) && r[2] == Value::Int(20)),
        "missing ('2', '2', 20) in {het_nc_rows:?}"
    );

    let het_covering = "SELECT d.k, b.id \
        FROM (SELECT CASE WHEN id = 1 THEN 1 ELSE '2' END AS k FROM t1_het) AS d, b_het b \
        WHERE d.k = b.id";
    let het_cov_rows = assert_hash_join_oracle_eq(&mut s, het_covering, "audit_3_het_cov");
    assert_eq!(
        het_cov_rows.len(),
        2,
        "expected both heterogeneous rows in covering join, got {het_cov_rows:?}"
    );

    let het_cte = "WITH d AS (SELECT CASE WHEN id = 1 THEN 1 ELSE '2' END AS k FROM t1_het) \
        SELECT d.k, b.id, b.v FROM d, b_het b WHERE d.k = b.id";
    let het_cte_rows = assert_hash_join_oracle_eq(&mut s, het_cte, "audit_3_het_cte");
    assert_eq!(het_cte_rows.len(), 2);

    // --- Finding 4: NaN join equality parity with force_full_scan = true ---
    exec_ok(&mut s, "CREATE TABLE nan_src (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO nan_src VALUES (1), (2)");
    let nan_val = query_scalar(
        &mut s,
        "WITH s AS (SELECT SUM(CAST('1e308' AS DOUBLE)) + SUM(CAST('-1e308' AS DOUBLE)) AS k FROM nan_src) \
         SELECT k FROM s",
    );
    assert!(
        matches!(nan_val, Value::Float(f) if f.is_nan()),
        "expected Float(NaN) from SUM(1e308) + SUM(-1e308), got {nan_val:?}"
    );
    let nan_join_sql = "WITH s AS (SELECT SUM(CAST('1e308' AS DOUBLE)) + SUM(CAST('-1e308' AS DOUBLE)) AS k FROM nan_src) \
         SELECT a.k, b.k FROM s a JOIN s b ON a.k = b.k";
    let nan_rows = assert_hash_join_oracle_eq(&mut s, nan_join_sql, "audit_4_nan_parity");
    assert_eq!(
        nan_rows.len(),
        1,
        "expected 1 matched NaN row under both force_full_scan=false and true"
    );

    // --- Finding 5: EXPLAIN ANALYZE on dynamic HashJoin -> FallbackToNestedLoop ---
    exec_ok(&mut s, "CREATE TABLE t1_fb (id INT)");
    exec_ok(&mut s, "CREATE TABLE t2_fb (k VARCHAR(20))");
    exec_ok(&mut s, "INSERT INTO t1_fb VALUES (1), (2)");
    exec_ok(&mut s, "INSERT INTO t2_fb VALUES ('1'), ('2')");

    // An INT and VARCHAR `USING` column is typed as a string but holds the INT side's values, which
    // the string hash table cannot key. (A mixed `CASE` used to do this; it now returns strings.)
    let fb_sql = "SELECT * FROM t2_fb, \
        (SELECT k FROM (SELECT id AS k FROM t1_fb) x JOIN (SELECT k FROM t2_fb) y USING (k)) AS d \
        WHERE t2_fb.k = d.k";
    let fb_rows = assert_hash_join_oracle_eq(&mut s, fb_sql, "audit_5_fb_rows");
    assert_eq!(fb_rows.len(), 2);

    let fb_analyze = query_single_explain_text(&mut s, &format!("EXPLAIN ANALYZE {fb_sql}"));
    assert!(
        !fb_analyze.contains("-> Filter: (where)"),
        "fallback EXPLAIN ANALYZE must not emit generic `Filter: (where)`:\n{fb_analyze}"
    );
    assert!(
        !fb_analyze.contains("(never executed)"),
        "fallback EXPLAIN ANALYZE must not emit `(never executed)`:\n{fb_analyze}"
    );
    assert!(
        !fb_analyze.contains("Inner hash join"),
        "fallback EXPLAIN ANALYZE must not render stale `Inner hash join`:\n{fb_analyze}"
    );
    assert!(
        fb_analyze.contains("-> Nested loop inner join"),
        "fallback EXPLAIN ANALYZE must render `Nested loop inner join`:\n{fb_analyze}"
    );
    let fb_filter_line = find_line_containing(&fb_analyze, "-> Filter: (", "audit_5_fb_filter");
    assert!(
        fb_filter_line.contains("t2_fb.k") && fb_filter_line.contains("d.k"),
        "fallback EXPLAIN ANALYZE must render actual WHERE condition:\n{fb_analyze}"
    );
    assert!(
        fb_filter_line.contains("rows=2 loops=1"),
        "fallback EXPLAIN ANALYZE filter must report rows=2:\n{fb_analyze}"
    );

    // --- Finding 6: `@var := ...` inside subquery under Top-K / LIMIT 0 ---
    exec_ok(&mut s, "CREATE TABLE t_subvar (id INT)");
    exec_ok(
        &mut s,
        "INSERT INTO t_subvar VALUES (5), (3), (1), (4), (2)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE t_subvar_v (id INT PRIMARY KEY, v INT)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO t_subvar_v VALUES (1, 50), (2, 40), (3, 30), (4, 20), (5, 10)",
    );

    for (sql, expected_len, expected_c) in [
        (
            "SELECT id, (SELECT @c := @c + 1) FROM t_subvar ORDER BY id LIMIT 1",
            1usize,
            1i64,
        ),
        (
            "SELECT id, (SELECT @c := @c + 1) FROM t_subvar ORDER BY id LIMIT 0",
            0usize,
            1i64,
        ),
        (
            "SELECT id, (SELECT @c := @c + 1) FROM t_subvar_v ORDER BY v DESC LIMIT 1",
            1usize,
            1i64,
        ),
        (
            "SELECT id, (SELECT @c := @c + 1) FROM t_subvar_v ORDER BY v DESC LIMIT 0",
            0usize,
            1i64,
        ),
        (
            "SELECT id, (SELECT @c := @c + 1 + t_subvar_v.id * 0) FROM t_subvar_v ORDER BY v DESC LIMIT 1",
            1usize,
            5i64,
        ),
        (
            "SELECT id, (SELECT @c := @c + 1 + t_subvar_v.id * 0) FROM t_subvar_v ORDER BY v DESC LIMIT 0",
            0usize,
            5i64,
        ),
    ] {
        s.config_mut().force_full_scan = false;
        exec_ok(&mut s, "SET @c = 0");
        let opt_rows = query_rows(&mut s, sql);
        let opt_c = query_scalar(&mut s, "SELECT @c");

        s.config_mut().force_full_scan = true;
        exec_ok(&mut s, "SET @c = 0");
        let scan_rows = query_rows(&mut s, sql);
        let scan_c = query_scalar(&mut s, "SELECT @c");
        s.config_mut().force_full_scan = false;

        assert_eq!(opt_rows.len(), expected_len, "row len for `{sql}`");
        assert_eq!(opt_rows, scan_rows, "row parity for `{sql}`");
        assert_eq!(opt_c, scan_c, "@c parity for `{sql}`");
        assert_eq!(
            opt_c.as_i64(),
            Some(expected_c),
            "subquery @c := @c + 1 must match expected count for `{sql}`"
        );
    }

    // --- Finding 7: EXPLAIN ANALYZE GROUP BY ... ORDER BY ... LIMIT row counts ---
    exec_ok(&mut s, "CREATE TABLE t_grp (id INT PRIMARY KEY, cat INT)");
    let mut ins_grp = String::from("INSERT INTO t_grp VALUES ");
    for i in 1..=20i32 {
        if i > 1 {
            ins_grp.push(',');
        }
        let cat = (i % 10) + 1;
        let _ = write!(ins_grp, "({i},{cat})");
    }
    exec_ok(&mut s, &ins_grp);

    let grp_analyze = query_single_explain_text(
        &mut s,
        "EXPLAIN ANALYZE SELECT cat, COUNT(*) FROM t_grp GROUP BY cat ORDER BY cat LIMIT 2",
    );
    let grp_agg_line = find_line_containing(&grp_analyze, "-> Group aggregate", "audit_7_grp_agg");
    assert!(
        grp_agg_line.contains("rows=10 loops=1"),
        "Group aggregate line must report pre-LIMIT rows=10:\n{grp_analyze}"
    );
    let grp_sort_line = find_line_containing(&grp_analyze, "-> Top-K sort", "audit_7_grp_sort");
    assert!(
        grp_sort_line.contains("rows=2 loops=1"),
        "Top-K sort line must report the rows it keeps:\n{grp_analyze}"
    );
    let grp_lim_line = find_line_containing(&grp_analyze, "-> Limit: 2 row(s)", "audit_7_grp_lim");
    assert!(
        grp_lim_line.contains("rows=2 loops=1"),
        "GROUP BY Limit line must report rows=2:\n{grp_analyze}"
    );

    // --- Finding 8: COM_STMT_PREPARE vs COM_STMT_EXECUTE NOT_NULL_FLAG exact match on EXPLAIN ---
    let explain_flag_queries = [
        "EXPLAIN FORMAT=TREE SELECT 1",
        "EXPLAIN FORMAT=JSON SELECT 1",
        "EXPLAIN ANALYZE SELECT 1",
    ];
    for sql in explain_flag_queries {
        let (nparams, cols) = s.prepare_statement(sql).expect("session prepare_statement");
        assert_eq!(nparams, 0, "expected 0 params for `{sql}`");
        assert_eq!(cols.len(), 1, "expected 1 col for `{sql}`");
        assert_eq!(cols[0].name, "EXPLAIN");
        assert!(
            cols[0].not_null,
            "Session::prepare_statement must mark EXPLAIN column not_null=true for `{sql}`"
        );
    }

    let mut srv = LoopbackServer::bind(ServerConfig::new(0, "audit", "auditpw", "auditdb"))
        .expect("bind audit server");
    let mut stream = connect_wire_client(srv.port(), "audit", "auditpw", "auditdb");
    for sql in explain_flag_queries {
        let (sid, prep_meta, nparams) = wire_stmt_prepare_with_meta(&mut stream, sql);
        assert_eq!(nparams, 0, "wire prepare params for `{sql}`");
        assert_eq!(prep_meta.len(), 1, "wire prepare cols for `{sql}`");
        assert_eq!(prep_meta[0].0, "EXPLAIN");
        assert_ne!(
            prep_meta[0].2 & FIELD_FLAG_NOT_NULL,
            0,
            "COM_STMT_PREPARE must set NOT_NULL_FLAG (0x0001) for `{sql}`, got flags=0x{:04X}",
            prep_meta[0].2
        );

        let (exec_meta, rows) = wire_stmt_execute_i64_params_with_meta(&mut stream, sid, &[]);
        assert_eq!(exec_meta.len(), 1, "wire execute cols for `{sql}`");
        assert_eq!(exec_meta[0].0, "EXPLAIN");
        assert_eq!(rows.len(), 1, "wire execute rows for `{sql}`");
        assert_ne!(
            exec_meta[0].2 & FIELD_FLAG_NOT_NULL,
            0,
            "COM_STMT_EXECUTE must set NOT_NULL_FLAG (0x0001) for `{sql}`, got flags=0x{:04X}",
            exec_meta[0].2
        );
        assert_eq!(
            prep_meta[0].2, exec_meta[0].2,
            "COM_STMT_PREPARE vs COM_STMT_EXECUTE flags mismatch for `{sql}`: 0x{:04X} vs 0x{:04X}",
            prep_meta[0].2, exec_meta[0].2
        );
        wire_stmt_close(&mut stream, sid);
    }
    write_packet(&mut stream, 0, &[COM_QUIT]).expect("write COM_QUIT");
    let _ = stream.flush();
    drop(stream);
    srv.shutdown();
}

#[test]
fn block_p_pr11_devin_review_three_regressions() {
    run_on_all_backends("b_p_devin_r1", |s, backend| {
        exec_ok(s, "CREATE TABLE dv_a (id INT PRIMARY KEY, k INT, val INT)");
        exec_ok(s, "CREATE TABLE dv_b (id INT PRIMARY KEY, k INT, val INT)");
        exec_ok(
            s,
            "INSERT INTO dv_a VALUES (1, 10, 100), (2, 20, 200), (3, 30, 300)",
        );
        exec_ok(
            s,
            "INSERT INTO dv_b VALUES (11, 10, 100), (22, 20, 999), (33, 30, 300)",
        );

        // BUG_0001: Inner-table filter reading @target assigned by an earlier WHERE conjunct
        // must NOT be pushed before the assignment.
        let sql_where_var = "SELECT a.id, b.id FROM dv_a a JOIN dv_b b ON a.k = b.k \
                             WHERE (@target := a.val) > 0 AND b.val = @target ORDER BY a.id";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @target = 0");
        let opt_where = query_rows(s, sql_where_var);
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @target = 0");
        let scan_where = query_rows(s, sql_where_var);
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_where, scan_where, "BUG_0001 parity on {backend}");
        assert_eq!(
            opt_where,
            vec![
                vec![Value::Int(1), Value::Int(11)],
                vec![Value::Int(3), Value::Int(33)],
            ],
            "BUG_0001 expected rows on {backend}"
        );

        // Comma join with WHERE equality BEFORE a user-variable assignment must still choose
        // HashJoin (never materialize a Cartesian product) while keeping post-assignment filters
        // in strict left-to-right order!
        let sql_comma_where_var = "SELECT a.id, b.id FROM dv_a a, dv_b b \
                                   WHERE a.k = b.k AND (@target := a.val) > 0 AND b.val = @target ORDER BY a.id";
        let comma_exp = query_rows(s, &format!("EXPLAIN {sql_comma_where_var}"));
        assert!(
            comma_exp.iter().any(|r| matches!(
                r.last(),
                Some(Value::Text(ex)) if ex.contains("Using join buffer (hash join)")
            )),
            "keyed comma join preceding @var assignment must still use HashJoin on {backend}: {comma_exp:?}"
        );
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @target = 0");
        let opt_comma = query_rows(s, sql_comma_where_var);
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @target = 0");
        let scan_comma = query_rows(s, sql_comma_where_var);
        s.config_mut().force_full_scan = false;
        assert_eq!(
            opt_comma, scan_comma,
            "keyed comma join + @var parity on {backend}"
        );
        assert_eq!(
            opt_comma,
            vec![
                vec![Value::Int(1), Value::Int(11)],
                vec![Value::Int(3), Value::Int(33)],
            ],
            "keyed comma join + @var expected rows on {backend}"
        );

        // BUG_0002: Hash probe must NOT run before an ON conjunct that assigns @k.
        let sql_on_var = "SELECT a.id, b.id FROM dv_a a JOIN dv_b b \
                          ON (@k := a.k) > 0 AND b.k = @k ORDER BY a.id";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @k = 0");
        let opt_on = query_rows(s, sql_on_var);
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @k = 0");
        let scan_on = query_rows(s, sql_on_var);
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_on, scan_on, "BUG_0002 parity on {backend}");
        assert_eq!(
            opt_on,
            vec![
                vec![Value::Int(1), Value::Int(11)],
                vec![Value::Int(2), Value::Int(22)],
                vec![Value::Int(3), Value::Int(33)],
            ],
            "BUG_0002 expected rows on {backend}"
        );

        // BUG_0003: Top-K / LIMIT 0 must NOT hide scalar subquery cardinality error (1242)
        // triggered by a discarded low-ranking row (in either SELECT or ORDER BY)!
        exec_ok(s, "CREATE TABLE dv_tk (id INT PRIMARY KEY, score INT)");
        exec_ok(
            s,
            "CREATE TABLE dv_multi (id INT PRIMARY KEY, k INT, v INT)",
        );
        exec_ok(
            s,
            "INSERT INTO dv_tk VALUES (1, 100), (2, 90), (3, 80), (4, 70), (5, 60), (6, 10)",
        );
        // Only row id=6 (lowest score, outside Top-1!) has 2 rows in dv_multi.
        exec_ok(
            s,
            "INSERT INTO dv_multi VALUES (1, 1, 10), (2, 6, 61), (3, 6, 62)",
        );
        for lim_sql in [
            "SELECT id, (SELECT m.v FROM dv_multi m WHERE m.k = dv_tk.id) FROM dv_tk ORDER BY score DESC LIMIT 1",
            "SELECT id, (SELECT m.v FROM dv_multi m WHERE m.k = dv_tk.id) FROM dv_tk ORDER BY score DESC LIMIT 0",
            "SELECT id FROM dv_tk ORDER BY (SELECT m.v FROM dv_multi m WHERE m.k = dv_tk.id) DESC LIMIT 1",
            "SELECT id FROM dv_tk ORDER BY (SELECT m.v FROM dv_multi m WHERE m.k = dv_tk.id) DESC LIMIT 0",
        ] {
            s.config_mut().force_full_scan = false;
            let opt_err = s.execute_one(lim_sql).unwrap_err();
            s.config_mut().force_full_scan = true;
            let scan_err = s.execute_one(lim_sql).unwrap_err();
            s.config_mut().force_full_scan = false;
            assert_eq!(
                opt_err.errno, 1242,
                "BUG_0003 must raise 1242 for `{lim_sql}` on {backend}, got {opt_err}"
            );
            assert_eq!(
                opt_err.errno, scan_err.errno,
                "BUG_0003 error parity for `{lim_sql}` on {backend}"
            );
        }

        // Bounded-memory eager Top-K heap must still engage for computed SELECT expressions
        // under `ORDER BY ... LIMIT 1` while returning exact results!
        let computed_tk_sql = "SELECT id, score * 2 AS doubled, CONCAT('row-', id) AS lbl FROM dv_tk ORDER BY score DESC LIMIT 1";
        let computed_tk_analyze =
            query_single_explain_text(s, &format!("EXPLAIN ANALYZE {computed_tk_sql}"));
        let computed_sort_line = find_line_containing(
            &computed_tk_analyze,
            "-> Top-K sort",
            "computed_topk_eager_heap",
        );
        assert!(
            computed_sort_line.contains("rows=1 loops=1"),
            "computed SELECT under ORDER BY ... LIMIT 1 must use bounded Top-K sort on {backend}:\n{computed_tk_analyze}"
        );
        s.config_mut().force_full_scan = false;
        let opt_comp = query_rows(s, computed_tk_sql);
        s.config_mut().force_full_scan = true;
        let scan_comp = query_rows(s, computed_tk_sql);
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_comp, scan_comp, "computed Top-K parity on {backend}");
        assert_eq!(
            opt_comp,
            vec![vec![
                Value::Int(1),
                Value::BigInt(200),
                Value::Text("row-1".into())
            ]],
            "computed Top-K result on {backend}"
        );

        // Round-3 Devin Review regressions (BUG_0002 / BUG_0003 / BUG_0004):
        // 1. Ordinary WHERE filter must NOT be pushed ahead of an ON user-var assignment.
        let sql_on_assign_where = "SELECT a.id, b.id FROM dv_a a JOIN dv_b b \
                                   ON (@seen := @seen + 1) > 0 AND a.k = b.k \
                                   WHERE a.id = 3 ORDER BY a.id";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @seen = 0");
        let opt_r3_1 = query_rows(s, sql_on_assign_where);
        let opt_seen_1 = query_scalar(s, "SELECT @seen");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @seen = 0");
        let scan_r3_1 = query_rows(s, sql_on_assign_where);
        let scan_seen_1 = query_scalar(s, "SELECT @seen");
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_r3_1, scan_r3_1, "BUG_0002 rows parity on {backend}");
        assert_eq!(
            opt_seen_1, scan_seen_1,
            "BUG_0002 @seen parity on {backend}"
        );
        assert_eq!(
            opt_seen_1.as_i64(),
            Some(9),
            "ON assignment must run on all 3x3 pairs before WHERE a.id = 3 on {backend}"
        );

        // 2. Indexed join + LIMIT must NOT stop early and skip WHERE user-var assignments.
        let sql_idx_lim_var = "SELECT a.id, b.id FROM dv_a a JOIN dv_b b ON a.id * 11 = b.id \
                               WHERE (@lim_cnt := @lim_cnt + 1) > 0 ORDER BY a.id LIMIT 1";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @lim_cnt = 0");
        let opt_r3_2 = query_rows(s, sql_idx_lim_var);
        let opt_lim_cnt = query_scalar(s, "SELECT @lim_cnt");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @lim_cnt = 0");
        let scan_r3_2 = query_rows(s, sql_idx_lim_var);
        let scan_lim_cnt = query_scalar(s, "SELECT @lim_cnt");
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_r3_2, scan_r3_2, "BUG_0003 rows parity on {backend}");
        assert_eq!(
            opt_r3_2,
            vec![vec![Value::Int(1), Value::Int(11)]],
            "BUG_0003 LIMIT 1 row on {backend}"
        );
        assert_eq!(
            opt_lim_cnt, scan_lim_cnt,
            "BUG_0003 @lim_cnt parity on {backend}"
        );
        assert_eq!(
            opt_lim_cnt.as_i64(),
            Some(3),
            "BUG_0003 @lim_cnt must visit all 3 joined rows despite LIMIT 1 on {backend}"
        );

        // 3. Keyed comma join with |left| < |right| and stateful WHERE assignment must still
        // use HashJoin AND preserve outer-then-inner emission order (never build-on-left reorder)!
        exec_ok(s, "CREATE TABLE dv_small (id INT PRIMARY KEY, k INT)");
        exec_ok(s, "CREATE TABLE dv_big (id INT PRIMARY KEY, k INT)");
        exec_ok(s, "INSERT INTO dv_small VALUES (1, 10), (2, 20)");
        exec_ok(
            s,
            "INSERT INTO dv_big VALUES (100, 20), (101, 10), (102, 20), (103, 10)",
        );
        let sql_stateful_order = "SELECT s.id, b.id FROM dv_small s, dv_big b \
                                  WHERE s.k = b.k AND (@ord := @ord * 10 + s.id) > 0 \
                                  AND @ord <= 112 ORDER BY s.id, b.id";
        let ord_exp = query_rows(s, &format!("EXPLAIN {sql_stateful_order}"));
        assert!(
            ord_exp.iter().any(|r| matches!(
                r.last(),
                Some(Value::Text(ex)) if ex.contains("Using join buffer (hash join)")
            )),
            "stateful comma join must still use HashJoin on {backend}: {ord_exp:?}"
        );
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @ord = 0");
        let opt_r3_3 = query_rows(s, sql_stateful_order);
        let opt_ord = query_scalar(s, "SELECT @ord");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @ord = 0");
        let scan_r3_3 = query_rows(s, sql_stateful_order);
        let scan_ord = query_scalar(s, "SELECT @ord");
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_r3_3, scan_r3_3, "BUG_0004 rows parity on {backend}");
        assert_eq!(opt_ord, scan_ord, "BUG_0004 @ord parity on {backend}");

        // Round-4 Devin Review regression: ORDER BY outer PK + assignment alias (and ORDER BY
        // assignment alias alone or inside an expression) must NEVER double-evaluate the SELECT
        // alias expression!
        let sql_pk_alias_rn = "SELECT a.id, (@rn := @rn + 1) AS rn FROM dv_a a \
                               JOIN dv_b b ON a.id * 11 = b.id ORDER BY a.id, rn LIMIT 2";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @rn = 0");
        let opt_rn = query_rows(s, sql_pk_alias_rn);
        let opt_rn_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @rn = 0");
        let scan_rn = query_rows(s, sql_pk_alias_rn);
        let scan_rn_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = false;
        assert_eq!(opt_rn, scan_rn, "PK + alias rn parity on {backend}");
        assert_eq!(
            opt_rn_end, scan_rn_end,
            "PK + alias @rn final parity on {backend}"
        );
        assert_eq!(
            opt_rn,
            vec![
                vec![Value::Int(1), Value::BigInt(1)],
                vec![Value::Int(2), Value::BigInt(2)],
            ],
            "PK + alias rn must be 1, 2 (never 1, 3) on {backend}"
        );
        assert_eq!(
            opt_rn_end.as_i64(),
            Some(3),
            "PK + alias @rn final value must be 3 (never 6) on {backend}"
        );

        let sql_alias_desc_rn = "SELECT a.id, (@rn := @rn + 1) AS rn FROM dv_a a \
                                 JOIN dv_b b ON a.k = b.k ORDER BY rn DESC LIMIT 2";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @rn = 0");
        let opt_rn_desc = query_rows(s, sql_alias_desc_rn);
        let opt_rn_desc_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @rn = 0");
        let scan_rn_desc = query_rows(s, sql_alias_desc_rn);
        let scan_rn_desc_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = false;
        assert_eq!(
            opt_rn_desc, scan_rn_desc,
            "alias DESC rn parity on {backend}"
        );
        assert_eq!(
            opt_rn_desc_end, scan_rn_desc_end,
            "alias DESC @rn final parity on {backend}"
        );
        assert_eq!(
            opt_rn_desc,
            vec![
                vec![Value::Int(3), Value::BigInt(3)],
                vec![Value::Int(2), Value::BigInt(2)],
            ],
            "alias DESC rn must be 3, 2 (never 5, 3) on {backend}"
        );
        assert_eq!(
            opt_rn_desc_end.as_i64(),
            Some(3),
            "alias DESC @rn final value must be 3 on {backend}"
        );

        // Expression wrapping a SELECT alias in ORDER BY must also reuse the projected value.
        let sql_alias_expr_rn = "SELECT a.id, (@rn := @rn + 1) AS rn FROM dv_a a \
                                 JOIN dv_b b ON a.id * 11 = b.id ORDER BY -rn LIMIT 2";
        s.config_mut().force_full_scan = false;
        exec_ok(s, "SET @rn = 0");
        let opt_rn_expr = query_rows(s, sql_alias_expr_rn);
        let opt_rn_expr_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = true;
        exec_ok(s, "SET @rn = 0");
        let scan_rn_expr = query_rows(s, sql_alias_expr_rn);
        let scan_rn_expr_end = query_scalar(s, "SELECT @rn");
        s.config_mut().force_full_scan = false;
        assert_eq!(
            opt_rn_expr, scan_rn_expr,
            "ORDER BY -rn parity on {backend}"
        );
        assert_eq!(
            opt_rn_expr_end, scan_rn_expr_end,
            "ORDER BY -rn @rn final parity on {backend}"
        );
        assert_eq!(
            opt_rn_expr,
            vec![
                vec![Value::Int(3), Value::BigInt(3)],
                vec![Value::Int(2), Value::BigInt(2)],
            ],
            "ORDER BY -rn must be 3, 2 (never 5, 3) on {backend}"
        );
        assert_eq!(
            opt_rn_expr_end.as_i64(),
            Some(3),
            "ORDER BY -rn @rn final value must be 3 on {backend}"
        );
    });
}
