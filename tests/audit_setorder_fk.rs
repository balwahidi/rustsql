#![forbid(unsafe_code)]

//! Audit fix: `SET` evaluation order.
//! Expected values are what MySQL 8.4.9 does.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_audit_setorder_fk_{tag}_{}_{seq}",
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

fn shared_session(shared: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), shared.clone())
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

fn run_all(session: &mut Session, sqls: &[&str]) {
    for sql in sqls {
        session
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"));
    }
}

/// Rows rendered as `a,b,c` strings with `NULL` for SQL NULL.
fn rows(session: &mut Session, sql: &str) -> Vec<String> {
    let QueryOutput::Rows { rows, .. } = session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    else {
        panic!("expected Rows output for: {sql}");
    };
    rows.iter()
        .map(|r| r.iter().map(render).collect::<Vec<_>>().join(","))
        .collect()
}

fn render(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_owned(),
        Value::Text(s) => s.to_string(),
        Value::TinyInt(n) => n.to_string(),
        Value::SmallInt(n) => n.to_string(),
        Value::Int(n) => n.to_string(),
        Value::BigInt(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Decimal(d) => d.to_string(),
        other => format!("{other:?}"),
    }
}

/// Every execution path that has its own `UPDATE` / upsert code: owned in-memory, owned
/// persistent, shared in-memory and shared persistent (the last also has the fused point update).
fn on_every_backend(test: impl Fn(&mut Session)) {
    test(&mut Session::new());
    let owned = TempDirGuard::new("owned");
    test(&mut Session::open(owned.path()).expect("open persistent"));
    test(&mut shared_session(&SharedCatalog::new()));
    let dir = TempDirGuard::new("shared");
    let shared = SharedCatalog::open(dir.path()).expect("open shared");
    test(&mut shared_session(&shared));
}

// ============================================================================
// A. SET evaluation order
// ============================================================================

#[test]
fn update_set_runs_left_to_right() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT DEFAULT 7, c INT)",
                "INSERT INTO t VALUES (1,10,0,0),(2,20,0,0)",
            ],
        );
        let all = "SELECT id, a, b, c FROM t ORDER BY id";

        exec_ok(s, "UPDATE t SET a = a + 1, b = a");
        assert_eq!(rows(s, all), ["1,11,11,0", "2,21,21,0"]);
        // Point update by primary key takes its own path.
        exec_ok(s, "UPDATE t SET a = b + 1, b = a WHERE id = 1");
        assert_eq!(rows(s, all), ["1,12,12,0", "2,21,21,0"]);
        exec_ok(s, "UPDATE t SET a = a + 1, a = a * 10 WHERE id = 1");
        assert_eq!(rows(s, all), ["1,130,12,0", "2,21,21,0"]);
        // The net row is unchanged, so nothing counts as changed.
        let (matched, changed, _) = exec_ok(s, "UPDATE t SET a = a + 1, a = a - 1 WHERE id = 1");
        assert_eq!((matched, changed), (1, 0));
        exec_ok(s, "UPDATE t SET b = DEFAULT, c = b WHERE id = 1");
        assert_eq!(rows(s, all), ["1,130,7,7", "2,21,21,0"]);
        exec_ok(
            s,
            "UPDATE t SET a = NULL, b = a, c = COALESCE(a, 99) WHERE id = 1",
        );
        assert_eq!(rows(s, all), ["1,NULL,NULL,99", "2,21,21,0"]);
        exec_ok(s, "UPDATE t SET id = id + 10, c = id WHERE id = 2");
        assert_eq!(rows(s, all), ["1,NULL,NULL,99", "12,21,21,12"]);
        exec_ok(s, "UPDATE t SET id = id + 1, a = id ORDER BY id DESC");
        assert_eq!(rows(s, all), ["2,2,NULL,99", "13,13,21,12"]);
    });
}

#[test]
fn update_set_sees_the_converted_value() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE k (id INT PRIMARY KEY, d DECIMAL(5,1), e INT, f VARCHAR(20))",
                "INSERT INTO k VALUES (1, 1.0, 1, 'x')",
                "UPDATE k SET d = 1.26, e = d, f = d WHERE id = 1",
            ],
        );
        assert_eq!(rows(s, "SELECT d, e, f FROM k"), ["1.3,1,1.3"]);
    });
}

#[test]
fn update_set_order_check_constraint_and_view() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE ck (id INT PRIMARY KEY, lo INT, hi INT, CHECK (lo < hi))",
                "INSERT INTO ck VALUES (1,1,2)",
                // The check is on the finished row, not on any intermediate one.
                "UPDATE ck SET lo = lo + 10, hi = lo + 1",
            ],
        );
        assert_eq!(rows(s, "SELECT lo, hi FROM ck"), ["11,12"]);
        exec_ok(s, "UPDATE ck SET hi = lo - 1, lo = hi - 1 WHERE id = 1");
        assert_eq!(rows(s, "SELECT lo, hi FROM ck"), ["9,10"]);

        run_all(
            s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT)",
                "INSERT INTO t VALUES (1,1,0)",
                "CREATE VIEW v AS SELECT id, a AS x, b AS y, a * 2 AS dbl, a AS x2 FROM t",
                "UPDATE v SET x = 7, y = dbl WHERE id = 1",
            ],
        );
        assert_eq!(rows(s, "SELECT a, b FROM t"), ["7,14"]);
        exec_ok(s, "UPDATE v SET x = x + 1, x2 = x2 + 1 WHERE id = 1");
        assert_eq!(rows(s, "SELECT a, b FROM t"), ["9,14"]);
    });
}

#[test]
fn update_set_order_with_prepared_parameters() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT)",
                "INSERT INTO t VALUES (1,10,0)",
            ],
        );
        s.execute_with_params(
            "UPDATE t SET a = a + ?, b = a + ? WHERE id = ?",
            &[Value::Int(5), Value::Int(100), Value::Int(1)],
        )
        .expect("prepared update");
        assert_eq!(rows(s, "SELECT a, b FROM t"), ["15,115"]);
    });
}

/// MySQL applies a multi-table `UPDATE` to the first table of its join as it goes (left to right),
/// and computes every other table's new values from the row as it was.
#[test]
fn multi_table_update_set_order() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE t1 (id INT PRIMARY KEY, a INT, b INT)",
                "CREATE TABLE t2 (id INT PRIMARY KEY, a INT, b INT)",
                "INSERT INTO t1 VALUES (1,10,0)",
                "INSERT INTO t2 VALUES (1,100,0)",
                "UPDATE t1 JOIN t2 ON t1.id = t2.id SET t1.a = t1.a + 1, t1.b = t1.a",
            ],
        );
        assert_eq!(rows(s, "SELECT a, b FROM t1"), ["11,11"]);
        exec_ok(
            s,
            "UPDATE t1 JOIN t2 ON t1.id = t2.id SET t2.a = t2.a + 1, t2.b = t2.a",
        );
        assert_eq!(rows(s, "SELECT a, b FROM t2"), ["101,100"]);
        exec_ok(
            s,
            "UPDATE t1 JOIN t2 ON t1.id = t2.id SET t2.a = t2.a + 1, t2.a = t2.a * 10",
        );
        assert_eq!(rows(s, "SELECT a FROM t2"), ["1010"]);
        // The second table sees what the first one just stored.
        exec_ok(
            s,
            "UPDATE t1 JOIN t2 ON t1.id = t2.id SET t2.b = t1.a, t1.a = t1.a + 1",
        );
        assert_eq!(rows(s, "SELECT b FROM t2"), ["12"]);
        // A self-join is never updated in place.
        exec_ok(
            s,
            "UPDATE t1 x JOIN t1 y ON x.id = y.id SET x.a = x.a + 1, y.b = x.a",
        );
        assert_eq!(rows(s, "SELECT a, b FROM t1"), ["13,12"]);
        // Nor is a table whose primary key is assigned.
        exec_ok(
            s,
            "UPDATE t1 JOIN t2 ON t1.id = t2.id SET t1.id = t1.id + 100, t1.b = t1.id",
        );
        assert_eq!(rows(s, "SELECT id, b FROM t1"), ["101,1"]);
    });
}

#[test]
fn upsert_set_runs_left_to_right() {
    on_every_backend(|s| {
        run_all(
            s,
            &[
                "CREATE TABLE u (id INT PRIMARY KEY, a INT, b INT)",
                "INSERT INTO u VALUES (1,0,0)",
                "INSERT INTO u VALUES (1,0,0) ON DUPLICATE KEY UPDATE a = a + 100, b = a",
            ],
        );
        assert_eq!(rows(s, "SELECT a, b FROM u"), ["100,100"]);
        exec_ok(
            s,
            "INSERT INTO u VALUES (1,5,5) ON DUPLICATE KEY UPDATE a = VALUES(a), b = a + VALUES(b)",
        );
        assert_eq!(rows(s, "SELECT a, b FROM u"), ["5,10"]);
        exec_ok(
            s,
            "INSERT INTO u VALUES (1,9,9) ON DUPLICATE KEY UPDATE a = a + 1, a = a * 2, b = VALUES(a)",
        );
        assert_eq!(rows(s, "SELECT a, b FROM u"), ["12,9"]);
    });
}
