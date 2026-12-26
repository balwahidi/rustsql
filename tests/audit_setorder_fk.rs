#![forbid(unsafe_code)]

//! Audit fixes: `SET` evaluation order, and foreign keys under concurrent transactions.
//! Expected values are what MySQL 8.4.9 does.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::{
    PersistentStore, QueryOutput, Session, SessionConfig, SharedCatalog, SqlError, Value,
};

#[path = "support/waits.rs"]
mod waits;
use waits::{HANG, wait_until};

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

fn errno(session: &mut Session, sql: &str) -> u16 {
    session
        .execute_one(sql)
        .expect_err(&format!("expected an error for: {sql}"))
        .errno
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

// ============================================================================
// B. Foreign keys under concurrent transactions
// ============================================================================

struct Db {
    shared: SharedCatalog,
    dir: TempDirGuard,
}

impl Db {
    fn new(tag: &str, setup: &[&str]) -> Self {
        let dir = TempDirGuard::new(tag);
        let shared = SharedCatalog::open(dir.path()).expect("open shared");
        run_all(&mut shared_session(&shared), setup);
        Self { shared, dir }
    }

    fn session(&self) -> Session {
        shared_session(&self.shared)
    }

    fn rows(&self, sql: &str) -> Vec<String> {
        rows(&mut self.session(), sql)
    }

    fn orphans(&self, child: &str, column: &str, parent: &str, key: &str) -> Vec<String> {
        self.rows(&orphan_query(child, column, parent, key))
    }
}

/// Child rows whose parent is missing.
fn orphan_query(child: &str, column: &str, parent: &str, key: &str) -> String {
    format!(
        "SELECT c.{column} FROM {child} c LEFT JOIN {parent} p ON p.{key} = c.{column} \
         WHERE c.{column} IS NOT NULL AND p.{key} IS NULL"
    )
}

struct Running(Receiver<Result<QueryOutput, SqlError>>);

impl Running {
    fn start(mut session: Session, sql: &str) -> Self {
        let (tx, rx) = mpsc::channel();
        let sql = sql.to_owned();
        thread::spawn(move || {
            let _ = tx.send(session.execute_one(&sql));
        });
        Self(rx)
    }

    /// Waits until the server says that the statement waits for a lock.
    fn assert_blocked(&self, db: &Db, what: &str) {
        wait_until(what, || {
            match self.0.try_recv() {
                Err(mpsc::TryRecvError::Empty) => {}
                other => panic!("{what}: expected to block, got {other:?}"),
            }
            db.shared.lock_metrics().active_waiters > 0
        });
    }

    fn finish(self) -> Result<(), u16> {
        self.0
            .recv_timeout(HANG)
            .expect("statement finished")
            .map(|_| ())
            .map_err(|e| e.errno)
    }
}

/// Runs `first` in an open transaction, then `second` (autocommit, another session), which must
/// wait until the first transaction ends with `end`. Returns the outcome of `second`.
fn waits_for(db: &Db, first: &[&str], second: &str, end: &str) -> Result<(), u16> {
    let mut a = db.session();
    exec_ok(&mut a, "BEGIN");
    run_all(&mut a, first);
    // A long wait limit: a busy machine must not turn the wait under test into a timeout.
    let mut b = db.session();
    exec_ok(&mut b, "SET innodb_lock_wait_timeout = 50");
    let b = Running::start(b, second);
    b.assert_blocked(db, second);
    exec_ok(&mut a, end);
    b.finish()
}

/// Runs `first` in an open transaction, then `second`, which must not wait for it.
fn does_not_wait(db: &Db, first: &[&str], second: &str) -> Result<(), u16> {
    let mut a = db.session();
    exec_ok(&mut a, "BEGIN");
    run_all(&mut a, first);
    let mut b = db.session();
    // The first transaction is still open, so a wait for it would end in 1205.
    exec_ok(&mut b, "SET innodb_lock_wait_timeout = 1");
    let out = b.execute_one(second).map(|_| ()).map_err(|e| e.errno);
    exec_ok(&mut a, "COMMIT");
    out
}

const PARENT: &str = "CREATE TABLE p (id INT PRIMARY KEY, code VARCHAR(10) UNIQUE, v INT)";
const PARENT_ROWS: &str = "INSERT INTO p VALUES (1,'x',0),(2,'y',0)";

fn pid_db(tag: &str, on: &str) -> Db {
    let child = format!(
        "CREATE TABLE c (id INT PRIMARY KEY, pid INT, note INT, FOREIGN KEY (pid) REFERENCES p(id) {on})"
    );
    Db::new(
        tag,
        &[
            PARENT,
            PARENT_ROWS,
            &child,
            "INSERT INTO c VALUES (100,2,0)",
        ],
    )
}

fn code_db(tag: &str, on: &str) -> Db {
    let child = format!(
        "CREATE TABLE c (id INT PRIMARY KEY, pc VARCHAR(10), note INT, FOREIGN KEY (pc) REFERENCES p(code) {on})"
    );
    Db::new(tag, &[PARENT, PARENT_ROWS, &child])
}

#[test]
fn parent_delete_waits_for_uncommitted_child_insert() {
    let db = pid_db("ins_del", "");
    let insert = "INSERT INTO c VALUES (10,1,0)";
    let delete = "DELETE FROM p WHERE id = 1";
    assert_eq!(waits_for(&db, &[insert], delete, "COMMIT"), Err(1451));
    assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());

    // Rolled back child: the delete goes through.
    exec_ok(&mut db.session(), "DELETE FROM c WHERE id = 10");
    assert_eq!(waits_for(&db, &[insert], delete, "ROLLBACK"), Ok(()));
    assert_eq!(db.rows("SELECT id FROM p"), ["2"]);
}

#[test]
fn child_insert_waits_for_uncommitted_parent_delete() {
    let db = pid_db("del_ins", "");
    let insert = "INSERT INTO c VALUES (10,1,0)";
    let delete = "DELETE FROM p WHERE id = 1";
    assert_eq!(waits_for(&db, &[delete], insert, "ROLLBACK"), Ok(()));
    exec_ok(&mut db.session(), "DELETE FROM c WHERE id = 10");
    assert_eq!(waits_for(&db, &[delete], insert, "COMMIT"), Err(1452));
    assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());
}

#[test]
fn child_insert_waits_for_uncommitted_parent_insert_and_key_change() {
    let db = pid_db("pins", "");
    let parent = "INSERT INTO p VALUES (3,'z',0)";
    let child = "INSERT INTO c VALUES (10,3,0)";
    assert_eq!(waits_for(&db, &[parent], child, "ROLLBACK"), Err(1452));
    assert_eq!(waits_for(&db, &[parent], child, "COMMIT"), Ok(()));
    let rekey = "UPDATE p SET id = 7 WHERE id = 1";
    assert_eq!(
        waits_for(&db, &[rekey], "INSERT INTO c VALUES (11,7,0)", "COMMIT"),
        Ok(())
    );
    assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());
}

#[test]
fn every_child_write_locks_its_parent() {
    // (statement, setup of its own)
    let writes: &[(&str, &[&str])] = &[
        ("UPDATE c SET pid = 1 WHERE id = 100", &[]),
        ("UPDATE c SET pid = pid - 1", &[]),
        ("INSERT IGNORE INTO c VALUES (10,1,0),(11,2,0)", &[]),
        ("REPLACE INTO c VALUES (100,1,0)", &[]),
        (
            "INSERT INTO c VALUES (10,1,0) ON DUPLICATE KEY UPDATE note = 1",
            &[],
        ),
        (
            "INSERT INTO c VALUES (100,2,0) ON DUPLICATE KEY UPDATE pid = 1",
            &[],
        ),
        (
            "INSERT INTO c SELECT * FROM src",
            &[
                "CREATE TABLE src (id INT, pid INT, note INT)",
                "INSERT INTO src VALUES (10,1,0)",
            ],
        ),
        (
            "UPDATE c JOIN src ON src.id = c.id SET c.pid = src.pid",
            &[
                "CREATE TABLE src (id INT, pid INT)",
                "INSERT INTO src VALUES (100,1)",
            ],
        ),
    ];
    for (i, (write, setup)) in writes.iter().enumerate() {
        let db = pid_db(&format!("write_{i}"), "");
        run_all(&mut db.session(), setup);
        assert_eq!(
            waits_for(&db, &[write], "DELETE FROM p WHERE id = 1", "COMMIT"),
            Err(1451),
            "{write}"
        );
        assert_eq!(
            db.orphans("c", "pid", "p", "id"),
            Vec::<String>::new(),
            "{write}"
        );
    }
}

#[test]
fn every_parent_removal_waits_for_the_child() {
    let removals = [
        "DELETE FROM p WHERE v = 0 AND id = 1",
        "DELETE p FROM p JOIN p AS q ON p.id = q.id WHERE p.id = 1",
        "UPDATE p SET id = 9 WHERE id = 1",
        "UPDATE p, p AS q SET p.id = 9 WHERE p.id = 1 AND q.id = 2",
        "REPLACE INTO p VALUES (1,'x',5)",
        "INSERT INTO p VALUES (1,'q',0) ON DUPLICATE KEY UPDATE id = 9",
    ];
    for (i, removal) in removals.iter().enumerate() {
        let db = pid_db(&format!("removal_{i}"), "");
        assert_eq!(
            waits_for(&db, &["INSERT INTO c VALUES (10,1,0)"], removal, "COMMIT"),
            Err(1451),
            "{removal}"
        );
        assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());
        assert_eq!(db.rows("SELECT id FROM p ORDER BY id"), ["1", "2"]);
    }
}

#[test]
fn cascade_and_set_null_include_the_child_they_waited_for() {
    let insert = "INSERT INTO c VALUES (10,1,0)";
    let delete = "DELETE FROM p WHERE id = 1";
    let db = pid_db("cascade", "ON DELETE CASCADE");
    assert_eq!(waits_for(&db, &[insert], delete, "COMMIT"), Ok(()));
    assert_eq!(db.rows("SELECT id FROM c ORDER BY id"), ["100"]);

    let db = pid_db("setnull", "ON DELETE SET NULL");
    assert_eq!(waits_for(&db, &[insert], delete, "COMMIT"), Ok(()));
    assert_eq!(
        db.rows("SELECT id, pid FROM c ORDER BY id"),
        ["10,NULL", "100,2"]
    );

    let db = pid_db("upcascade", "ON UPDATE CASCADE");
    let rekey = "UPDATE p SET id = 9 WHERE id = 1";
    assert_eq!(waits_for(&db, &[insert], rekey, "COMMIT"), Ok(()));
    assert_eq!(
        db.rows("SELECT id, pid FROM c ORDER BY id"),
        ["10,9", "100,2"]
    );

    let db = pid_db("multi_delete_cascade", "ON DELETE CASCADE");
    let multi = "DELETE p FROM p JOIN p AS q ON p.id = q.id WHERE p.id = 1";
    assert_eq!(waits_for(&db, &[insert], multi, "COMMIT"), Ok(()));
    assert_eq!(db.rows("SELECT id FROM c ORDER BY id"), ["100"]);
}

#[test]
fn cascade_through_a_unique_key_includes_the_child_it_waited_for() {
    let insert = "INSERT INTO c VALUES (10,'x',0)";
    for (removal, left) in [
        ("DELETE FROM p WHERE id = 1", None),
        (
            "DELETE p FROM p JOIN p AS q ON p.id = q.id WHERE p.id = 1",
            None,
        ),
        ("REPLACE INTO p VALUES (1,'w',0)", None),
        ("UPDATE p SET code = 'w' WHERE id = 1", Some("10,w")),
        (
            "UPDATE p, p AS q SET p.code = 'w' WHERE p.id = 1 AND q.id = 2",
            Some("10,w"),
        ),
        (
            "INSERT INTO p VALUES (1,'q',0) ON DUPLICATE KEY UPDATE code = 'w'",
            Some("10,w"),
        ),
    ] {
        let db = code_db("uniq_cascade", "ON DELETE CASCADE ON UPDATE CASCADE");
        assert_eq!(
            waits_for(&db, &[insert], removal, "COMMIT"),
            Ok(()),
            "{removal}"
        );
        assert_eq!(
            db.rows("SELECT id, pc FROM c"),
            Vec::from_iter(left),
            "{removal}"
        );
    }
}

#[test]
fn a_cascade_waits_for_an_uncommitted_grandchild() {
    for (on, outcome) in [("", Err(1451)), ("ON DELETE CASCADE", Ok(()))] {
        let grandchild = format!(
            "CREATE TABLE g (id INT PRIMARY KEY, cid INT, FOREIGN KEY (cid) REFERENCES c (id) {on})"
        );
        let db = pid_db("grandchild", "ON DELETE CASCADE");
        run_all(&mut db.session(), &[&grandchild]);
        let insert = "INSERT INTO g VALUES (1,100)";
        let delete = "DELETE FROM p WHERE id = 2";
        assert_eq!(waits_for(&db, &[insert], delete, "COMMIT"), outcome, "{on}");
        assert_eq!(db.orphans("g", "cid", "c", "id"), Vec::<String>::new());
    }
}

#[test]
fn no_parent_lock_with_foreign_key_checks_off() {
    let db = pid_db("unchecked", "");
    let writes = [
        "SET foreign_key_checks = 0",
        "INSERT INTO c VALUES (11,1,0)",
    ];
    assert_eq!(
        does_not_wait(&db, &writes, "DELETE FROM p WHERE id = 1"),
        Ok(())
    );
}

#[test]
fn unique_key_reference_is_protected_like_mysql() {
    let insert = "INSERT INTO c VALUES (10,'x',0)";
    for removal in [
        "DELETE FROM p WHERE id = 1",
        "UPDATE p SET code = 'w' WHERE id = 1",
        "DELETE p FROM p JOIN p AS q ON p.id = q.id WHERE p.id = 1",
        "UPDATE p, p AS q SET p.code = 'w' WHERE p.id = 1 AND q.id = 2",
        "REPLACE INTO p VALUES (1,'w',0)",
        "INSERT INTO p VALUES (1,'q',0) ON DUPLICATE KEY UPDATE code = 'w'",
    ] {
        let db = code_db("uniq", "");
        assert_eq!(
            waits_for(&db, &[insert], removal, "COMMIT"),
            Err(1451),
            "{removal}"
        );
        assert_eq!(db.orphans("c", "pc", "p", "code"), Vec::<String>::new());
    }

    // MySQL locks the unique index entry, so other columns of the parent stay writable.
    let db = code_db("uniq_nonkey", "");
    assert_eq!(
        does_not_wait(&db, &[insert], "UPDATE p SET v = 5 WHERE id = 1"),
        Ok(())
    );

    // Nor does writing another unique column of the parent wait.
    let db = Db::new(
        "two_unique",
        &[
            "CREATE TABLE p (id INT PRIMARY KEY, code VARCHAR(10) UNIQUE, mail VARCHAR(10) UNIQUE)",
            "INSERT INTO p VALUES (1,'x','a')",
            "CREATE TABLE c (id INT PRIMARY KEY, pc VARCHAR(10), FOREIGN KEY (pc) REFERENCES p (code))",
        ],
    );
    let other = "UPDATE p SET mail = 'b' WHERE id = 1";
    assert_eq!(
        does_not_wait(&db, &["INSERT INTO c VALUES (10,'x')"], other),
        Ok(())
    );

    let db = code_db("uniq_order", "");
    let rename = "UPDATE p SET code = 'w' WHERE id = 1";
    assert_eq!(waits_for(&db, &[rename], insert, "COMMIT"), Err(1452));
    let rename = "UPDATE p SET code = 'x' WHERE id = 1";
    assert_eq!(waits_for(&db, &[rename], insert, "COMMIT"), Ok(()));
    let delete = "DELETE FROM p WHERE id = 2";
    let child = "INSERT INTO c VALUES (11,'y',0)";
    assert_eq!(waits_for(&db, &[delete], child, "COMMIT"), Err(1452));
    assert_eq!(db.orphans("c", "pc", "p", "code"), Vec::<String>::new());
}

#[test]
fn composite_and_self_referencing_keys() {
    let db = Db::new(
        "composite",
        &[
            "CREATE TABLE p (a INT, b VARCHAR(5), c INT, d INT, PRIMARY KEY (a, b), UNIQUE (c, d))",
            "INSERT INTO p VALUES (1,'x',10,20),(2,'y',11,21)",
            "CREATE TABLE k (id INT PRIMARY KEY, a INT, b VARCHAR(5), FOREIGN KEY (a, b) REFERENCES p (a, b))",
            "CREATE TABLE u (id INT PRIMARY KEY, c INT, d INT, FOREIGN KEY (c, d) REFERENCES p (c, d))",
        ],
    );
    let delete = "DELETE FROM p WHERE a = 1";
    let by_pk = "INSERT INTO k VALUES (1,1,'x')";
    assert_eq!(waits_for(&db, &[by_pk], delete, "COMMIT"), Err(1451));
    exec_ok(&mut db.session(), "DELETE FROM k");
    let by_unique = "INSERT INTO u VALUES (1,10,20)";
    assert_eq!(waits_for(&db, &[by_unique], delete, "COMMIT"), Err(1451));
    exec_ok(&mut db.session(), "DELETE FROM u");
    assert_eq!(waits_for(&db, &[delete], by_unique, "COMMIT"), Err(1452));

    let db = Db::new(
        "selfref",
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, up INT, FOREIGN KEY (up) REFERENCES t (id))",
            "INSERT INTO t VALUES (1,NULL),(2,1),(3,NULL)",
        ],
    );
    let child = "INSERT INTO t VALUES (10,3),(11,10),(12,12)";
    assert_eq!(
        waits_for(&db, &[child], "DELETE FROM t WHERE id = 3", "COMMIT"),
        Err(1451)
    );
    assert_eq!(db.orphans("t", "up", "t", "id"), Vec::<String>::new());
}

#[test]
fn many_children_of_one_parent_do_not_serialise() {
    let db = pid_db("shared", "");
    let mut open: Vec<Session> = Vec::new();
    for i in 0..6 {
        let mut s = db.session();
        exec_ok(&mut s, "SET innodb_lock_wait_timeout = 1");
        exec_ok(&mut s, "BEGIN");
        exec_ok(&mut s, &format!("INSERT INTO c VALUES ({},1,0)", 10 + i));
        exec_ok(
            &mut s,
            &format!("UPDATE c SET pid = 1 WHERE id = {}", 10 + i),
        );
        open.push(s);
    }
    for mut s in open {
        exec_ok(&mut s, "COMMIT");
    }
    assert_eq!(db.rows("SELECT COUNT(*) FROM c WHERE pid = 1"), ["6"]);
}

#[test]
fn child_writes_that_keep_the_reference_do_not_lock_the_parent() {
    let db = pid_db("nonkey", "");
    for write in [
        "UPDATE c SET note = 1 WHERE id = 100",
        "UPDATE c SET pid = 2, note = 2 WHERE id = 100",
        "INSERT INTO c VALUES (100,2,0) ON DUPLICATE KEY UPDATE note = 3",
        "INSERT IGNORE INTO c VALUES (100,2,0)",
    ] {
        assert_eq!(
            does_not_wait(&db, &[write], "UPDATE p SET v = v + 1 WHERE id = 2"),
            Ok(()),
            "{write}"
        );
    }
    // As in MySQL, a reference that does not change is not checked again.
    let mut s = db.session();
    run_all(
        &mut s,
        &[
            "SET foreign_key_checks = 0",
            "INSERT INTO c VALUES (7,77,0)",
            "SET foreign_key_checks = 1",
            "UPDATE c SET note = 1 WHERE id = 7",
            "UPDATE c SET pid = 77 WHERE id = 7",
        ],
    );
}

#[test]
fn restrict_waits_for_an_uncommitted_child_removal() {
    let delete = "DELETE FROM p WHERE id = 2";
    for (write, commit_wins) in [
        ("DELETE FROM c WHERE id = 100", true),
        ("UPDATE c SET pid = 1 WHERE id = 100", true),
    ] {
        let db = pid_db("restrict_wait", "");
        assert_eq!(
            waits_for(&db, &[write], delete, "ROLLBACK"),
            Err(1451),
            "{write}"
        );
        assert_eq!(
            waits_for(&db, &[write], delete, "COMMIT").is_ok(),
            commit_wins,
            "{write}"
        );
        assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());
    }
    let db = pid_db("restrict_wait_update", "");
    let rekey = "UPDATE p SET id = 9 WHERE id = 2";
    assert_eq!(
        waits_for(&db, &["DELETE FROM c WHERE id = 100"], rekey, "COMMIT"),
        Ok(())
    );
}

#[test]
fn isolation_levels_do_not_change_the_outcome() {
    for level in ["READ COMMITTED", "REPEATABLE READ"] {
        let db = pid_db("isolation", "");
        let mut a = db.session();
        let mut b = db.session();
        for s in [&mut a, &mut b] {
            exec_ok(s, "SET innodb_lock_wait_timeout = 50");
            exec_ok(
                s,
                &format!("SET SESSION TRANSACTION ISOLATION LEVEL {level}"),
            );
            exec_ok(s, "BEGIN");
        }
        // Both snapshots predate the change.
        assert_eq!(rows(&mut b, "SELECT COUNT(*) FROM c"), ["1"]);
        exec_ok(&mut a, "INSERT INTO c VALUES (10,1,0)");
        let delete = Running::start(b, "DELETE FROM p WHERE id = 1");
        delete.assert_blocked(&db, level);
        exec_ok(&mut a, "COMMIT");
        assert_eq!(delete.finish(), Err(1451), "{level}");
        assert_eq!(db.orphans("c", "pid", "p", "id"), Vec::<String>::new());
    }
}

#[test]
fn lock_wait_timeout_and_deadlock() {
    let db = pid_db("timeout", "");
    let mut a = db.session();
    let mut b = db.session();
    exec_ok(&mut a, "BEGIN");
    exec_ok(&mut a, "INSERT INTO c VALUES (10,1,0)");
    exec_ok(&mut b, "SET innodb_lock_wait_timeout = 1");
    assert_eq!(errno(&mut b, "DELETE FROM p WHERE id = 1"), 1205);
    exec_ok(&mut a, "COMMIT");

    // Both hold the parent shared and both want to write it.
    let db = pid_db("deadlock", "");
    let mut a = db.session();
    let mut b = db.session();
    for s in [&mut a, &mut b] {
        exec_ok(s, "SET innodb_lock_wait_timeout = 50");
        exec_ok(s, "BEGIN");
    }
    exec_ok(&mut a, "INSERT INTO c VALUES (10,1,0)");
    exec_ok(&mut b, "INSERT INTO c VALUES (11,1,0)");
    let first = thread::spawn(move || {
        let out = a.execute_one("UPDATE p SET v = v + 1 WHERE id = 1");
        if out.is_ok() {
            exec_ok(&mut a, "COMMIT");
        }
        out.map(|_| ()).map_err(|e| e.errno)
    });
    wait_until("the first upgrade waits", || {
        assert!(!first.is_finished(), "does not wait");
        db.shared.lock_metrics().active_waiters > 0
    });
    let second = b
        .execute_one("UPDATE p SET v = v + 1 WHERE id = 1")
        .map(|_| ())
        .map_err(|e| e.errno);
    if second.is_ok() {
        exec_ok(&mut b, "COMMIT");
    }
    let outcomes = [first.join().expect("first"), second];
    assert!(outcomes.contains(&Ok(())), "{outcomes:?}");
    assert!(outcomes.contains(&Err(1213)), "{outcomes:?}");
}

#[test]
fn bulk_child_inserts_do_not_exhaust_the_lock_table() {
    let db = Db::new(
        "bulk",
        &[
            "CREATE TABLE p (id INT PRIMARY KEY)",
            "CREATE TABLE c (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p (id))",
        ],
    );
    // 60,000 rows and 60,000 distinct parents: more than 100,000 locks, but the parent
    // references do not count against the per-transaction row lock limit.
    let config = SessionConfig {
        max_sql_bytes: 1 << 20,
        ..SessionConfig::default()
    };
    let mut s = Session::with_shared_catalog(config, db.shared.clone());
    let mut values = Vec::new();
    for i in 0..60_000 {
        values.push(format!("({i})"));
        if values.len() == 5_000 {
            exec_ok(
                &mut s,
                &format!("INSERT INTO p VALUES {}", values.join(",")),
            );
            values.clear();
        }
    }
    exec_ok(&mut s, "BEGIN");
    for chunk in (0..60_000).collect::<Vec<u32>>().chunks(5_000) {
        let values: Vec<String> = chunk.iter().map(|i| format!("({i},{i})")).collect();
        exec_ok(
            &mut s,
            &format!("INSERT INTO c VALUES {}", values.join(",")),
        );
    }
    exec_ok(&mut s, "COMMIT");
    assert_eq!(db.rows("SELECT COUNT(*) FROM c"), ["60000"]);
}

#[test]
fn concurrent_stress_leaves_no_orphans() {
    let db = Db::new(
        "stress",
        &[
            "CREATE TABLE p (id INT PRIMARY KEY, code INT UNIQUE, v INT)",
            "INSERT INTO p VALUES (1,101,0),(2,102,0),(3,103,0),(4,104,0)",
            "CREATE TABLE r (id INT PRIMARY KEY AUTO_INCREMENT, pid INT, FOREIGN KEY (pid) REFERENCES p (id))",
            "CREATE TABLE k (id INT PRIMARY KEY AUTO_INCREMENT, pid INT, FOREIGN KEY (pid) REFERENCES p (id) ON DELETE CASCADE ON UPDATE CASCADE)",
            "CREATE TABLE n (id INT PRIMARY KEY AUTO_INCREMENT, code INT, FOREIGN KEY (code) REFERENCES p (code) ON DELETE SET NULL ON UPDATE RESTRICT)",
        ],
    );
    let run_for = Duration::from_secs(5);
    // Every committed state must satisfy the constraints, not only the last one: a parent that is
    // created again later would hide an orphan from a check made at the end.
    let stop = Arc::new(AtomicBool::new(false));
    let checker = {
        let stop = Arc::clone(&stop);
        let mut s = db.session();
        thread::spawn(move || {
            let mut checks = 0u64;
            while !stop.load(Ordering::Relaxed) {
                for (child, column, key) in [
                    ("r", "pid", "id"),
                    ("k", "pid", "id"),
                    ("n", "code", "code"),
                ] {
                    let found = rows(&mut s, &orphan_query(child, column, "p", key));
                    assert!(found.is_empty(), "committed orphans in {child}: {found:?}");
                }
                checks += 1;
                thread::sleep(Duration::from_millis(1));
            }
            checks
        })
    };
    let workers: Vec<_> = (0..8u64)
        .map(|worker| {
            let mut s = db.session();
            thread::spawn(move || {
                exec_ok(&mut s, "SET innodb_lock_wait_timeout = 1");
                let mut seed = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(worker + 1);
                let mut next = move |n: u64| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed % n
                };
                let deadline = Instant::now() + run_for;
                let mut done = 0u64;
                while Instant::now() < deadline {
                    let explicit = next(2) == 0;
                    if explicit {
                        let _ = s.execute_one("BEGIN");
                    }
                    for _ in 0..=next(3) {
                        let id = next(4) + 1;
                        let code = 100 + id;
                        let sql = match next(12) {
                            0 => format!("INSERT INTO r (pid) VALUES ({id})"),
                            1 => format!("INSERT INTO k (pid) VALUES ({id}),({id})"),
                            2 => format!("INSERT INTO n (code) VALUES ({code})"),
                            3 => format!("DELETE FROM p WHERE id = {id}"),
                            4 => format!("INSERT IGNORE INTO p VALUES ({id},{code},0)"),
                            5 => format!("DELETE FROM r WHERE pid = {id}"),
                            6 => format!("UPDATE r SET pid = {id} ORDER BY id LIMIT 2"),
                            7 => format!("UPDATE p SET v = v + 1 WHERE id = {id}"),
                            8 => format!("UPDATE p SET code = code + 100 WHERE id = {id}"),
                            9 => format!("REPLACE INTO p VALUES ({id},{code},1)"),
                            10 => format!("UPDATE n SET code = {code} ORDER BY id LIMIT 1"),
                            _ => format!(
                                "INSERT INTO p VALUES ({id},{code},0) ON DUPLICATE KEY UPDATE code = {code}"
                            ),
                        };
                        match s.execute_one(&sql) {
                            Ok(_) => done += 1,
                            Err(e) if matches!(e.errno, 1062 | 1205 | 1451 | 1452) => {}
                            Err(e) if e.errno == 1213 => break,
                            Err(e) => panic!("{sql}: {e:?}"),
                        }
                    }
                    if explicit {
                        let end = if next(5) == 0 { "ROLLBACK" } else { "COMMIT" };
                        exec_ok(&mut s, end);
                    }
                }
                done
            })
        })
        .collect();
    let done: u64 = workers.into_iter().map(|w| w.join().expect("worker")).sum();
    stop.store(true, Ordering::Relaxed);
    let checks = checker.join().expect("orphan checker");
    assert!(done > 50, "only {done} statements succeeded");
    assert!(checks > 0, "no orphan check ran");
    assert_eq!(db.orphans("r", "pid", "p", "id"), Vec::<String>::new(), "r");
    assert_eq!(db.orphans("k", "pid", "p", "id"), Vec::<String>::new(), "k");
    assert_eq!(
        db.orphans("n", "code", "p", "code"),
        Vec::<String>::new(),
        "n"
    );

    let Db { shared, dir } = db;
    drop(shared);
    let mut store = PersistentStore::open(dir.path()).expect("reopen");
    store.verify_integrity().expect("integrity");
}
