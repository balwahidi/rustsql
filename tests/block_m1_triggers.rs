#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::auth::{AccountStore, Privilege};
use rustsql::lexer::split_statements;
use rustsql::perf_schema::{INFO_SCHEMA_TABLES, PERF_SCHEMA_TABLES};
use rustsql::runtime_config::RuntimeConfig;
use rustsql::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
};
use rustsql::storage::wal::{WAL_HEADER_SIZE, WAL_VERSION};
use rustsql::{
    QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, Value, export_logical_sql,
    import_logical_sql,
};

const DB_FILE_NAME: &str = "rustsql.db";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_m1_{tag}_{}_{seq}",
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

#[derive(Clone, Copy, Debug)]
enum Backend {
    InMemory,
    Persistent,
    ConcurrentInMemory,
    ConcurrentPersistent,
}

const ALL_BACKENDS: [Backend; 4] = [
    Backend::InMemory,
    Backend::Persistent,
    Backend::ConcurrentInMemory,
    Backend::ConcurrentPersistent,
];

fn with_backend<F: FnOnce(&mut Session, Backend)>(tag: &str, backend: Backend, f: F) {
    let dir = TempDirGuard::new(tag);
    let mut sess = match backend {
        Backend::InMemory => Session::new(),
        Backend::Persistent => Session::open(dir.path()).expect("open persistent session"),
        Backend::ConcurrentInMemory => {
            Session::with_shared_catalog(SessionConfig::default(), SharedCatalog::new())
        }
        Backend::ConcurrentPersistent => {
            let sc = SharedCatalog::open(dir.path()).expect("open persistent SharedCatalog");
            Session::with_shared_catalog(SessionConfig::default(), sc)
        }
    };
    f(&mut sess, backend);
}

fn for_all_backends<F: Fn(&mut Session, Backend)>(tag: &str, f: F) {
    for backend in ALL_BACKENDS {
        let btag = format!("{tag}_{backend:?}");
        with_backend(&btag, backend, |sess, b| f(sess, b));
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
        QueryOutput::Rows { columns, rows, .. } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for: {sql}, got {rows:?}");
    assert_eq!(rows[0].len(), 1, "expected 1 col for: {sql}, got {rows:?}");
    rows[0][0].clone()
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16) -> rustsql::SqlError {
    let err = session
        .execute_one(sql)
        .expect_err(&format!("expected error {expected_errno} for: {sql}"));
    assert_eq!(
        err.errno, expected_errno,
        "unexpected errno for `{sql}`: {err:?}"
    );
    err
}

#[test]
fn m1_invariants_and_schema_counts() {
    assert_eq!(std::mem::size_of::<Value>(), 32);
    assert_eq!(std::mem::align_of::<Value>(), 8);
    assert_eq!(WAL_HEADER_SIZE, 32);
    assert_eq!(WAL_VERSION, 1);
    assert_eq!(INFO_SCHEMA_TABLES.len(), 14);
    assert!(INFO_SCHEMA_TABLES.contains(&"TRIGGERS"));
    assert_eq!(PERF_SCHEMA_TABLES.len(), 7);
    assert_eq!(Privilege::TRIGGER.bits(), 1u32 << 10);
}

#[test]
fn m1_compound_splitter_and_tx_begin() {
    // 1. Transaction BEGIN; still splits at semicolons.
    let tx_script = "BEGIN; INSERT INTO t VALUES (1); INSERT INTO t VALUES (2); COMMIT;";
    let parts = split_statements(tx_script, false);
    assert_eq!(
        parts,
        vec![
            "BEGIN",
            "INSERT INTO t VALUES (1)",
            "INSERT INTO t VALUES (2)",
            "COMMIT"
        ]
    );

    // 2. Compound CREATE TRIGGER with nested IF/ELSEIF/ELSE/END IF, scalar IF(), CASE..END,
    //    semicolons in strings, and FOLLOWS other.
    let script = "\
CREATE TRIGGER t_bi BEFORE INSERT ON items FOR EACH ROW FOLLOWS t0
BEGIN
  SET @k = IF(NEW.price > 0, 'pos;semi', 'neg;END');
  SET NEW.tag = CASE WHEN NEW.price > 10 THEN 'hi' ELSE 'lo' END;
  IF NEW.price < 0 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'bad; price';
  ELSEIF NEW.price = 0 THEN
    SET NEW.price = 1;
  ELSE
    SET @ok = 1;
  END IF;
END;
BEGIN;
INSERT INTO items VALUES (1, 5, '');
COMMIT;";
    let parts = split_statements(script, false);
    assert_eq!(parts.len(), 4, "parts={parts:?}");
    assert!(parts[0].starts_with("CREATE TRIGGER t_bi"), "{parts:?}");
    assert!(parts[0].ends_with("END"), "{parts:?}");
    assert_eq!(parts[1], "BEGIN");
    assert_eq!(parts[2], "INSERT INTO items VALUES (1, 5, '')");
    assert_eq!(parts[3], "COMMIT");

    // 3. Single-statement trigger splits cleanly before subsequent BEGIN;.
    let single = "CREATE TRIGGER t_ai AFTER INSERT ON items FOR EACH ROW SET @seen = NEW.id; BEGIN; SELECT 1; COMMIT;";
    let sparts = split_statements(single, false);
    assert_eq!(sparts.len(), 4, "sparts={sparts:?}");
    assert_eq!(sparts[1], "BEGIN");
}

#[test]
fn m1_crud_compound_if_signal_all_backends() {
    for_all_backends("crud_compound", |s, _b| {
        exec_ok(
            s,
            "CREATE TABLE items (id INT PRIMARY KEY, price INT NOT NULL, label VARCHAR(64) NOT NULL)",
        );
        exec_ok(
            s,
            "CREATE TABLE audit (seq INT PRIMARY KEY AUTO_INCREMENT, ev VARCHAR(32), item_id INT, old_p INT, new_p INT, msg VARCHAR(64))",
        );
        exec_ok(
            s,
            "CREATE TRIGGER bi_items BEFORE INSERT ON items FOR EACH ROW
             BEGIN
               IF NEW.price < 0 THEN
                 SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'negative price', MYSQL_ERRNO = 1645;
               ELSEIF NEW.price = 0 THEN
                 SET NEW.price = 10;
               ELSE
                 SET NEW.price = NEW.price;
               END IF;
               SET NEW.label = CONCAT('item:', UPPER(NEW.label));
               SET @last_label = NEW.label;
             END",
        );
        exec_ok(
            s,
            "CREATE TRIGGER ai_items AFTER INSERT ON items FOR EACH ROW
             INSERT INTO audit (ev, item_id, old_p, new_p, msg) VALUES ('AI', NEW.id, NULL, NEW.price, NEW.label)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER bu_items BEFORE UPDATE ON items FOR EACH ROW
             BEGIN
               IF NEW.price < 0 THEN
                 SIGNAL SQLSTATE '45001';
               END IF;
               SET NEW.label = CONCAT(OLD.label, '->u');
             END",
        );
        exec_ok(
            s,
            "CREATE TRIGGER au_items AFTER UPDATE ON items FOR EACH ROW
             INSERT INTO audit (ev, item_id, old_p, new_p, msg) VALUES ('AU', NEW.id, OLD.price, NEW.price, NEW.label)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER bd_items BEFORE DELETE ON items FOR EACH ROW
             INSERT INTO audit (ev, item_id, old_p, new_p, msg) VALUES ('BD', OLD.id, OLD.price, NULL, OLD.label)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER ad_items AFTER DELETE ON items FOR EACH ROW
             SET @deleted_id = OLD.id",
        );

        exec_ok(s, "INSERT INTO items VALUES (1, 0, 'book')");
        assert_eq!(
            query_rows(s, "SELECT id, price, label FROM items WHERE id = 1"),
            vec![vec![
                Value::Int(1),
                Value::Int(10),
                Value::Text("item:BOOK".to_owned())
            ]]
        );
        assert_eq!(
            query_scalar(s, "SELECT @last_label"),
            Value::Text("item:BOOK".to_owned())
        );

        let err = assert_err_code(s, "INSERT INTO items VALUES (2, -5, 'bad')", 1645);
        assert_eq!(err.sqlstate.as_ref(), "45000");
        assert!(err.message.contains("negative price"), "{err:?}");

        exec_ok(s, "UPDATE items SET price = 25 WHERE id = 1");
        assert_eq!(
            query_rows(s, "SELECT price, label FROM items WHERE id = 1"),
            vec![vec![Value::Int(25), Value::Text("item:BOOK->u".to_owned())]]
        );

        let err = assert_err_code(s, "UPDATE items SET price = -1 WHERE id = 1", 1644);
        assert_eq!(err.sqlstate.as_ref(), "45001");

        exec_ok(s, "DELETE FROM items WHERE id = 1");
        assert_eq!(query_scalar(s, "SELECT @deleted_id"), Value::BigInt(1));
        assert_eq!(
            query_rows(
                s,
                "SELECT ev, item_id, old_p, new_p, msg FROM audit ORDER BY seq"
            ),
            vec![
                vec![
                    Value::Text("AI".to_owned()),
                    Value::Int(1),
                    Value::Null,
                    Value::Int(10),
                    Value::Text("item:BOOK".to_owned())
                ],
                vec![
                    Value::Text("AU".to_owned()),
                    Value::Int(1),
                    Value::Int(10),
                    Value::Int(25),
                    Value::Text("item:BOOK->u".to_owned())
                ],
                vec![
                    Value::Text("BD".to_owned()),
                    Value::Int(1),
                    Value::Int(25),
                    Value::Null,
                    Value::Text("item:BOOK->u".to_owned())
                ],
            ]
        );
    });
}

#[test]
fn m1_follows_precedes_and_drop_renumber_all_backends() {
    for_all_backends("follows_precedes", |s, _b| {
        exec_ok(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY, log VARCHAR(128) NOT NULL)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER t1 BEFORE INSERT ON t FOR EACH ROW SET NEW.log = CONCAT(NEW.log, 'A')",
        );
        exec_ok(
            s,
            "CREATE TRIGGER t3 BEFORE INSERT ON t FOR EACH ROW FOLLOWS t1 SET NEW.log = CONCAT(NEW.log, 'C')",
        );
        exec_ok(
            s,
            "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW PRECEDES t3 SET NEW.log = CONCAT(NEW.log, 'B')",
        );
        exec_ok(
            s,
            "CREATE TRIGGER t0 BEFORE INSERT ON t FOR EACH ROW PRECEDES t1 SET NEW.log = CONCAT(NEW.log, '0')",
        );
        assert_err_code(
            s,
            "CREATE TRIGGER t_bad BEFORE INSERT ON t FOR EACH ROW FOLLOWS no_such SET NEW.log = 'x'",
            3045,
        );

        exec_ok(s, "INSERT INTO t VALUES (1, '')");
        assert_eq!(
            query_scalar(s, "SELECT log FROM t WHERE id = 1"),
            Value::Text("0ABC".to_owned())
        );

        let orders = query_rows(
            s,
            "SELECT TRIGGER_NAME, ACTION_ORDER FROM INFORMATION_SCHEMA.TRIGGERS WHERE EVENT_OBJECT_TABLE = 't' ORDER BY ACTION_ORDER",
        );
        assert_eq!(
            orders,
            vec![
                vec![Value::Text("t0".to_owned()), Value::BigInt(1)],
                vec![Value::Text("t1".to_owned()), Value::BigInt(2)],
                vec![Value::Text("t2".to_owned()), Value::BigInt(3)],
                vec![Value::Text("t3".to_owned()), Value::BigInt(4)],
            ]
        );

        exec_ok(s, "DROP TRIGGER t1");
        exec_ok(s, "DROP TRIGGER IF EXISTS t1");
        let orders_after = query_rows(
            s,
            "SELECT TRIGGER_NAME, ACTION_ORDER FROM INFORMATION_SCHEMA.TRIGGERS WHERE EVENT_OBJECT_TABLE = 't' ORDER BY ACTION_ORDER",
        );
        assert_eq!(
            orders_after,
            vec![
                vec![Value::Text("t0".to_owned()), Value::BigInt(1)],
                vec![Value::Text("t2".to_owned()), Value::BigInt(2)],
                vec![Value::Text("t3".to_owned()), Value::BigInt(3)],
            ]
        );
        exec_ok(s, "INSERT INTO t VALUES (2, '')");
        assert_eq!(
            query_scalar(s, "SELECT log FROM t WHERE id = 2"),
            Value::Text("0BC".to_owned())
        );
    });
}

#[test]
fn m1_auto_inc_deferred_not_null_and_unchanged_update_all_backends() {
    for_all_backends("ai_notnull_unchanged", |s, _b| {
        exec_ok(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, req VARCHAR(32) NOT NULL, note VARCHAR(32))",
        );
        exec_ok(
            s,
            "CREATE TABLE log (seq INT PRIMARY KEY AUTO_INCREMENT, phase VARCHAR(16), seen_id INT, req VARCHAR(32))",
        );
        exec_ok(
            s,
            "CREATE TRIGGER bi_t BEFORE INSERT ON t FOR EACH ROW
             BEGIN
               INSERT INTO log (phase, seen_id, req) VALUES ('BI', NEW.id, COALESCE(NEW.req, 'WAS_NULL'));
               IF NEW.req = 'fill' THEN
                 SET NEW.req = 'filled_by_bi';
               ELSEIF NEW.note = 'override_ai' THEN
                 SET NEW.id = 50;
               END IF;
               IF NEW.note = 'autofill' THEN
                 SET NEW.req = 'default_req';
               END IF;
             END",
        );
        exec_ok(
            s,
            "CREATE TRIGGER ai_t AFTER INSERT ON t FOR EACH ROW
             INSERT INTO log (phase, seen_id, req) VALUES ('AI', NEW.id, NEW.req)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER au_t AFTER UPDATE ON t FOR EACH ROW
             INSERT INTO log (phase, seen_id, req) VALUES ('AU', NEW.id, NEW.req)",
        );

        // 1. Omitted req filled by BEFORE INSERT (deferred NOT NULL check passes!).
        exec_ok(s, "INSERT INTO t (note) VALUES ('autofill')");
        assert_eq!(query_scalar(s, "SELECT LAST_INSERT_ID()"), Value::BigInt(1));
        assert_eq!(
            query_rows(s, "SELECT id, req FROM t ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("default_req".to_owned())]]
        );

        // 2. Explicit NULL NOT filled by BEFORE INSERT fails with 1048 after BEFORE INSERT.
        assert_err_code(
            s,
            "INSERT INTO t (req, note) VALUES (NULL, 'keep_null')",
            1048,
        );

        // 3. Explicit AUTO_INCREMENT override in BEFORE INSERT is preserved.
        exec_ok(s, "INSERT INTO t (req, note) VALUES ('x', 'override_ai')");
        assert_eq!(
            query_rows(s, "SELECT id, req FROM t WHERE id = 50"),
            vec![vec![Value::Int(50), Value::Text("x".to_owned())]]
        );

        // 4. Unchanged matched UPDATE still fires UPDATE trigger.
        exec_ok(s, "UPDATE t SET req = 'default_req' WHERE id = 1");

        assert_eq!(
            query_rows(s, "SELECT phase, seen_id, req FROM log ORDER BY seq"),
            vec![
                vec![
                    Value::Text("BI".to_owned()),
                    Value::Int(0),
                    Value::Text("WAS_NULL".to_owned())
                ],
                vec![
                    Value::Text("AI".to_owned()),
                    Value::Int(1),
                    Value::Text("default_req".to_owned())
                ],
                vec![
                    Value::Text("BI".to_owned()),
                    Value::Int(0),
                    Value::Text("x".to_owned())
                ],
                vec![
                    Value::Text("AI".to_owned()),
                    Value::Int(50),
                    Value::Text("x".to_owned())
                ],
                vec![
                    Value::Text("AU".to_owned()),
                    Value::Int(1),
                    Value::Text("default_req".to_owned())
                ],
            ]
        );
    });
}

#[test]
fn m1_upsert_replace_ignore_multidml_views_truncate_fk_all_backends() {
    for_all_backends("dml_matrix", |s, _b| {
        exec_ok(
            s,
            "CREATE TABLE parent (id INT PRIMARY KEY, v VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            s,
            "CREATE TABLE child (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES parent(id) ON DELETE CASCADE)",
        );
        exec_ok(s, "CREATE TABLE other (id INT PRIMARY KEY, flag INT)");
        exec_ok(
            s,
            "CREATE TABLE trace (seq INT PRIMARY KEY AUTO_INCREMENT, ev VARCHAR(32), id INT, v VARCHAR(32))",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_bi BEFORE INSERT ON parent FOR EACH ROW
             BEGIN
               IF NEW.v = 'boom' THEN
                 SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'fatal signal';
               END IF;
               INSERT INTO trace (ev, id, v) VALUES ('BI', NEW.id, NEW.v);
             END",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_ai AFTER INSERT ON parent FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('AI', NEW.id, NEW.v)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_bu BEFORE UPDATE ON parent FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('BU', NEW.id, NEW.v)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_au AFTER UPDATE ON parent FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('AU', NEW.id, NEW.v)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_bd BEFORE DELETE ON parent FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('BD', OLD.id, OLD.v)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER p_ad AFTER DELETE ON parent FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('AD', OLD.id, OLD.v)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER c_bd BEFORE DELETE ON child FOR EACH ROW INSERT INTO trace (ev, id, v) VALUES ('CBD', OLD.id, 'child')",
        );

        // 1. ON DUPLICATE KEY UPDATE: new row -> BI, AI; conflict -> BI, BU, AU.
        exec_ok(
            s,
            "INSERT INTO parent VALUES (1, 'one') ON DUPLICATE KEY UPDATE v = 'dup'",
        );
        exec_ok(
            s,
            "INSERT INTO parent VALUES (1, 'ignored') ON DUPLICATE KEY UPDATE v = 'two'",
        );
        // 2. REPLACE: BI, BD, AD, AI.
        exec_ok(s, "REPLACE INTO parent VALUES (1, 'rep')");
        // 3. INSERT IGNORE ignores duplicate key, does NOT ignore SIGNAL.
        exec_ok(
            s,
            "INSERT IGNORE INTO parent VALUES (1, 'dup_ignored'), (2, 'two_ins')",
        );
        assert_err_code(s, "INSERT IGNORE INTO parent VALUES (3, 'boom')", 1644);
        // 4. INSERT ... SELECT.
        exec_ok(s, "INSERT INTO other VALUES (2, 1), (4, 1)");
        exec_ok(
            s,
            "INSERT INTO parent SELECT id, 'sel' FROM other WHERE id = 4",
        );
        // 5. Multi-table UPDATE and DELETE.
        exec_ok(
            s,
            "UPDATE parent p JOIN other o ON p.id = o.id SET p.v = 'mu' WHERE o.flag = 1",
        );
        exec_ok(
            s,
            "DELETE p FROM parent p JOIN other o ON p.id = o.id WHERE o.id = 4",
        );
        // 6. Updatable view fires base triggers and checks post-BEFORE INSERT + 1442 guard via view.
        exec_ok(
            s,
            "CREATE VIEW vp AS SELECT id, v FROM parent WHERE id >= 1 WITH CHECK OPTION",
        );
        exec_ok(s, "INSERT INTO vp VALUES (5, 'via_view')");
        exec_ok(s, "UPDATE vp SET v = 'via_view_u' WHERE id = 5");
        exec_ok(s, "DELETE FROM vp WHERE id = 5");
        // 7. FK cascade does NOT fire child trigger!
        exec_ok(s, "INSERT INTO child VALUES (10, 1)");
        exec_ok(s, "DELETE FROM parent WHERE id = 1");
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM child"),
            Value::BigInt(0)
        );
        // 8. TRUNCATE blocked while referenced by FK (1701); with foreign_key_checks=0 preserves triggers and does NOT fire DELETE triggers.
        assert_err_code(s, "TRUNCATE TABLE parent", 1701);
        let before_trunc = query_scalar(s, "SELECT COUNT(*) FROM trace");
        exec_ok(s, "SET foreign_key_checks = 0");
        exec_ok(s, "TRUNCATE TABLE parent");
        exec_ok(s, "SET foreign_key_checks = 1");
        assert_eq!(query_scalar(s, "SELECT COUNT(*) FROM trace"), before_trunc);
        exec_ok(s, "INSERT INTO parent VALUES (9, 'post_trunc')");

        let evs: Vec<String> = query_rows(s, "SELECT ev FROM trace ORDER BY seq")
            .into_iter()
            .map(|r| match &r[0] {
                Value::Text(t) => t.clone(),
                o => o.to_string(),
            })
            .collect();
        assert!(
            !evs.iter().any(|e| e == "CBD"),
            "FK cascade must not fire child trigger: {evs:?}"
        );
        assert_eq!(
            evs,
            vec![
                "BI", "AI", // upsert insert
                "BI", "BU", "AU", // upsert conflict
                "BI", "BD", "AD", "AI", // replace
                "BI", "BI", "AI", // insert ignore (row 1 conflicts after BI; row 2 inserts)
                "BI", "AI", // insert select (4)
                "BU", "AU", "BU", "AU", // multi-update (2, 4)
                "BD", "AD", // multi-delete (4)
                "BI", "AI", "BU", "AU", "BD", "AD", // view I/U/D (5)
                "BD", "AD", // delete parent(1) with FK cascade
                "BI", "AI", // post-truncate insert (9)
            ],
            "evs={evs:?}"
        );
    });
}

#[test]
fn m1_pr22_gen_cols_and_fulltext_integration_all_backends() {
    for_all_backends("pr22_integration", |s, _b| {
        exec_ok(
            s,
            "CREATE TABLE articles (
                id INT PRIMARY KEY,
                title VARCHAR(128) NOT NULL,
                price INT NOT NULL,
                tax INT AS (price * 2) VIRTUAL,
                stored_total INT AS (price + tax) STORED,
                FULLTEXT KEY ft_title (title)
            )",
        );
        exec_ok(
            s,
            "CREATE TABLE outbox (id INT PRIMARY KEY AUTO_INCREMENT, tot INT, tax_v INT)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER bi_art BEFORE INSERT ON articles FOR EACH ROW
             BEGIN
               SET NEW.title = CONCAT(NEW.title, ' quantum');
               SET NEW.price = NEW.price + 5;
             END",
        );
        exec_ok(
            s,
            "CREATE TRIGGER ai_art AFTER INSERT ON articles FOR EACH ROW
             INSERT INTO outbox (tot, tax_v) VALUES (NEW.stored_total, NEW.tax)",
        );
        // Attempting to write generated column in trigger fails with 3105 at CREATE TRIGGER time.
        assert_err_code(
            s,
            "CREATE TRIGGER bi_bad BEFORE INSERT ON articles FOR EACH ROW SET NEW.tax = 99",
            3105,
        );

        exec_ok(
            s,
            "INSERT INTO articles (id, title, price) VALUES (1, 'hello', 10)",
        );
        // price became 15 -> tax = 30, stored_total = 45.
        assert_eq!(
            query_rows(
                s,
                "SELECT price, tax, stored_total FROM articles WHERE id = 1"
            ),
            vec![vec![Value::Int(15), Value::Int(30), Value::Int(45)]]
        );
        assert_eq!(
            query_rows(s, "SELECT tot, tax_v FROM outbox"),
            vec![vec![Value::Int(45), Value::Int(30)]]
        );
        // FULLTEXT indexed the post-BEFORE INSERT text!
        assert_eq!(
            query_scalar(
                s,
                "SELECT COUNT(*) FROM articles WHERE MATCH(title) AGAINST('quantum')"
            ),
            Value::BigInt(1)
        );
    });
}

#[test]
fn m1_atomic_rollback_on_signal_all_backends() {
    for_all_backends("atomic_rollback", |s, _b| {
        exec_ok(s, "CREATE TABLE t (id INT PRIMARY KEY, v INT NOT NULL)");
        exec_ok(
            s,
            "CREATE TABLE audit (id INT PRIMARY KEY AUTO_INCREMENT, tid INT)",
        );
        exec_ok(
            s,
            "CREATE TRIGGER ai_t AFTER INSERT ON t FOR EACH ROW
            BEGIN
              INSERT INTO audit (tid) VALUES (NEW.id);
              IF NEW.v < 0 THEN
                SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'abort after audit';
              END IF;
            END",
        );

        // Autocommit multi-row INSERT: row 1 succeeds + writes audit, row 2 signals -> BOTH rolled back!
        assert_err_code(s, "INSERT INTO t VALUES (1, 10), (2, -1)", 1644);
        assert_eq!(query_scalar(s, "SELECT COUNT(*) FROM t"), Value::BigInt(0));
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM audit"),
            Value::BigInt(0)
        );

        // Explicit transaction: prior statement stays intact, failing statement rolls back atomically.
        exec_ok(s, "BEGIN");
        exec_ok(s, "INSERT INTO t VALUES (10, 100)");
        assert_err_code(s, "INSERT INTO t VALUES (11, -5)", 1644);
        assert_eq!(query_scalar(s, "SELECT COUNT(*) FROM t"), Value::BigInt(1));
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM audit"),
            Value::BigInt(1)
        );
        exec_ok(s, "COMMIT");
        assert_eq!(query_scalar(s, "SELECT COUNT(*) FROM t"), Value::BigInt(1));
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM audit"),
            Value::BigInt(1)
        );
    });
}

#[test]
fn m1_error_codes_guards_and_recursion_cap() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE DATABASE otherdb");
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut s, "CREATE TABLE r (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut s, "CREATE VIEW v_t AS SELECT id, v FROM t");

    exec_ok(
        &mut s,
        "CREATE TRIGGER tr_a BEFORE INSERT ON t FOR EACH ROW SET NEW.v = COALESCE(NEW.v, 1)",
    );
    // 1359 duplicate CI trigger name.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER TR_A BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 2",
        1359,
    );
    // 1360 missing trigger on DROP.
    assert_err_code(&mut s, "DROP TRIGGER no_such", 1360);
    // 1362 SET OLD.col and SET NEW.col in AFTER.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_o BEFORE UPDATE ON t FOR EACH ROW SET OLD.v = 1",
        1362,
    );
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_an AFTER INSERT ON t FOR EACH ROW SET NEW.v = 1",
        1362,
    );
    // 1363 OLD in INSERT and NEW in DELETE.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_oi BEFORE INSERT ON t FOR EACH ROW SET @x = OLD.v",
        1363,
    );
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_nd BEFORE DELETE ON t FOR EACH ROW SET @x = NEW.v",
        1363,
    );
    // 1422 DDL & tx-control inside trigger.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_ddl AFTER INSERT ON t FOR EACH ROW CREATE TABLE x (id INT)",
        1422,
    );
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_tx AFTER INSERT ON t FOR EACH ROW COMMIT",
        1422,
    );
    // 1435 cross-DB trigger schema mismatch.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER otherdb.tr_x BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1",
        1435,
    );
    // 1347 trigger on view.
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_v BEFORE INSERT ON v_t FOR EACH ROW SET NEW.v = 1",
        1347,
    );
    // 1295 PREPARE CREATE/DROP TRIGGER (via binary prepare API).
    let p1 = s
        .prepare_statement("CREATE TRIGGER tr_p BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1")
        .expect_err("expected 1295 for PREPARE CREATE TRIGGER");
    assert_eq!(p1.errno, 1295, "{p1:?}");
    let p2 = s
        .prepare_statement("DROP TRIGGER tr_a")
        .expect_err("expected 1295 for PREPARE DROP TRIGGER");
    assert_eq!(p2.errno, 1295, "{p2:?}");
    // 1442 self-mutation directly and via updatable view.
    exec_ok(
        &mut s,
        "CREATE TRIGGER tr_self AFTER INSERT ON t FOR EACH ROW INSERT INTO t VALUES (NEW.id + 1, 1)",
    );
    assert_err_code(&mut s, "INSERT INTO t VALUES (1, 1)", 1442);
    exec_ok(&mut s, "DROP TRIGGER tr_self");
    exec_ok(
        &mut s,
        "CREATE TRIGGER tr_self_v AFTER INSERT ON t FOR EACH ROW INSERT INTO v_t VALUES (NEW.id + 1, 1)",
    );
    assert_err_code(&mut s, "INSERT INTO t VALUES (1, 1)", 1442);
    exec_ok(&mut s, "DROP TRIGGER tr_self_v");
    // 1290 super_read_only blocks CREATE/DROP TRIGGER even on embedded/SUPER session.
    exec_ok(&mut s, "SET GLOBAL super_read_only = ON");
    assert_err_code(&mut s, "DROP TRIGGER tr_a", 1290);
    assert_err_code(
        &mut s,
        "CREATE TRIGGER tr_ro BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1",
        1290,
    );
    exec_ok(&mut s, "SET GLOBAL super_read_only = OFF");
    exec_ok(&mut s, "SET GLOBAL read_only = OFF");

    // Recursion cap (MAX_TRIGGER_DEPTH = 16).
    let mut prev = String::from("chain_0");
    exec_ok(&mut s, "CREATE TABLE chain_0 (id INT PRIMARY KEY)");
    for i in 1..=18 {
        let cur = format!("chain_{i}");
        exec_ok(&mut s, &format!("CREATE TABLE {cur} (id INT PRIMARY KEY)"));
        exec_ok(
            &mut s,
            &format!(
                "CREATE TRIGGER ai_{prev} AFTER INSERT ON {prev} FOR EACH ROW INSERT INTO {cur} VALUES (NEW.id)"
            ),
        );
        prev = cur;
    }
    let err = s
        .execute_one("INSERT INTO chain_0 VALUES (1)")
        .expect_err("recursion cap must trip");
    assert!(
        err.message.to_ascii_lowercase().contains("depth"),
        "{err:?}"
    );
}

#[test]
fn m1_definer_privileges_show_and_info_schema_filtering() {
    let dir = TempDirGuard::new("definer_privs");
    let sc = SharedCatalog::open(dir.path()).unwrap();
    let acct = AccountStore::new_in_memory("root", "Root#1234").unwrap();
    let rt = RuntimeConfig::new_in_memory();
    let root_cfg = SessionConfig {
        current_user: Some("root".to_owned()),
        current_host: "127.0.0.1".to_owned(),
        ..SessionConfig::default()
    };
    let mut root = Session::with_shared_catalog(root_cfg, sc.clone())
        .with_account_store(acct.clone())
        .with_runtime_config(rt.clone());

    exec_ok(&mut root, "CREATE DATABASE app");
    exec_ok(&mut root, "USE app");
    exec_ok(
        &mut root,
        "CREATE TABLE orders (id INT PRIMARY KEY, amt INT)",
    );
    exec_ok(
        &mut root,
        "CREATE TABLE secret_audit (seq INT PRIMARY KEY AUTO_INCREMENT, oid INT)",
    );
    exec_ok(
        &mut root,
        "CREATE USER 'app_u'@'%' IDENTIFIED BY 'App#1234'",
    );
    exec_ok(
        &mut root,
        "GRANT SELECT, INSERT ON app.orders TO 'app_u'@'%'",
    );
    exec_ok(
        &mut root,
        "CREATE USER 'trig_u'@'%' IDENTIFIED BY 'Trig#1234'",
    );
    exec_ok(
        &mut root,
        "GRANT SELECT, INSERT, TRIGGER ON app.orders TO 'trig_u'@'%'",
    );
    exec_ok(
        &mut root,
        "CREATE USER 'ghost'@'%' IDENTIFIED BY 'Ghost#123'",
    );

    // root (bootstrap account at '127.0.0.1') creates DEFINER='root'@'127.0.0.1' trigger writing restricted secret_audit.
    exec_ok(
        &mut root,
        "CREATE DEFINER = 'root'@'127.0.0.1' TRIGGER ai_orders AFTER INSERT ON orders FOR EACH ROW
         INSERT INTO secret_audit (oid) VALUES (NEW.id)",
    );

    let app_cfg = SessionConfig {
        current_user: Some("app_u".to_owned()),
        current_host: "%".to_owned(),
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut app = Session::with_shared_catalog(app_cfg, sc.clone())
        .with_account_store(acct.clone())
        .with_runtime_config(rt.clone());

    // app_u inserts into orders; trigger runs as root and populates secret_audit!
    exec_ok(&mut app, "INSERT INTO orders VALUES (7, 42)");
    assert_eq!(
        query_scalar(&mut root, "SELECT oid FROM secret_audit"),
        Value::Int(7)
    );
    // app_u cannot see triggers (lacks TRIGGER privilege) in SHOW TRIGGERS or INFORMATION_SCHEMA.TRIGGERS.
    assert!(query_rows(&mut app, "SHOW TRIGGERS FROM app").is_empty());
    assert!(
        query_rows(
            &mut app,
            "SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS"
        )
        .is_empty()
    );
    // app_u cannot CREATE/DROP TRIGGER (1142).
    assert_err_code(
        &mut app,
        "CREATE TRIGGER x_t BEFORE INSERT ON orders FOR EACH ROW SET NEW.amt = 1",
        1142,
    );

    // trig_u has TRIGGER on orders, can see SHOW TRIGGERS, cannot spoof DEFINER != CURRENT_USER (1227).
    let trig_cfg = SessionConfig {
        current_user: Some("trig_u".to_owned()),
        current_host: "%".to_owned(),
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut trig = Session::with_shared_catalog(trig_cfg, sc.clone())
        .with_account_store(acct.clone())
        .with_runtime_config(rt.clone());
    // MySQL 8.4: SHOW TRIGGERS LIKE matches Table name ('orders'), not Trigger name.
    assert_eq!(
        query_rows(&mut trig, "SHOW TRIGGERS FROM app LIKE 'ord%'").len(),
        1
    );
    assert!(query_rows(&mut trig, "SHOW TRIGGERS FROM app LIKE 'ai_%'").is_empty());
    assert_eq!(
        query_rows(
            &mut trig,
            "SHOW TRIGGERS FROM app WHERE `Trigger` = 'ai_orders'"
        )
        .len(),
        1
    );
    assert_eq!(
        query_rows(
            &mut trig,
            "SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS"
        )
        .len(),
        1
    );
    assert_err_code(
        &mut trig,
        "CREATE DEFINER = 'root'@'127.0.0.1' TRIGGER spoof BEFORE INSERT ON orders FOR EACH ROW SET NEW.amt = 1",
        1227,
    );
    // SHOW GRANTS preserves ALL PRIVILEGES for root and prints TRIGGER explicitly for trig_u.
    let root_grants = format!(
        "{:?}",
        query_rows(&mut root, "SHOW GRANTS FOR 'root'@'127.0.0.1'")
    );
    assert!(root_grants.contains("ALL PRIVILEGES"), "{root_grants}");
    let trig_grants = format!(
        "{:?}",
        query_rows(&mut trig, "SHOW GRANTS FOR 'trig_u'@'%'")
    );
    assert!(trig_grants.contains("TRIGGER"), "{trig_grants}");

    // Non-SUPER trig_u is blocked by read_only = ON (1290), while SUPER root is allowed.
    exec_ok(&mut root, "GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    exec_ok(&mut root, "SET GLOBAL read_only = ON");
    assert_err_code(
        &mut trig,
        "CREATE TRIGGER ro_t BEFORE INSERT ON orders FOR EACH ROW SET NEW.amt = 1",
        1290,
    );
    exec_ok(&mut root, "SET GLOBAL read_only = OFF");

    // REVOKE TRIGGER hides triggers from trig_u.
    exec_ok(&mut root, "REVOKE TRIGGER ON app.orders FROM 'trig_u'@'%'");
    assert!(query_rows(&mut trig, "SHOW TRIGGERS FROM app").is_empty());

    // SHOW CREATE TRIGGER & SHOW TRIGGERS column counts (6 and 11).
    let (sc_cols, sc_rows) = query_cols_and_rows(&mut root, "SHOW CREATE TRIGGER ai_orders");
    assert_eq!(sc_cols.len(), 6, "{sc_cols:?}");
    assert_eq!(sc_rows.len(), 1);
    let (st_cols, st_rows) =
        query_cols_and_rows(&mut root, "SHOW TRIGGERS FROM app WHERE `Table` = 'orders'");
    assert_eq!(st_cols.len(), 11, "{st_cols:?}");
    assert_eq!(st_rows.len(), 1);
    let (is_cols, _) = query_cols_and_rows(&mut root, "SELECT * FROM INFORMATION_SCHEMA.TRIGGERS");
    assert_eq!(is_cols.len(), 22, "{is_cols:?}");

    // Dropped DEFINER -> 1449 on execution.
    exec_ok(
        &mut root,
        "CREATE DEFINER = 'ghost'@'%' TRIGGER bi_ghost BEFORE INSERT ON orders FOR EACH ROW SET NEW.amt = NEW.amt",
    );
    exec_ok(&mut root, "DROP USER 'ghost'@'%'");
    assert_err_code(&mut app, "INSERT INTO orders VALUES (8, 10)", 1449);
}

#[test]
fn m1_ddl_lifecycle_v11_upgrade_and_dump_import_roundtrip() {
    let dir = TempDirGuard::new("ddl_v11_dump");
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE legacy (id INT PRIMARY KEY, name VARCHAR(32))",
        );
        exec_ok(&mut s, "INSERT INTO legacy VALUES (1, 'old')");
        s.flush().unwrap();
    }
    // Downgrade catalog page from V12 -> V11 (ext_section_count = 0u32 unchanged) and reopen!
    {
        let db_path = dir.path().join(DB_FILE_NAME);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db_path)
            .unwrap();
        let total_pages = (f.metadata().unwrap().len() / (PAGE_SIZE as u64)) as u32;
        let mut sb_buf = [0u8; PAGE_SIZE];
        f.read_exact(&mut sb_buf).unwrap();
        let sb = Superblock::decode_and_verify(&sb_buf, total_pages).unwrap();
        let cat_pid = sb.catalog_root_page;
        let cat_off = u64::from(cat_pid) * (PAGE_SIZE as u64);
        f.seek(SeekFrom::Start(cat_off)).unwrap();
        let mut cat_page = [0u8; PAGE_SIZE];
        f.read_exact(&mut cat_page).unwrap();
        let hdr = PageHeader::decode(&cat_page, cat_pid).unwrap();
        let old_len = hdr.aux0 as usize;
        let payload = &mut cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 12);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes());
        payload[0..4].copy_from_slice(&11u32.to_le_bytes());
        stamp_page_checksum(&mut cat_page);
        f.seek(SeekFrom::Start(cat_off)).unwrap();
        f.write_all(&cat_page).unwrap();
        f.sync_all().unwrap();
    }

    let dump_sql = {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_scalar(&mut s, "SELECT name FROM legacy WHERE id = 1"),
            Value::Text("old".to_owned())
        );
        exec_ok(&mut s, "CREATE DATABASE other");
        exec_ok(
            &mut s,
            "CREATE TABLE log (seq INT PRIMARY KEY AUTO_INCREMENT, msg VARCHAR(64))",
        );
        exec_ok(
            &mut s,
            "CREATE TRIGGER bi_leg BEFORE INSERT ON legacy FOR EACH ROW SET NEW.name = CONCAT('t:', NEW.name)",
        );
        exec_ok(
            &mut s,
            "CREATE TRIGGER ai_leg AFTER INSERT ON legacy FOR EACH ROW INSERT INTO log (msg) VALUES (NEW.name)",
        );
        // Same-DB RENAME updates trigger's table_name; cross-DB move fails with 1435.
        assert_err_code(&mut s, "RENAME TABLE legacy TO other.legacy_moved", 1435);
        exec_ok(&mut s, "RENAME TABLE legacy TO legacy2");
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT EVENT_OBJECT_TABLE FROM INFORMATION_SCHEMA.TRIGGERS WHERE TRIGGER_NAME = 'bi_leg'"
            ),
            Value::Text("legacy2".to_owned())
        );
        exec_ok(&mut s, "ALTER TABLE legacy2 RENAME TO legacy3");
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT EVENT_OBJECT_TABLE FROM INFORMATION_SCHEMA.TRIGGERS WHERE TRIGGER_NAME = 'bi_leg'"
            ),
            Value::Text("legacy3".to_owned())
        );
        s.flush().unwrap();
        s.with_catalog_mut(export_logical_sql).unwrap()
    };

    // Reopen persistent DB to verify V12 TLV 0x0010 round-trip persistence.
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(&mut s, "INSERT INTO legacy3 VALUES (2, 'reopened')");
        assert_eq!(
            query_scalar(&mut s, "SELECT name FROM legacy3 WHERE id = 2"),
            Value::Text("t:reopened".to_owned())
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT msg FROM log"),
            Value::Text("t:reopened".to_owned())
        );
        // DROP TABLE cascades attached triggers; DROP DATABASE cascades DB triggers.
        exec_ok(&mut s, "CREATE TABLE other.ot (id INT PRIMARY KEY)");
        exec_ok(
            &mut s,
            "CREATE TRIGGER other.bi_ot BEFORE INSERT ON other.ot FOR EACH ROW SET @ot = NEW.id",
        );
        exec_ok(&mut s, "DROP DATABASE other");
        assert!(
            query_rows(
                &mut s,
                "SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS WHERE TRIGGER_NAME = 'bi_ot'"
            )
            .is_empty()
        );
        exec_ok(&mut s, "DROP TABLE legacy3");
        assert!(
            query_rows(
                &mut s,
                "SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS WHERE TRIGGER_NAME = 'bi_leg'"
            )
            .is_empty()
        );
    }

    // Logical dump/import round-trip preserves triggers and behavior.
    let mut fresh = Session::new();
    let report = import_logical_sql(&mut fresh, &dump_sql).expect("import logical SQL");
    assert!(report.statements_executed > 0);
    exec_ok(&mut fresh, "INSERT INTO legacy3 VALUES (3, 'imported')");
    assert_eq!(
        query_scalar(&mut fresh, "SELECT name FROM legacy3 WHERE id = 3"),
        Value::Text("t:imported".to_owned())
    );
    assert_eq!(
        query_scalar(&mut fresh, "SELECT msg FROM log"),
        Value::Text("t:imported".to_owned())
    );
}

#[test]
fn m1_load_data_update_indexes_and_indirect_1442() {
    let dir = TempDirGuard::new("load_data_idx_1442");
    let priv_dir = dir.path().join("secure_files");
    fs::create_dir_all(&priv_dir).unwrap();
    fs::write(priv_dir.join("rows.csv"), "1,alpha\n2,beta\n").unwrap();

    let mut server_cfg = ServerConfig::new(0, "root", "Root#1234", "default");
    server_cfg.secure_file_priv = Some(priv_dir.clone());
    let rt = RuntimeConfig::from_server_config(&server_cfg, None, None).unwrap();
    let mut s = Session::new().with_runtime_config(rt);
    exec_ok(
        &mut s,
        "CREATE TABLE docs (
            id INT PRIMARY KEY,
            body VARCHAR(128) NOT NULL,
            len_v INT AS (CHAR_LENGTH(body)) VIRTUAL,
            len_s INT AS (CHAR_LENGTH(body)) STORED,
            KEY idx_pref (body(4)),
            KEY idx_low ((LOWER(LEFT(body, 32)))),
            FULLTEXT KEY ft_body (body)
        )",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE ld_log (seq INT PRIMARY KEY AUTO_INCREMENT, did INT, b VARCHAR(128))",
    );
    exec_ok(
        &mut s,
        "CREATE TRIGGER bi_docs BEFORE INSERT ON docs FOR EACH ROW SET NEW.body = CONCAT(NEW.body, ' nebula')",
    );
    exec_ok(
        &mut s,
        "CREATE TRIGGER ai_docs AFTER INSERT ON docs FOR EACH ROW INSERT INTO ld_log (did, b) VALUES (NEW.id, NEW.body)",
    );
    exec_ok(
        &mut s,
        "CREATE TRIGGER bu_docs BEFORE UPDATE ON docs FOR EACH ROW SET NEW.body = CONCAT(NEW.body, ' pulsar')",
    );

    exec_ok(
        &mut s,
        "LOAD DATA INFILE 'rows.csv' INTO TABLE docs FIELDS TERMINATED BY ','",
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, body, len_v, len_s FROM docs ORDER BY id"
        ),
        vec![
            vec![
                Value::Int(1),
                Value::Text("alpha nebula".to_owned()),
                Value::Int(12),
                Value::Int(12)
            ],
            vec![
                Value::Int(2),
                Value::Text("beta nebula".to_owned()),
                Value::Int(11),
                Value::Int(11)
            ],
        ]
    );
    assert_eq!(
        query_rows(&mut s, "SELECT did FROM ld_log ORDER BY seq").len(),
        2
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM docs WHERE MATCH(body) AGAINST('nebula')"
        ),
        Value::BigInt(2)
    );

    // BEFORE UPDATE updates FULLTEXT, generated columns, prefix & functional indexes.
    exec_ok(&mut s, "UPDATE docs SET body = 'gamma' WHERE id = 1");
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM docs WHERE MATCH(body) AGAINST('nebula')"
        ),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM docs WHERE MATCH(body) AGAINST('pulsar')"
        ),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT id FROM docs WHERE LOWER(LEFT(body, 32)) = 'gamma pulsar'"
        ),
        Value::Int(1)
    );
    assert_eq!(
        query_rows(&mut s, "SELECT len_v, len_s FROM docs WHERE id = 1"),
        vec![vec![Value::Int(12), Value::Int(12)]]
    );

    // Indirect 1442: trigger on a updates b, trigger on b updates a -> 1442.
    exec_ok(&mut s, "CREATE TABLE a (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut s, "CREATE TABLE b (id INT PRIMARY KEY, v INT)");
    exec_ok(
        &mut s,
        "CREATE TRIGGER ai_a AFTER INSERT ON a FOR EACH ROW INSERT INTO b VALUES (NEW.id, NEW.v)",
    );
    exec_ok(
        &mut s,
        "CREATE TRIGGER ai_b AFTER INSERT ON b FOR EACH ROW UPDATE a SET v = 99 WHERE id = NEW.id",
    );
    assert_err_code(&mut s, "INSERT INTO a VALUES (1, 1)", 1442);

    // Multi-table DML 1442: trigger on m1 runs multi-table DELETE touching m1.
    exec_ok(&mut s, "CREATE TABLE m1 (id INT PRIMARY KEY)");
    exec_ok(&mut s, "CREATE TABLE m2 (id INT PRIMARY KEY)");
    exec_ok(
        &mut s,
        "CREATE TRIGGER ai_m1 AFTER INSERT ON m1 FOR EACH ROW DELETE m1 FROM m1 JOIN m2 ON m1.id = m2.id",
    );
    assert_err_code(&mut s, "INSERT INTO m1 VALUES (1)", 1442);
}
