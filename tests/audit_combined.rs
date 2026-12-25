//! Network locks, generated columns, indexes, full-text search and triggers together with the
//! concurrency and access-path machinery.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsql::auth::AccountStore;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_combined_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config() -> SessionConfig {
    SessionConfig {
        database: Some("app".to_owned()),
        lock_wait_timeout_ms: 500,
        metadata_lock_wait_timeout_secs: 1,
        ..SessionConfig::default()
    }
}

fn session(sc: &SharedCatalog) -> Session {
    Session::with_shared_catalog(config(), sc.clone())
}

fn exec(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

fn all(s: &mut Session, sqls: &[&str]) {
    for sql in sqls {
        exec(s, sql);
    }
}

fn errno(s: &mut Session, sql: &str) -> u16 {
    match s.execute_one(sql) {
        Ok(out) => panic!("{sql}: succeeded with {out:?}"),
        Err(e) => e.errno,
    }
}

/// Rows as text, `NULL` for SQL null.
fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows.iter()
        .map(|row| row.iter().map(text).collect::<Vec<_>>().join(","))
        .collect()
}

fn text(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_owned(),
        Value::Int(v) => v.to_string(),
        Value::BigInt(v) => v.to_string(),
        Value::Text(v) => v.clone(),
        other => format!("{other:?}"),
    }
}

/// Runs a scenario on the in-memory and on the persistent catalog.
fn on_both_catalogs(scenario: impl Fn(&SharedCatalog)) {
    let sc = SharedCatalog::new();
    all(&mut session(&sc), &["CREATE DATABASE IF NOT EXISTS app"]);
    scenario(&sc);
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    all(&mut session(&sc), &["CREATE DATABASE IF NOT EXISTS app"]);
    scenario(&sc);
}

#[test]
fn a_statement_with_triggers_keeps_the_table_definition_until_commit() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, v INT)",
                "CREATE TABLE log (n INT)",
                "CREATE TRIGGER ai AFTER INSERT ON t FOR EACH ROW BEGIN
                   INSERT INTO log VALUES (NEW.id); INSERT INTO log VALUES (NEW.v); END",
                "BEGIN",
                "INSERT INTO t VALUES (1, 2)",
            ],
        );
        assert_eq!(errno(&mut session(sc), "DROP TABLE t"), 1205);
        all(&mut a, &["COMMIT"]);
        assert_eq!(rows(&mut a, "SELECT n FROM log ORDER BY n"), ["1", "2"]);
        all(&mut session(sc), &["DROP TABLE t"]);
    });
}

#[test]
fn upsert_and_join_update_with_triggers_set_on_update_columns() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT,
                   ts TIMESTAMP NOT NULL DEFAULT '2000-01-01' ON UPDATE CURRENT_TIMESTAMP)",
                "CREATE TABLE s (id INT PRIMARY KEY)",
                "CREATE TRIGGER bu BEFORE UPDATE ON t FOR EACH ROW SET NEW.a = NEW.a",
                "INSERT INTO t (id, a) VALUES (1, 1), (2, 2)",
                "INSERT INTO s VALUES (2)",
                "INSERT INTO t (id, a) VALUES (1, 9) ON DUPLICATE KEY UPDATE a = 9",
                "UPDATE t JOIN s ON s.id = t.id SET t.a = 8",
            ],
        );
        assert_eq!(
            rows(&mut a, "SELECT id, a, ts > '2001-01-01' FROM t ORDER BY id"),
            ["1,9,1", "2,8,1"]
        );
    });
}

// Audit row 14.
#[test]
fn lock_tables_commits_even_when_it_fails_and_locks_by_alias() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "BEGIN",
                "INSERT INTO t VALUES (1)",
            ],
        );
        assert_eq!(errno(&mut a, "LOCK TABLES missing READ"), 1146);
        all(&mut a, &["ROLLBACK"]);
        assert_eq!(rows(&mut a, "SELECT id FROM t"), ["1"]);

        all(&mut a, &["LOCK TABLES t READ"]);
        assert_eq!(errno(&mut a, "LOCK TABLES missing READ"), 1146);
        // The failed statement released the earlier lock.
        all(&mut session(sc), &["INSERT INTO t VALUES (2)"]);

        all(&mut a, &["LOCK TABLES t AS r READ, t AS w WRITE"]);
        rows(&mut a, "SELECT id FROM t AS r");
        assert_eq!(errno(&mut a, "SELECT id FROM t"), 1100);
        assert_eq!(errno(&mut a, "SELECT id FROM t AS other"), 1100);
        assert_eq!(errno(&mut a, "DELETE FROM r USING t AS r"), 1099);
        all(&mut a, &["UNLOCK TABLES"]);
    });
}

// Audit row 14.
#[test]
fn foreign_key_ddl_locks_the_parent_in_the_child_database() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE DATABASE other",
                "CREATE TABLE app.parent (id INT PRIMARY KEY)",
                "CREATE TABLE other.parent (id INT PRIMARY KEY)",
                "CREATE TABLE other.child (id INT PRIMARY KEY, p INT)",
                "LOCK TABLES other.parent WRITE",
            ],
        );
        let mut b = session(sc);
        for sql in [
            "ALTER TABLE other.child ADD FOREIGN KEY (p) REFERENCES parent (id)",
            "CREATE TABLE other.child2 (p INT, FOREIGN KEY (p) REFERENCES parent (id))",
        ] {
            assert_eq!(errno(&mut b, sql), 1205, "{sql}");
        }
        all(&mut a, &["UNLOCK TABLES"]);
    });
}

// Audit row 15.
#[test]
fn update_by_key_checks_functional_unique_indexes() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE u (id INT PRIMARY KEY, email VARCHAR(40), UNIQUE KEY f ((LOWER(email))))",
                "CREATE TABLE p (id INT PRIMARY KEY, email VARCHAR(40), UNIQUE KEY f (email(3)))",
                "INSERT INTO u VALUES (1, 'ann'), (2, 'bob')",
                "INSERT INTO p VALUES (1, 'annie'), (2, 'bobby')",
            ],
        );
        assert_eq!(
            errno(&mut a, "UPDATE u SET email = 'ANN' WHERE id = 2"),
            1062
        );
        assert_eq!(
            errno(&mut a, "UPDATE p SET email = 'annex' WHERE id = 2"),
            1062
        );
        all(&mut a, &["BEGIN"]);
        assert_eq!(
            errno(&mut a, "UPDATE u SET email = 'Ann' WHERE id = 2"),
            1062
        );
        all(&mut a, &["ROLLBACK"]);
        all(&mut a, &["UPDATE u SET email = 'cy' WHERE id = 2"]);
        all(&mut a, &["INSERT INTO u VALUES (3, 'BOB')"]);
    });
}

// Audit row 16.
#[test]
fn match_in_dml_reads_the_named_database() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE DATABASE other",
                "CREATE TABLE app.d (id INT PRIMARY KEY, body TEXT, FULLTEXT (body))",
                "CREATE TABLE other.d (id INT PRIMARY KEY, body TEXT, FULLTEXT (body))",
                "INSERT INTO app.d VALUES (1, 'apple'), (2, 'melon')",
                "INSERT INTO other.d VALUES (1, 'melon'), (2, 'apple'), (3, 'melon')",
                "UPDATE other.d SET body = 'apple pie' WHERE MATCH (body) AGAINST ('apple')",
            ],
        );
        assert_eq!(
            rows(&mut a, "SELECT id, body FROM other.d ORDER BY id"),
            ["1,melon", "2,apple pie", "3,melon"]
        );
        all(
            &mut a,
            &["DELETE FROM other.d WHERE MATCH (body) AGAINST ('apple')"],
        );
        assert_eq!(
            rows(&mut a, "SELECT id FROM other.d ORDER BY id"),
            ["1", "3"]
        );
        assert_eq!(rows(&mut a, "SELECT id FROM app.d ORDER BY id"), ["1", "2"]);
    });
}

// Audit rows 17 and 18.
#[test]
fn full_text_uses_the_collation_and_boolean_groups() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE d (id INT PRIMARY KEY, body TEXT COLLATE utf8mb4_0900_ai_ci,
                   FULLTEXT (body))",
                "INSERT INTO d VALUES (1, 'café crème'), (2, 'cafe noir'), (3, 'apple banana'),
                   (4, 'apple cherry'), (5, 'apple grape'), (6, 'résumé'), (7, 'plain text')",
            ],
        );
        for (query, mode, ids) in [
            ("cafe", "", "1,2"),
            ("CAFÉ", "", "1,2"),
            ("resume", "", "6"),
            ("+apple +(banana cherry)", " IN BOOLEAN MODE", "3,4"),
            ("+apple -(banana cherry)", " IN BOOLEAN MODE", "5"),
            ("(cafe resume) -noir", " IN BOOLEAN MODE", "1,6"),
        ] {
            let sql = format!(
                "SELECT id FROM d WHERE MATCH (body) AGAINST ('{query}'{mode}) ORDER BY id"
            );
            assert_eq!(rows(&mut a, &sql).join(","), ids, "{sql}");
        }
    });
}

fn user_session(sc: &SharedCatalog, accounts: &AccountStore, user: &str) -> Session {
    let config = SessionConfig {
        current_user: Some(user.to_owned()),
        current_host: "%".to_owned(),
        ..config()
    };
    Session::with_shared_catalog(config, sc.clone()).with_account_store(accounts.clone())
}

// Audit row 19.
#[test]
fn triggers_check_the_definers_access_to_new_and_old() {
    on_both_catalogs(|sc| {
        let accounts = AccountStore::new_in_memory("root", "Root#1234").unwrap();
        let root_config = SessionConfig {
            current_user: Some("root".to_owned()),
            current_host: "127.0.0.1".to_owned(),
            ..config()
        };
        let mut root = Session::with_shared_catalog(root_config, sc.clone())
            .with_account_store(accounts.clone());
        all(
            &mut root,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, secret INT)",
                "CREATE TABLE u (id INT PRIMARY KEY, a INT)",
                "CREATE TABLE log (v INT)",
                "CREATE USER 'low'@'%' IDENTIFIED BY 'Pass#1234'",
                "GRANT TRIGGER, INSERT ON app.t TO 'low'@'%'",
                "GRANT TRIGGER, INSERT ON app.u TO 'low'@'%'",
                "GRANT INSERT ON app.log TO 'low'@'%'",
            ],
        );
        all(
            &mut user_session(sc, &accounts, "low"),
            &[
                "CREATE TRIGGER read_new BEFORE INSERT ON t FOR EACH ROW
                   INSERT INTO log VALUES (NEW.secret)",
                "CREATE TRIGGER set_new BEFORE INSERT ON u FOR EACH ROW SET NEW.a = 5",
            ],
        );
        assert_eq!(errno(&mut root, "INSERT INTO t VALUES (1, 1, 42)"), 1143);
        assert_eq!(errno(&mut root, "INSERT INTO u VALUES (1, 1)"), 1143);
        assert_eq!(rows(&mut root, "SELECT COUNT(*) FROM log"), ["0"]);
        all(
            &mut root,
            &[
                "GRANT SELECT ON app.t TO 'low'@'%'",
                "GRANT UPDATE ON app.u TO 'low'@'%'",
                "INSERT INTO t VALUES (1, 1, 42)",
                "INSERT INTO u VALUES (1, 1)",
            ],
        );
        assert_eq!(rows(&mut root, "SELECT v FROM log"), ["42"]);
        assert_eq!(rows(&mut root, "SELECT a FROM u"), ["5"]);
    });
}

// Audit row 20.
#[test]
fn update_with_triggers_does_not_cascade_to_its_own_table() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE n (id INT PRIMARY KEY, parent INT, v INT,
                   FOREIGN KEY (parent) REFERENCES n (id) ON UPDATE CASCADE ON DELETE CASCADE)",
                "CREATE TRIGGER bu BEFORE UPDATE ON n FOR EACH ROW SET NEW.v = OLD.v + 1",
                "INSERT INTO n VALUES (1, NULL, 0)",
                "INSERT INTO n VALUES (2, 1, 0)",
            ],
        );
        // InnoDB never cascades to the table that the statement changes.
        assert_eq!(errno(&mut a, "UPDATE n SET id = id + 10"), 1451);
        all(
            &mut a,
            &["UPDATE n SET parent = IF(id = 2, NULL, 2) ORDER BY id DESC"],
        );
        assert_eq!(
            rows(&mut a, "SELECT id, parent, v FROM n ORDER BY id"),
            ["1,2,1", "2,NULL,1"]
        );
    });
}

// Audit row 21.
#[test]
fn cascades_fire_no_triggers_and_before_triggers_see_generated_columns() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE n (id INT PRIMARY KEY, parent INT,
                   FOREIGN KEY (parent) REFERENCES n (id) ON DELETE CASCADE)",
                "CREATE TABLE log (msg VARCHAR(60))",
                "CREATE TRIGGER bd BEFORE DELETE ON n FOR EACH ROW
                   INSERT INTO log VALUES (CONCAT('del ', OLD.id))",
                "INSERT INTO n VALUES (1, NULL)",
                "INSERT INTO n VALUES (2, 1)",
                "DELETE FROM n",
                "CREATE TABLE g (id INT PRIMARY KEY, a INT, s INT AS (a * 2) STORED,
                   v INT AS (a * 3) VIRTUAL)",
                "CREATE TRIGGER bi BEFORE INSERT ON g FOR EACH ROW
                   INSERT INTO log VALUES (CONCAT('ins ', IFNULL(NEW.s, 'N'), ' ', IFNULL(NEW.v, 'N')))",
                "CREATE TRIGGER bu BEFORE UPDATE ON g FOR EACH ROW
                   INSERT INTO log VALUES (CONCAT('upd ', OLD.s, ' ', OLD.v, ' ', NEW.s, ' ', NEW.v))",
                "INSERT INTO g (id, a) VALUES (1, 5)",
                "UPDATE g SET a = 7",
                "INSERT INTO g (id, a) VALUES (1, 0) ON DUPLICATE KEY UPDATE a = 9",
            ],
        );
        assert_eq!(rows(&mut a, "SELECT COUNT(*) FROM n"), ["0"]);
        // As MySQL 8.4.9 answers.
        assert_eq!(
            rows(&mut a, "SELECT msg FROM log"),
            [
                "del 1",
                "ins 10 15",
                "upd 10 15 14 21",
                "ins 0 0",
                "upd 14 21 18 27"
            ]
        );
    });
}

// Audit row 22.
#[test]
fn a_trigger_does_not_change_the_error_for_a_join_view() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE l (id INT PRIMARY KEY, v INT)",
                "CREATE TABLE r (id INT PRIMARY KEY, w INT)",
                "CREATE TABLE log (msg INT)",
                "CREATE VIEW j AS SELECT l.id, l.v, r.w FROM l JOIN r ON r.id = l.id",
                "CREATE TRIGGER au AFTER UPDATE ON l FOR EACH ROW INSERT INTO log VALUES (NEW.v)",
                "INSERT INTO l VALUES (1, 1)",
                "INSERT INTO r VALUES (1, 1)",
            ],
        );
        // Writing through a join view is not supported; a trigger on a base table must not change
        // the answer (it was 1146).
        for sql in [
            "UPDATE j SET v = 5 WHERE id = 1",
            "DELETE FROM j WHERE id = 1",
        ] {
            assert_eq!(errno(&mut a, sql), 1288, "{sql}");
        }
    });
}

// Audit row 24.
#[test]
fn a_long_chain_of_triggers_ends_in_an_error() {
    let sc = SharedCatalog::new();
    let mut a = session(&sc);
    const LINKS: usize = 200;
    for i in 0..=LINKS {
        all(&mut a, &[&format!("CREATE TABLE c{i} (id INT)")]);
    }
    for i in 0..LINKS {
        all(
            &mut a,
            &[&format!(
                "CREATE TRIGGER t{i} AFTER INSERT ON c{i} FOR EACH ROW BEGIN
                   IF NEW.id > 0 THEN IF NEW.id > 0 THEN
                   INSERT INTO c{} VALUES (NEW.id + (SELECT COUNT(*) FROM c{i} WHERE id > (SELECT 0)));
                   END IF; END IF; END",
                i + 1
            )],
        );
    }
    // A server connection thread has this much stack.
    std::thread::Builder::new()
        .stack_size(rustsql::server::CONNECTION_THREAD_STACK_BYTES)
        .spawn(move || {
            a.execute_one("INSERT INTO c0 VALUES (1)")
                .expect_err("the chain is too long");
            assert_eq!(rows(&mut a, "SELECT COUNT(*) FROM c0"), ["0"]);
        })
        .unwrap()
        .join()
        .unwrap();
}

// A table reached twice by one transaction was locked twice and released once, so later DDL on it
// waited for ever. A view and its base table in one trigger statement or join did it.
#[test]
fn a_table_reached_twice_is_released_after_commit() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE p (id INT PRIMARY KEY)",
                "CREATE TABLE q (id INT PRIMARY KEY)",
                "CREATE VIEW v AS SELECT p.id FROM p JOIN q ON q.id = p.id",
                "CREATE VIEW vp AS SELECT id FROM p",
                "SET SESSION lock_wait_timeout = 2",
                "SELECT * FROM q JOIN v ON v.id = q.id",
                "ALTER TABLE q ADD COLUMN x INT",
                "CREATE TRIGGER t BEFORE INSERT ON p FOR EACH ROW SET @x = 1",
                "INSERT INTO vp VALUES (5)",
                "ALTER TABLE p ADD COLUMN x INT",
            ],
        );
    });
}

// `LOCK TABLES` covers what the triggers of a table use. The expected results are MySQL 8.4's.
#[test]
fn lock_tables_covers_what_triggers_use() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE log (n INT)",
                "CREATE TABLE seen (n INT)",
                "CREATE TABLE source (n INT)",
                "CREATE VIEW v AS SELECT id FROM t",
                "CREATE TRIGGER ti AFTER INSERT ON t FOR EACH ROW INSERT INTO log VALUES (NEW.id)",
                "CREATE TRIGGER li AFTER INSERT ON log FOR EACH ROW
                   INSERT INTO seen SELECT COUNT(*) FROM source AS s",
                "LOCK TABLES t WRITE",
                "INSERT INTO t VALUES (1)",
                "UPDATE log SET n = n + 1",
            ],
        );
        // The tables can be named as the triggers name them, and not in another way.
        assert_eq!(rows(&mut a, "SELECT n FROM log"), ["2"]);
        assert_eq!(rows(&mut a, "SELECT n FROM seen"), ["0"]);
        assert_eq!(rows(&mut a, "SELECT n FROM source AS s"), [""; 0]);
        assert_eq!(errno(&mut a, "SELECT n FROM log AS other"), 1100);
        assert_eq!(errno(&mut a, "SELECT n FROM source"), 1100);
        assert_eq!(errno(&mut a, "UPDATE source SET n = 1"), 1100);

        // Another session waits for them.
        let mut b = session(sc);
        assert_eq!(errno(&mut b, "SELECT n FROM seen"), 1205);
        assert_eq!(errno(&mut b, "INSERT INTO source VALUES (1)"), 1205);
        rows(&mut b, "SELECT n FROM source");

        // A lock for reading does not fire triggers, so it covers the table alone.
        all(&mut a, &["LOCK TABLES t READ"]);
        assert_eq!(errno(&mut a, "SELECT n FROM log"), 1100);
        all(&mut b, &["INSERT INTO source VALUES (1)"]);

        // Through a view, whose table has the name that the view uses.
        all(&mut a, &["LOCK TABLES v WRITE", "INSERT INTO v VALUES (2)"]);
        assert_eq!(rows(&mut a, "SELECT id FROM t ORDER BY id"), ["1", "2"]);
        assert_eq!(errno(&mut a, "SELECT id FROM t AS other"), 1100);
        assert_eq!(rows(&mut a, "SELECT n FROM seen ORDER BY n"), ["0", "1"]);
        all(&mut a, &["UNLOCK TABLES"]);
    });
}

#[test]
fn a_joined_update_locks_the_table_that_has_the_column() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, x INT)",
                "CREATE TABLE s (id INT PRIMARY KEY, y INT)",
                "INSERT INTO t VALUES (1, 1)",
                "INSERT INTO s VALUES (1, 1)",
                "LOCK TABLES t WRITE, s READ",
                "UPDATE t JOIN s ON t.id = s.id SET x = 5",
            ],
        );
        assert_eq!(
            errno(&mut a, "UPDATE t JOIN s ON t.id = s.id SET y = 5"),
            1099
        );
        assert_eq!(
            errno(&mut a, "UPDATE t JOIN s ON t.id = s.id SET x = 6, y = 6"),
            1099
        );
        assert_eq!(rows(&mut a, "SELECT x FROM t"), ["5"]);
        // A session that only reads the other table does not have to wait for its readers.
        all(&mut a, &["LOCK TABLES s READ"]);
        let mut b = session(sc);
        all(&mut b, &["UPDATE t JOIN s ON t.id = s.id SET x = 7"]);
        assert_eq!(
            errno(&mut b, "UPDATE t JOIN s ON t.id = s.id SET y = 7"),
            1205
        );
        all(&mut a, &["UNLOCK TABLES"]);
    });
}

#[test]
fn if_not_exists_and_if_exists_of_triggers_say_what_they_skipped() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY)",
                "CREATE TABLE s (id INT PRIMARY KEY)",
                "CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW SET @z = 1",
                "CREATE TRIGGER IF NOT EXISTS tr AFTER INSERT ON t FOR EACH ROW SET @z = 2",
            ],
        );
        assert_eq!(
            rows(&mut a, "SHOW WARNINGS"),
            ["Note,4099,Trigger 'tr' already exists on the table 'app'.'t'."]
        );
        let err = a
            .execute_one(
                "CREATE TRIGGER IF NOT EXISTS tr AFTER INSERT ON s FOR EACH ROW SET @z = 3",
            )
            .unwrap_err();
        assert_eq!((err.errno, err.sqlstate.as_ref()), (4100, "HY000"));
        assert_eq!(
            err.message,
            "Trigger 'app'.'tr' already exists on a different table. The 'IF NOT EXISTS' clause \
             is only supported for triggers associated with the same table."
        );
        all(&mut a, &["DROP TRIGGER IF EXISTS missing"]);
        assert_eq!(
            rows(&mut a, "SHOW WARNINGS"),
            ["Note,1360,Trigger does not exist"]
        );
    });
}

// MySQL computes them once, before the first trigger, and again when it writes the row.
#[test]
fn before_triggers_all_read_the_generated_columns_of_the_statement() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT AS (a + 1), c INT)",
                "CREATE TRIGGER t1 BEFORE INSERT ON t FOR EACH ROW
                   SET NEW.a = NEW.a + 100, @one = NEW.b",
                "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW FOLLOWS t1 SET NEW.c = NEW.b",
                "INSERT INTO t (id, a) VALUES (1, 1)",
            ],
        );
        assert_eq!(rows(&mut a, "SELECT a, b, c, @one FROM t"), ["101,102,2,2"]);
    });
}

#[test]
fn boolean_full_text_operators_match_as_in_mysql() {
    on_both_catalogs(|sc| {
        let mut a = session(sc);
        all(
            &mut a,
            &[
                "CREATE TABLE f (id INT PRIMARY KEY, t TEXT, FULLTEXT (t))",
                "INSERT INTO f VALUES (1, 'the quick brown fox'), (2, 'quick silver'),
                   (3, 'brown bear in the woods'), (4, 'dont stop database'),
                   (5, 'database systems with the bear'), (6, NULL)",
            ],
        );
        for (query, found) in [
            // Nothing holds a word that is not indexed, so a required one matches nothing.
            ("+the +quick", ""),
            ("+the brown", ""),
            ("+ab +brown", ""),
            ("+(the) brown", ""),
            ("+(the brown)", "1 3"),
            ("-the +brown", "1 3"),
            ("the brown", "1 3"),
            // `~` neither finds a row nor removes one.
            ("~quick", ""),
            ("~quick brown", "1 3"),
            ("~quick +brown", "1 3"),
            ("+quick ~silver", "1 2"),
            // `<` can lower the score below 0 and still finds the row.
            ("<quick", "1 2"),
            ("<quick >bear", "1 2 3 5"),
            // All words within so many words, in any order.
            ("\"woods bear\"@8", "3"),
            ("\"brown woods\"@4", ""),
            ("\"brown woods\"@5", "3"),
            ("+\"woods brown\" @5", "3"),
            ("\"brown woods\"", ""),
        ] {
            let sql = format!(
                "SELECT id FROM f WHERE MATCH (t) AGAINST ('{query}' IN BOOLEAN MODE) ORDER BY id"
            );
            assert_eq!(rows(&mut a, &sql).join(" "), found, "{query}");
        }
        // The rows with what `>` raises come first.
        assert_eq!(
            rows(
                &mut a,
                "SELECT id FROM f WHERE MATCH (t) AGAINST ('<quick >bear' IN BOOLEAN MODE)
                 ORDER BY MATCH (t) AGAINST ('<quick >bear' IN BOOLEAN MODE) DESC, id"
            )[..2],
            ["3", "5"]
        );
    });
}
