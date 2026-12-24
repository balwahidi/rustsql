//! `CREATE TEMPORARY TABLE`: the tables of one session. Every expected value was read from
//! MySQL 8.4.

use std::fs;
use std::path::PathBuf;

use rustsql::{AccountStore, Catalog, QueryOutput, Session, SessionConfig, SharedCatalog};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("rustsql_ddl_temp_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The rows of a query, as text: `1,NULL;2,b`.
fn rows(s: &mut Session, sql: &str) -> String {
    match run(s, sql) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| {
                let row: Vec<String> = row.iter().map(ToString::to_string).collect();
                row.join(",")
            })
            .collect::<Vec<_>>()
            .join(";"),
        QueryOutput::Exec { .. } => panic!("{sql}: no rows"),
    }
}

fn affected(s: &mut Session, sql: &str) -> u64 {
    match run(s, sql) {
        QueryOutput::Exec { affected_rows, .. } => affected_rows,
        QueryOutput::Rows { .. } => panic!("{sql}: rows"),
    }
}

fn error(s: &mut Session, sql: &str) -> (u16, String) {
    match s.execute_one(sql) {
        Ok(_) => panic!("{sql}: no error"),
        Err(e) => (e.errno, e.message),
    }
}

fn warnings(s: &mut Session) -> String {
    rows(s, "SHOW WARNINGS")
}

fn shared(dir: &TempDir) -> SharedCatalog {
    SharedCatalog::from_catalog(Catalog::open(dir.0.to_str().unwrap()).unwrap())
}

fn session(catalog: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), catalog.clone())
}

/// Runs a test on a server session, on a file that one session owns, and in memory.
fn on_each_backend(name: &str, test: impl Fn(&mut Session)) {
    let dir = TempDir::new(name);
    test(&mut session(&shared(&dir)));
    let dir = TempDir::new(&format!("{name}_owned"));
    test(&mut Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::open(dir.0.to_str().unwrap()).unwrap(),
    ));
    test(&mut Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::new(),
    ));
}

#[test]
fn a_temporary_table_hides_the_table_of_its_name() {
    on_each_backend("hides", |s| {
        run(s, "CREATE TABLE t (id INT PRIMARY KEY, v INT)");
        run(s, "INSERT INTO t VALUES (1, 10), (2, 20)");
        run(
            s,
            "CREATE TEMPORARY TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, w VARCHAR(9), KEY (w))",
        );
        assert_eq!(rows(s, "SELECT * FROM t"), "");
        assert_eq!(affected(s, "INSERT INTO t (w) VALUES ('a'), ('b')"), 2);
        assert_eq!(rows(s, "SELECT * FROM t WHERE w = 'b'"), "2,b");
        assert_eq!(affected(s, "UPDATE t SET w = 'c' WHERE id = 1"), 1);
        assert_eq!(affected(s, "REPLACE INTO t VALUES (2, 'x')"), 2);
        assert_eq!(rows(s, "SELECT id, w FROM t ORDER BY id"), "1,c;2,x");
        assert!(rows(s, "SHOW CREATE TABLE t").starts_with("t,CREATE TEMPORARY TABLE `t` (\n"));
        assert_eq!(rows(s, "SHOW TABLES"), "t");
        assert_eq!(
            rows(
                s,
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_NAME = 't' \
                 ORDER BY ORDINAL_POSITION"
            ),
            "id;v"
        );
        assert_eq!(
            error(s, "CREATE TEMPORARY TABLE t (a INT)"),
            (1050, "Table 't' already exists".to_owned())
        );
        run(s, "CREATE TEMPORARY TABLE IF NOT EXISTS t (a INT)");
        assert_eq!(warnings(s), "Note,1050,Table 't' already exists");
        // The first `DROP TABLE` takes the temporary table, the second the other one.
        run(s, "DROP TABLE t");
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,10;2,20");
        assert_eq!(error(s, "DROP TEMPORARY TABLE t").0, 1051);
        run(s, "DROP TABLE t");
        assert_eq!(error(s, "SELECT * FROM t").0, 1146);
    });
}

#[test]
fn like_and_select_create_temporary_tables() {
    on_each_backend("like", |s| {
        run(
            s,
            "CREATE TABLE src (id INT AUTO_INCREMENT PRIMARY KEY, v INT DEFAULT 7, UNIQUE KEY u (v))",
        );
        run(s, "INSERT INTO src (v) VALUES (5), (6)");
        run(s, "CREATE TEMPORARY TABLE l LIKE src");
        assert_eq!(rows(s, "SELECT COUNT(*) FROM l"), "0");
        run(s, "INSERT INTO l () VALUES ()");
        assert_eq!(rows(s, "SELECT * FROM l"), "1,7");
        assert_eq!(error(s, "INSERT INTO l (v) VALUES (7)").0, 1062);
        // A temporary table is a source too, also for a table that stays.
        run(s, "CREATE TABLE kept LIKE l");
        assert!(rows(s, "SHOW CREATE TABLE kept").starts_with("kept,CREATE TABLE `kept`"));
        run(
            s,
            "CREATE TEMPORARY TABLE c (PRIMARY KEY (id)) AS SELECT id, v * 2 AS d FROM src",
        );
        assert_eq!(rows(s, "SELECT * FROM c ORDER BY id"), "1,10;2,12");
        run(s, "CREATE TABLE kept2 AS SELECT * FROM c");
        assert_eq!(rows(s, "SELECT * FROM kept2 ORDER BY id"), "1,10;2,12");
        run(s, "CREATE TEMPORARY TABLE src AS SELECT 9 AS id");
        assert_eq!(rows(s, "SELECT * FROM src"), "9");
        assert_eq!(rows(s, "SHOW TABLES"), "kept;kept2;src");
        assert_eq!(
            error(
                s,
                "CREATE TEMPORARY TABLE d (PRIMARY KEY (a)) SELECT 1 a UNION ALL SELECT 1"
            )
            .0,
            1062
        );
        assert_eq!(error(s, "SELECT * FROM d").0, 1146);
    });
}

#[test]
fn definitions_of_temporary_tables_can_change() {
    on_each_backend("alter", |s| {
        run(s, "CREATE TABLE t (id INT)");
        run(s, "CREATE TEMPORARY TABLE t (id INT PRIMARY KEY, v INT)");
        run(s, "INSERT INTO t VALUES (1, 1), (2, 2), (3, 3)");
        assert_eq!(
            affected(s, "ALTER TABLE t ADD COLUMN w INT NOT NULL DEFAULT 4"),
            3
        );
        assert_eq!(affected(s, "CREATE INDEX i ON t (v, w)"), 3);
        assert_eq!(affected(s, "DROP INDEX i ON t"), 3);
        assert_eq!(
            affected(s, "ALTER TABLE t MODIFY v VARCHAR(5), DROP COLUMN w"),
            3
        );
        assert_eq!(rows(s, "SELECT * FROM t WHERE v = '2'"), "2,2");
        assert_eq!(
            rows(s, "SHOW CREATE TABLE t"),
            "t,CREATE TEMPORARY TABLE `t` (\n  `id` int NOT NULL,\n  `v` varchar(5) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        );
        run(s, "ALTER TABLE t RENAME TO r");
        assert_eq!(rows(s, "SELECT COUNT(*) FROM r"), "3");
        assert_eq!(rows(s, "SELECT COUNT(*) FROM t"), "0");
        // `RENAME TABLE` sees only the tables that stay.
        run(s, "RENAME TABLE t TO t2");
        assert_eq!(error(s, "RENAME TABLE r TO r2").0, 1146);
        assert_eq!(affected(s, "TRUNCATE TABLE r"), 0);
        assert_eq!(rows(s, "SELECT COUNT(*) FROM r"), "0");
        assert_eq!(rows(s, "SHOW TABLES"), "t2");
    });
}

#[test]
fn a_statement_opens_a_temporary_table_once() {
    on_each_backend("once", |s| {
        run(s, "CREATE TEMPORARY TABLE a (x INT)");
        run(s, "CREATE TEMPORARY TABLE b (x INT)");
        run(s, "INSERT INTO a VALUES (1), (2)");
        run(s, "INSERT INTO b VALUES (2), (3)");
        let twice = [
            "SELECT * FROM a, a AS y",
            "SELECT * FROM a WHERE x IN (SELECT x FROM a)",
            "SELECT * FROM a UNION SELECT * FROM a",
            "INSERT INTO a SELECT * FROM a",
            "UPDATE a SET x = (SELECT MAX(x) FROM a)",
        ];
        for sql in twice {
            let (code, message) = error(s, sql);
            assert_eq!(
                (code, &*message),
                (1137, "Can't reopen table: 'a'"),
                "{sql}"
            );
        }
        assert_eq!(rows(s, "SELECT a.x FROM a JOIN b USING (x)"), "2");
        assert_eq!(
            rows(s, "WITH c AS (SELECT x FROM a) SELECT x FROM c ORDER BY x"),
            "1;2"
        );
        assert_eq!(affected(s, "INSERT INTO a SELECT x + 1 FROM b"), 2);
        assert_eq!(rows(s, "SELECT * FROM a ORDER BY x"), "1;2;3;4");
    });
}

#[test]
fn a_rollback_undoes_rows_and_not_definitions() {
    on_each_backend("rollback", |s| {
        run(s, "CREATE TABLE b (id INT PRIMARY KEY)");
        run(s, "CREATE TEMPORARY TABLE t (id INT PRIMARY KEY, v INT)");
        run(s, "INSERT INTO t VALUES (1, 1)");
        run(s, "START TRANSACTION");
        run(s, "INSERT INTO b VALUES (1)");
        run(s, "INSERT INTO t VALUES (2, 2)");
        run(s, "SAVEPOINT one");
        run(s, "UPDATE t SET v = 9");
        run(s, "DELETE FROM t WHERE id = 1");
        assert_eq!(rows(s, "SELECT * FROM t"), "2,9");
        run(s, "ROLLBACK TO one");
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,1;2,2");
        // A failed statement leaves nothing behind.
        assert_eq!(error(s, "INSERT INTO t VALUES (3, 3), (1, 1)").0, 1062);
        assert_eq!(error(s, "UPDATE t SET id = 2").0, 1062);
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,1;2,2");
        // Neither statement commits.
        run(s, "CREATE TEMPORARY TABLE made (x INT)");
        run(s, "INSERT INTO made VALUES (1)");
        run(s, "CREATE TEMPORARY TABLE gone (x INT)");
        run(s, "DROP TEMPORARY TABLE gone");
        run(s, "ROLLBACK");
        assert_eq!(
            warnings(s),
            "Warning,1751,The creation of some temporary tables could not be rolled back.;\
             Warning,1752,Some temporary tables were dropped, but these operations could not be rolled back."
        );
        assert_eq!(rows(s, "SELECT * FROM t"), "1,1");
        assert_eq!(rows(s, "SELECT * FROM made"), "");
        assert_eq!(rows(s, "SELECT * FROM b"), "");
        run(s, "SET autocommit = 0");
        run(s, "INSERT INTO t VALUES (5, 5)");
        run(s, "COMMIT");
        run(s, "INSERT INTO t VALUES (6, 6)");
        run(s, "ROLLBACK");
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY id"), "1;5");
    });
}

#[test]
fn read_only_transactions_may_write_temporary_tables() {
    on_each_backend("read_only", |s| {
        run(s, "CREATE TABLE b (id INT PRIMARY KEY)");
        run(s, "INSERT INTO b VALUES (1)");
        run(s, "CREATE TEMPORARY TABLE t (id INT PRIMARY KEY)");
        run(s, "START TRANSACTION READ ONLY");
        run(s, "INSERT INTO t SELECT id FROM b");
        run(s, "UPDATE t SET id = 2");
        assert_eq!(rows(s, "SELECT * FROM t FOR UPDATE"), "2");
        for sql in [
            "INSERT INTO b VALUES (2)",
            "UPDATE t JOIN b SET t.id = 3",
            "CREATE TEMPORARY TABLE u (x INT)",
            "DROP TEMPORARY TABLE t",
        ] {
            assert_eq!(error(s, sql).0, 1792, "{sql}");
        }
        run(s, "DELETE t FROM t JOIN b");
        run(s, "COMMIT");
        assert_eq!(rows(s, "SELECT * FROM t"), "");
    });
}

#[test]
fn several_tables_change_together() {
    on_each_backend("multi", |s| {
        run(s, "CREATE TABLE b (id INT PRIMARY KEY, v INT)");
        run(s, "INSERT INTO b VALUES (1, 10), (2, 20), (3, 30)");
        run(s, "CREATE TEMPORARY TABLE t (id INT PRIMARY KEY, v INT)");
        run(s, "INSERT INTO t VALUES (1, 1), (2, 2), (9, 9)");
        assert_eq!(
            affected(
                s,
                "UPDATE t JOIN b ON t.id = b.id SET t.v = b.v + 1, b.v = 5"
            ),
            4
        );
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,11;2,21;9,9");
        assert_eq!(rows(s, "SELECT * FROM b ORDER BY id"), "1,5;2,5;3,30");
        // The temporary table comes first and fails, then the other one does.
        assert_eq!(
            error(s, "UPDATE t JOIN b ON t.id = b.id SET t.id = 9, b.v = 1").0,
            1062
        );
        assert_eq!(
            error(s, "UPDATE t JOIN b ON t.id = b.id SET t.v = 0, b.id = 3").0,
            1062
        );
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,11;2,21;9,9");
        assert_eq!(rows(s, "SELECT * FROM b ORDER BY id"), "1,5;2,5;3,30");
        assert_eq!(
            affected(s, "DELETE t, b FROM t JOIN b ON t.id = b.id WHERE t.id = 1"),
            2
        );
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY id"), "2;9");
        assert_eq!(rows(s, "SELECT id FROM b ORDER BY id"), "2;3");
    });
}

#[test]
fn triggers_and_views_know_temporary_tables() {
    on_each_backend("triggers", |s| {
        run(s, "CREATE TABLE b (id INT PRIMARY KEY, v INT)");
        run(s, "CREATE VIEW w AS SELECT * FROM b");
        run(s, "CREATE TEMPORARY TABLE t (id INT PRIMARY KEY, v INT)");
        run(
            s,
            "CREATE TRIGGER ins AFTER INSERT ON b FOR EACH ROW \
             BEGIN INSERT INTO t VALUES (NEW.id, NEW.v * 2); UPDATE t SET v = v + 1 WHERE id = NEW.id; END",
        );
        run(s, "INSERT INTO b VALUES (1, 10), (2, 20)");
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,21;2,41");
        // Rows that a trigger wrote go with the statement that fails.
        assert_eq!(error(s, "INSERT INTO b VALUES (3, 30), (1, 1)").0, 1062);
        run(s, "START TRANSACTION");
        assert_eq!(error(s, "INSERT INTO b VALUES (3, 30), (1, 1)").0, 1062);
        run(s, "COMMIT");
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), "1,21;2,41");
        // The trigger opens the table that the statement reads.
        assert_eq!(error(s, "INSERT INTO b SELECT id + 5, v FROM t").0, 1137);
        // A view reads the tables that stay, and a temporary table hides a view.
        run(s, "CREATE TEMPORARY TABLE b (z INT)");
        assert_eq!(rows(s, "SELECT * FROM w ORDER BY id"), "1,10;2,20");
        run(s, "CREATE TEMPORARY TABLE w (z INT)");
        assert_eq!(rows(s, "SELECT * FROM w"), "");
        assert_eq!(
            error(s, "CREATE VIEW w2 AS SELECT * FROM t"),
            (
                1352,
                "View's SELECT refers to a temporary table 't'".to_owned()
            )
        );
        assert_eq!(
            error(
                s,
                "CREATE TRIGGER x BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 1"
            )
            .0,
            1361
        );
    });
}

#[test]
fn what_mysql_refuses_for_temporary_tables() {
    on_each_backend("refused", |s| {
        run(s, "CREATE TABLE p (id INT PRIMARY KEY)");
        let refused = [
            (
                "CREATE TEMPORARY TABLE c (x INT, FOREIGN KEY (x) REFERENCES p (id))",
                1215,
            ),
            ("CREATE TEMPORARY TABLE c (x TEXT, FULLTEXT (x))", 1796),
            ("DROP TEMPORARY TABLE p", 1051),
            ("CREATE TEMPORARY TABLE nowhere.c (x INT)", 1049),
        ];
        for (sql, code) in refused {
            assert_eq!(error(s, sql).0, code, "{sql}");
        }
        // The `REFERENCES` of a column says nothing here.
        run(s, "CREATE TEMPORARY TABLE c (x INT REFERENCES p (id))");
        run(s, "INSERT INTO c VALUES (5)");
        run(
            s,
            "CREATE TEMPORARY TABLE k (a INT CHECK (a > 0), b INT AS (a + 1), d INT DEFAULT (3))",
        );
        assert_eq!(error(s, "INSERT INTO k (a) VALUES (0)").0, 3819);
        run(s, "INSERT INTO k (a) VALUES (1)");
        assert_eq!(rows(s, "SELECT * FROM k"), "1,2,3");
        // Nothing is dropped if a name is missing.
        assert_eq!(error(s, "DROP TEMPORARY TABLE k, p").0, 1051);
        assert_eq!(rows(s, "SELECT * FROM k"), "1,2,3");
        run(s, "DROP TEMPORARY TABLE IF EXISTS k, p");
        assert_eq!(error(s, "SELECT * FROM k").0, 1146);
        assert_eq!(rows(s, "SELECT * FROM p"), "");
    });
}

#[test]
fn timestamps_of_temporary_tables_are_moments() {
    on_each_backend("zones", |s| {
        run(s, "SET time_zone = '+00:00'");
        run(
            s,
            "CREATE TEMPORARY TABLE t (a TIMESTAMP, b DATETIME, KEY (a))",
        );
        run(
            s,
            "INSERT INTO t VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00')",
        );
        if s.execute_one("SET time_zone = '+05:30'").is_err() {
            // Tables in memory know only UTC.
            return;
        }
        assert_eq!(
            rows(s, "SELECT * FROM t"),
            "2024-01-01 05:30:00,2024-01-01 00:00:00"
        );
        assert_eq!(
            rows(s, "SELECT b FROM t WHERE a = '2024-01-01 05:30:00'"),
            "2024-01-01 00:00:00"
        );
        run(s, "ALTER TABLE t ADD x INT");
        assert_eq!(rows(s, "SELECT a FROM t"), "2024-01-01 05:30:00");
    });
}

#[test]
fn each_session_has_its_own_and_nothing_is_kept() {
    let dir = TempDir::new("sessions");
    {
        let catalog = shared(&dir);
        let (mut one, mut two) = (session(&catalog), session(&catalog));
        run(&mut one, "CREATE TABLE b (id INT PRIMARY KEY)");
        run(&mut one, "CREATE TEMPORARY TABLE t (x INT)");
        run(&mut one, "INSERT INTO t VALUES (1)");
        assert_eq!(error(&mut two, "SELECT * FROM t").0, 1146);
        run(&mut two, "CREATE TEMPORARY TABLE t (y VARCHAR(5))");
        run(&mut two, "INSERT INTO t VALUES ('two')");
        assert_eq!(rows(&mut one, "SELECT * FROM t"), "1");
        assert_eq!(rows(&mut two, "SELECT * FROM t"), "two");
        // No lock keeps the other session from its table.
        run(&mut one, "START TRANSACTION");
        run(&mut one, "UPDATE t SET x = 2");
        run(&mut two, "UPDATE t SET y = 'b'");
        run(&mut one, "INSERT INTO b SELECT x FROM t");
        run(&mut one, "COMMIT");
        one.reset_connection();
        assert_eq!(error(&mut one, "SELECT * FROM t").0, 1146);
        assert_eq!(rows(&mut two, "SELECT * FROM t"), "b");
        run(&mut two, "CREATE TEMPORARY TABLE b (z INT)");
        run(&mut two, "INSERT INTO b VALUES (77)");
    }
    let mut s = session(&shared(&dir));
    assert_eq!(rows(&mut s, "SHOW TABLES"), "b");
    assert_eq!(rows(&mut s, "SELECT * FROM b"), "2");
}

#[test]
fn prepared_statements_find_the_table_of_the_moment() {
    on_each_backend("prepared", |s| {
        run(s, "CREATE TABLE t (id INT, v INT)");
        run(s, "INSERT INTO t VALUES (1, 100)");
        run(s, "PREPARE q FROM 'SELECT * FROM t WHERE id >= ?'");
        run(s, "SET @a = 1");
        assert_eq!(rows(s, "EXECUTE q USING @a"), "1,100");
        run(s, "CREATE TEMPORARY TABLE t (id INT)");
        run(s, "PREPARE i FROM 'INSERT INTO t VALUES (?)'");
        run(s, "EXECUTE i USING @a");
        assert_eq!(rows(s, "EXECUTE q USING @a"), "1");
        run(s, "DROP TEMPORARY TABLE t");
        assert_eq!(rows(s, "EXECUTE q USING @a"), "1,100");
        assert_eq!(error(s, "EXECUTE i USING @a").0, 1136);
    });
}

#[test]
fn locked_tables_leave_temporary_tables_free() {
    let dir = TempDir::new("locked");
    let catalog = shared(&dir);
    let mut s = session(&catalog);
    run(&mut s, "CREATE TABLE b (id INT)");
    run(&mut s, "CREATE TABLE c (id INT)");
    run(&mut s, "CREATE TEMPORARY TABLE t (x INT)");
    run(&mut s, "LOCK TABLES b READ");
    run(&mut s, "INSERT INTO t VALUES (1)");
    run(&mut s, "INSERT INTO t SELECT id FROM b");
    assert_eq!(error(&mut s, "SELECT * FROM c").0, 1100);
    run(&mut s, "CREATE TEMPORARY TABLE c (x INT)");
    assert_eq!(rows(&mut s, "SELECT * FROM c"), "");
    run(&mut s, "UNLOCK TABLES");
}

#[test]
fn the_right_to_create_them_is_all_a_user_needs() {
    let dir = TempDir::new("rights");
    let catalog = shared(&dir);
    let accounts = AccountStore::new_in_memory("root", "pw").unwrap();
    let mut root = session(&catalog).with_account_store(accounts.clone());
    run(&mut root, "CREATE TABLE b (id INT)");
    run(&mut root, "INSERT INTO b VALUES (1)");
    run(&mut root, "CREATE USER u@localhost IDENTIFIED BY 'pw'");
    let as_user = || {
        let config = SessionConfig {
            current_user: Some("u".to_owned()),
            current_host: "localhost".to_owned(),
            ..SessionConfig::default()
        };
        Session::with_shared_catalog(config, catalog.clone()).with_account_store(accounts.clone())
    };
    let mut user = as_user();
    assert_eq!(error(&mut user, "CREATE TEMPORARY TABLE t (x INT)").0, 1044);
    let db = rows(&mut root, "SELECT DATABASE()");
    for privileges in ["CREATE TEMPORARY TABLES", "SELECT, CREATE TEMPORARY TABLES"] {
        let sql = format!("GRANT {privileges} ON `{db}`.b TO u@localhost");
        assert_eq!(error(&mut root, &sql).0, 1144, "{sql}");
    }
    run(
        &mut root,
        &format!("GRANT CREATE TEMPORARY TABLES ON `{db}`.* TO u@localhost"),
    );
    assert!(rows(&mut root, "SHOW GRANTS FOR u@localhost").contains("CREATE TEMPORARY TABLES"));
    let mut user = as_user();
    run(&mut user, "CREATE TEMPORARY TABLE t (x INT)");
    run(&mut user, "INSERT INTO t VALUES (1)");
    run(&mut user, "UPDATE t SET x = 2");
    run(&mut user, "ALTER TABLE t ADD y INT");
    run(&mut user, "CREATE INDEX i ON t (x)");
    assert_eq!(rows(&mut user, "SELECT * FROM t"), "2,NULL");
    run(&mut user, "DROP TEMPORARY TABLE t");
    // It opens no other table, and does not show them.
    assert_eq!(rows(&mut user, "SHOW TABLES"), "");
    for sql in [
        "CREATE TEMPORARY TABLE t LIKE b",
        "CREATE TEMPORARY TABLE t SELECT * FROM b",
        "CREATE TABLE z (x INT)",
        "DROP TABLE b",
    ] {
        assert_eq!(error(&mut user, sql).0, 1142, "{sql}");
    }
    run(&mut user, "CREATE TEMPORARY TABLE t (x INT)");
    for sql in [
        "INSERT INTO t SELECT * FROM b",
        "INSERT INTO t VALUES ((SELECT MAX(id) FROM b))",
        "UPDATE t JOIN b SET t.x = b.id",
        "UPDATE t SET x = (SELECT MAX(id) FROM b)",
    ] {
        assert_eq!(error(&mut user, sql).0, 1142, "{sql}");
    }
    let status = "INSERT INTO t SELECT COUNT(*) FROM performance_schema.global_status";
    assert_eq!(error(&mut user, status).0, 1044);
}
