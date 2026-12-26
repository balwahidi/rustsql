//! DDL while other sessions write to the same tables: definitions, triggers and foreign keys that
//! a statement found before it held its locks must still count when it runs.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, SqlError, Value};

#[path = "support/waits.rs"]
mod waits;
use waits::HANG;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_review_ddl_races_{tag}_{}_{seq}",
            std::process::id()
        ));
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

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn run(session: &mut Session, sql: &str) -> QueryOutput {
    match session.execute_one(sql) {
        Ok(output) => output,
        Err(err) => panic!("{sql}\n  -> {err}"),
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match run(session, sql) {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

fn number(session: &mut Session, sql: &str) -> i64 {
    match rows(session, sql)[0][0] {
        Value::Int(n) => i64::from(n),
        Value::BigInt(n) => n,
        ref other => panic!("{sql}\n  -> {other:?}"),
    }
}

/// Runs `work` in `writers` sessions, over and over, while `main` runs.
fn with_writers<R>(
    sc: &SharedCatalog,
    writers: usize,
    work: impl Fn(&mut Session, usize) -> Result<(), SqlError> + Sync,
    main: impl FnOnce() -> R,
) -> R {
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        for writer in 0..writers {
            let (stop, work) = (&stop, &work);
            let mut session = session(sc);
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = work(&mut session, writer);
                }
            });
        }
        thread::sleep(Duration::from_millis(10));
        let result = main();
        thread::sleep(Duration::from_millis(5));
        stop.store(true, Ordering::Relaxed);
        result
    })
}

#[test]
fn a_table_survives_alter_while_triggers_fire() {
    let tmp = TempDir::new("alter");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    let writes = [
        "UPDATE t SET a = a + 1 WHERE id = #",
        "INSERT INTO t (id, a, b) VALUES (#, 1, 1) ON DUPLICATE KEY UPDATE a = a + 1",
        "REPLACE INTO t (id, a, b) VALUES (#, 1, 1)",
        "UPDATE t x JOIN t y ON x.id = y.id SET x.a = x.a + 1 WHERE x.id = #",
    ];
    for round in 0..24 {
        run(&mut main, "DROP TABLE IF EXISTS t");
        run(
            &mut main,
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT)",
        );
        for id in 0..8 {
            run(&mut main, &format!("INSERT INTO t VALUES ({id}, 0, 1)"));
        }
        for event in ["INSERT", "UPDATE", "DELETE"] {
            let create =
                format!("CREATE TRIGGER on_{event} BEFORE {event} ON t FOR EACH ROW SET @x = 1");
            run(&mut main, &create);
        }
        let write = writes[round % writes.len()];
        with_writers(
            &sc,
            8,
            |session, writer| {
                let sql = write.replace('#', &writer.to_string());
                session.execute_one(&sql).map(drop)
            },
            || {
                run(&mut main, "ALTER TABLE t MODIFY a VARCHAR(20)");
                run(
                    &mut main,
                    "ALTER TABLE t ADD COLUMN c INT NOT NULL DEFAULT 5 FIRST",
                );
            },
        );
        assert_eq!(number(&mut main, "SELECT COUNT(*) FROM t"), 8, "{write}");
        let whole = "SELECT COUNT(*) FROM t WHERE b = 1 AND c = 5 AND a REGEXP '^[0-9]+$'";
        assert_eq!(number(&mut main, whole), 8, "{write}");
    }
}

#[test]
fn a_new_trigger_fires_for_every_later_row() {
    let tmp = TempDir::new("trigger");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    run(
        &mut main,
        "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
    );
    for _ in 0..40 {
        let last = with_writers(
            &sc,
            8,
            |session, _| {
                session
                    .execute_one("INSERT INTO t (a) VALUES (0)")
                    .map(drop)
            },
            || {
                run(
                    &mut main,
                    "CREATE TRIGGER seven BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 7",
                );
                number(&mut main, "SELECT COALESCE(MAX(id), 0) FROM t")
            },
        );
        let missed = format!("SELECT COUNT(*) FROM t WHERE a = 0 AND id > {last}");
        assert_eq!(number(&mut main, &missed), 0);
        run(&mut main, "DROP TRIGGER seven");
    }
}

#[test]
fn a_new_foreign_key_protects_its_parent_rows() {
    let tmp = TempDir::new("parent");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    for _ in 0..30 {
        run(&mut main, "CREATE TABLE p (id INT PRIMARY KEY)");
        run(
            &mut main,
            "INSERT INTO p VALUES (0), (1), (2), (3), (4), (5)",
        );
        with_writers(
            &sc,
            6,
            |session, writer| {
                // Each session knows the table before the foreign key exists.
                session.execute_one(&format!("DELETE FROM p WHERE id = {}", writer + 100))?;
                let is_child = format!("SELECT 1 FROM c WHERE pid = {writer}");
                session.execute_one(&is_child)?;
                (session.execute_one(&format!("DELETE FROM p WHERE id = {writer}"))).map(drop)
            },
            || {
                run(
                    &mut main,
                    "CREATE TABLE c (pid INT, FOREIGN KEY (pid) REFERENCES p (id))",
                );
                let _ = main.execute_one("INSERT INTO c VALUES (0), (1), (2), (3), (4), (5)");
            },
        );
        let orphans = "SELECT COUNT(*) FROM c LEFT JOIN p ON p.id = c.pid WHERE p.id IS NULL";
        assert_eq!(number(&mut main, orphans), 0);
        run(&mut main, "DROP TABLE c");
        run(&mut main, "DROP TABLE p");
    }
}

/// Transactions that wait for each other's rows must not keep DDL out for good, neither on the
/// tables that their triggers use nor on others.
#[test]
fn ddl_gets_its_turn_while_transactions_fire_triggers() {
    let tmp = TempDir::new("turn");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TABLE log (id INT PRIMARY KEY AUTO_INCREMENT, w INT)",
        "CREATE TABLE cnt (id INT PRIMARY KEY, n INT)",
        "INSERT INTO cnt VALUES (1, 0)",
        "CREATE TRIGGER ai AFTER INSERT ON t FOR EACH ROW BEGIN \
         INSERT INTO log (w) VALUES (NEW.id); UPDATE cnt SET n = n + 1 WHERE id = 1; END",
    ] {
        run(&mut main, sql);
    }
    let ddl = [
        "ALTER TABLE log ADD COLUMN c INT DEFAULT 3 FIRST",
        "ALTER TABLE log DROP COLUMN c",
        "CREATE TABLE other (a INT)",
        "DROP TABLE other",
        "ALTER TABLE cnt ADD COLUMN z INT",
        "CREATE INDEX w ON log (w)",
    ];
    let written = AtomicU64::new(0);
    with_writers(
        &sc,
        8,
        |session, _| {
            let done = (|| {
                session.execute_one("BEGIN")?;
                session.execute_one("INSERT INTO t (a) VALUES (1), (2)")?;
                thread::sleep(Duration::from_millis(1));
                session.execute_one("INSERT INTO t (a) VALUES (3)")?;
                session.execute_one("COMMIT")
            })();
            match done {
                Ok(_) => written.fetch_add(3, Ordering::Relaxed),
                Err(_) => {
                    session.execute_one("ROLLBACK")?;
                    0
                }
            };
            Ok(())
        },
        || {
            for sql in ddl {
                let started = Instant::now();
                run(&mut main, sql);
                assert!(started.elapsed() < HANG, "{sql}");
                thread::sleep(Duration::from_millis(5));
            }
        },
    );
    let written = i64::try_from(written.into_inner()).unwrap();
    assert!(written > 0);
    assert_eq!(number(&mut main, "SELECT COUNT(*) FROM t"), written);
    assert_eq!(number(&mut main, "SELECT n FROM cnt"), written);
    let logged = "SELECT COUNT(*) FROM t JOIN log ON log.w = t.id";
    assert_eq!(number(&mut main, logged), written);
}

/// Other sessions create and drop other tables without a pause. That must not keep a statement from
/// running, in a transaction or not.
#[test]
fn statements_finish_however_much_other_ddl_runs() {
    let tmp = TempDir::new("storm");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TABLE s (id INT PRIMARY KEY, a INT)",
        "INSERT INTO s VALUES (1, 1), (2, 2)",
        "CREATE TABLE fires (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TABLE log (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TRIGGER logs AFTER INSERT ON fires FOR EACH ROW INSERT INTO log (a) VALUES (NEW.a)",
        "CREATE VIEW v AS SELECT * FROM t",
    ] {
        run(&mut main, sql);
    }
    let statements = [
        "INSERT INTO t (a) VALUES ((SELECT MAX(a) FROM s))",
        "INSERT INTO t SET a = (SELECT MAX(a) FROM s)",
        "INSERT INTO v (a) VALUES ((SELECT MAX(a) FROM s))",
        "INSERT INTO fires (a) VALUES ((SELECT MAX(a) FROM s))",
        "REPLACE INTO t (id, a) VALUES (1, (SELECT MAX(a) FROM s))",
        "INSERT INTO t (id, a) VALUES (1, (SELECT 5)) ON DUPLICATE KEY UPDATE a = a + 1",
        "INSERT INTO t (id, a) VALUES (1, 1) ON DUPLICATE KEY UPDATE a = (SELECT MAX(a) FROM s)",
        "INSERT INTO t (id, a) SELECT id, a FROM s ON DUPLICATE KEY UPDATE a = VALUES(a)",
        "INSERT INTO fires (a) SELECT a FROM s",
        "UPDATE t SET a = (SELECT MAX(a) FROM s) WHERE id = 1",
        "UPDATE t JOIN s ON s.id = t.id SET t.a = s.a + 1",
        "DELETE t FROM t JOIN s ON s.id = t.id WHERE t.a > (SELECT MAX(a) FROM s)",
        "DELETE FROM v WHERE id > (SELECT MAX(id) FROM s)",
        "SELECT COUNT(*) FROM v",
    ];
    // The other sessions stop by themselves, so that a statement that waits for them fails here.
    let end = Instant::now() + 2 * HANG;
    let limit = HANG / 2;
    let slow = with_writers(
        &sc,
        4,
        |session, writer| {
            if Instant::now() < end {
                session.execute_one(&format!("CREATE TABLE other_{writer} (a INT)"))?;
                session.execute_one(&format!("DROP TABLE other_{writer}"))?;
            }
            Ok(())
        },
        || {
            let mut slow = Vec::new();
            for begin in ["DO 0", "BEGIN", "SET autocommit = 0"] {
                for sql in statements {
                    for _ in 0..4 {
                        run(&mut main, begin);
                        let started = Instant::now();
                        run(&mut main, sql);
                        if started.elapsed() > limit {
                            slow.push(format!("{begin}; {sql}"));
                        }
                        run(&mut main, "COMMIT");
                    }
                }
            }
            slow
        },
    );
    assert!(slow.is_empty(), "{slow:#?}");
}

/// A statement that has to look up its tables again writes to those that it then finds.
#[test]
fn a_statement_follows_the_views_and_triggers_that_change_under_it() {
    let tmp = TempDir::new("follow");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let mut main = session(&sc);
    for sql in [
        "CREATE TABLE one (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TABLE two (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "CREATE TABLE log (n INT)",
        "CREATE TABLE s (id INT PRIMARY KEY, a INT)",
        "INSERT INTO s VALUES (1, 1), (2, 2)",
        "CREATE VIEW v AS SELECT * FROM one",
    ] {
        run(&mut main, sql);
    }
    let written = AtomicU64::new(0);
    let sources = ["VALUES ((SELECT MAX(a) FROM s))", "SELECT MAX(a) FROM s"];
    with_writers(
        &sc,
        4,
        |session, writer| {
            if writer % 2 == 0 {
                session.execute_one("BEGIN")?;
            }
            let insert = format!("INSERT INTO v (a) {}", sources[writer / 2]);
            let inserted = session.execute_one(&insert);
            session.execute_one("COMMIT")?;
            if inserted.is_ok() {
                written.fetch_add(1, Ordering::Relaxed);
            }
            inserted.map(drop)
        },
        || {
            for _ in 0..40 {
                for table in ["two", "one"] {
                    for sql in [
                        "DROP TRIGGER IF EXISTS logs",
                        &format!("CREATE OR REPLACE VIEW v AS SELECT * FROM {table}"),
                        &format!(
                            "CREATE TRIGGER logs AFTER INSERT ON {table} FOR EACH ROW \
                             INSERT INTO log VALUES (NEW.a)"
                        ),
                    ] {
                        run(&mut main, sql);
                    }
                }
            }
        },
    );
    let written = i64::try_from(written.into_inner()).unwrap();
    assert!(written > 0);
    let stored = "SELECT (SELECT COUNT(*) FROM one) + (SELECT COUNT(*) FROM two)";
    assert_eq!(number(&mut main, stored), written);
    let logged = number(&mut main, "SELECT COUNT(*) FROM log WHERE n = 2");
    assert!(0 < logged && logged <= written, "{logged} of {written}");
}

/// An open transaction keeps the definitions that its inserts used, and no others.
#[test]
fn an_insert_that_reads_locks_the_definitions_it_needs() {
    let tmp = TempDir::new("needs");
    let sc = SharedCatalog::open(&tmp.0).unwrap();
    let (mut main, mut other) = (session(&sc), session(&sc));
    for sql in [
        "CREATE TABLE p (id INT PRIMARY KEY, a INT)",
        "CREATE TABLE c (pid INT, FOREIGN KEY (pid) REFERENCES p (id) ON DELETE CASCADE)",
        "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
        "INSERT INTO p VALUES (1, 1)",
    ] {
        run(&mut main, sql);
    }
    run(&mut other, "SET lock_wait_timeout = 1");
    let reads = "INSERT INTO t (a) VALUES ((SELECT MAX(id) FROM p))";
    let inserts = "INSERT INTO p VALUES ((SELECT COUNT(*) + 5 FROM t), 1)";
    let replaces = "REPLACE INTO p VALUES (9, (SELECT COUNT(*) FROM t))";
    for (sql, changed, is_locked) in [
        (reads, "t", true),
        (reads, "p", true),
        (reads, "c", false),
        (inserts, "p", true),
        (inserts, "t", true),
        (inserts, "c", false),
        (replaces, "c", true),
    ] {
        run(&mut main, "BEGIN");
        run(&mut main, sql);
        let altered = other.execute_one(&format!("ALTER TABLE {changed} COMMENT 'x'"));
        assert_eq!(
            altered.err().map(|e| e.errno),
            is_locked.then_some(1205),
            "{sql} {changed}"
        );
        run(&mut main, "ROLLBACK");
    }
}
