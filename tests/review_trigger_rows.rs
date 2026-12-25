//! What a row and a trigger see of the statement that they belong to. The expected values are those
//! of MySQL 8.4.10.

use rustsql::auth::AccountStore;
use rustsql::server::CONNECTION_THREAD_STACK_BYTES;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

fn session() -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, SharedCatalog::new());
    run(
        &mut session,
        &[
            "CREATE TABLE src (id INT PRIMARY KEY, v INT)",
            "INSERT INTO src VALUES (1, 10), (2, 20), (3, 30)",
            "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
            "CREATE TRIGGER count_rows AFTER INSERT ON t FOR EACH ROW SET @c = @c + 1",
            "SET @c = 10",
        ],
    );
    session
}

fn run(session: &mut Session, statements: &[&str]) {
    for sql in statements {
        session
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("{sql}: {other:?}"),
    }
}

fn numbers(session: &mut Session, sql: &str) -> Vec<i64> {
    let number = |value: &Value| value.to_string().parse().unwrap();
    rows(session, sql)
        .iter()
        .map(|row| number(&row[0]))
        .collect()
}

/// Runs `insert` with `@c = 10` and gives what it has stored in `t.a`.
fn stored(session: &mut Session, insert: &str) -> Vec<i64> {
    run(session, &["DELETE FROM t", "SET @c = 10", insert]);
    numbers(session, "SELECT a FROM t ORDER BY id")
}

#[test]
fn a_row_is_computed_after_the_triggers_of_the_rows_before() {
    let mut s = session();
    for (insert, expected) in [
        ("VALUES (@c), (@c), (@c)", [10, 11, 12]),
        (
            "VALUES ((SELECT @c)), ((SELECT MAX(v) + @c FROM src)), (@c)",
            [10, 41, 12],
        ),
        ("SELECT @c FROM src", [10, 11, 12]),
        ("SELECT @c + v FROM src", [20, 31, 42]),
        ("SELECT @c + v AS x FROM src ORDER BY x DESC", [40, 31, 22]),
        ("SELECT IF(v > 10, @c, 0) FROM src", [0, 11, 12]),
        (
            "SELECT (SELECT v + @c FROM src i WHERE i.id = src.id) FROM src",
            [20, 31, 42],
        ),
        (
            "SELECT (SELECT MAX(v) + @c FROM src) FROM src",
            [40, 41, 42],
        ),
        ("SELECT @c + COUNT(*) FROM src GROUP BY id", [11, 12, 13]),
        ("SELECT @c := @c + v FROM src", [20, 41, 72]),
        // The rows of these are complete in a temporary table before the first is stored.
        ("SELECT DISTINCT @c + v FROM src", [20, 30, 40]),
        ("SELECT @c + v AS x FROM src GROUP BY x", [20, 30, 40]),
        (
            "SELECT @c UNION ALL SELECT @c UNION ALL SELECT @c",
            [10, 10, 10],
        ),
    ] {
        assert_eq!(
            stored(&mut s, &format!("INSERT INTO t (a) {insert}")),
            expected,
            "{insert}"
        );
    }
    assert_eq!(
        stored(&mut s, "INSERT INTO t SELECT NULL, x.v + @c FROM src x"),
        [20, 31, 42]
    );
    let star = "INSERT INTO t SELECT x.*, @c FROM (SELECT id + 100 FROM src) x";
    assert_eq!(stored(&mut s, star), [10, 11, 12]);
    let star = "INSERT INTO t SELECT @c * 1000, x.* FROM (SELECT v FROM src) x";
    run(&mut s, &["DELETE FROM t", "SET @c = 10", star]);
    assert_eq!(
        numbers(&mut s, "SELECT id FROM t ORDER BY id"),
        [10_000, 11_000, 12_000]
    );
}

/// Mistakes that do not depend on the values are found before a trigger runs, others only when
/// their row is reached.
#[test]
fn a_row_with_an_error_comes_after_the_triggers_of_the_rows_before() {
    let mut s = session();
    for (insert, errno, left) in [
        ("INSERT INTO t (a) VALUES (1), (nix)", 1054, 10),
        (
            "INSERT INTO t (a) VALUES (1), ((SELECT nix + @c FROM src))",
            1054,
            10,
        ),
        ("INSERT INTO t (a) VALUES (1), (1, 2)", 1136, 10),
        (
            "INSERT INTO t (a) SELECT @c, 1 FROM src WHERE id > 10",
            1136,
            10,
        ),
        ("INSERT INTO t (a) VALUES (1), ('x')", 1366, 11),
        (
            "INSERT INTO t (a) VALUES (@c), ((SELECT v + @c FROM src))",
            1242,
            11,
        ),
        (
            "INSERT INTO t (a) SELECT IF(id = 3, 'x', @c) FROM src",
            1366,
            12,
        ),
        (
            "INSERT INTO t VALUES (7, 1), (7, @c := @c + 100), (8, @c := 0)",
            1062,
            111,
        ),
    ] {
        run(&mut s, &["DELETE FROM t", "SET @c = 10"]);
        let err = s.execute_one(insert).unwrap_err();
        assert_eq!(err.errno, errno, "{insert}");
        assert_eq!(numbers(&mut s, "SELECT @c"), [left], "{insert}");
        assert!(rows(&mut s, "SELECT * FROM t").is_empty(), "{insert}");
    }
}

/// The new row gets an id that no row has, so the row with id 0 is not in its way.
#[test]
fn a_row_without_an_id_replaces_nothing() {
    let mut s = session();
    run(
        &mut s,
        &[
            "CREATE TABLE u (id INT AUTO_INCREMENT, a INT, UNIQUE KEY (id))",
            "CREATE TRIGGER gone AFTER DELETE ON u FOR EACH ROW SET @gone = OLD.id",
            "CREATE TRIGGER new_row BEFORE INSERT ON u FOR EACH ROW SET @new = NEW.id",
            "CREATE TRIGGER changed BEFORE UPDATE ON u FOR EACH ROW SET @changed = OLD.id",
            "SET sql_mode = CONCAT(@@sql_mode, ',NO_AUTO_VALUE_ON_ZERO')",
            "INSERT INTO u VALUES (0, 5)",
            "SET sql_mode = DEFAULT",
            "REPLACE INTO u (a) VALUES (6)",
            "REPLACE INTO u VALUES (0, 7), (NULL, 8)",
            "INSERT INTO u (a) VALUES (9) ON DUPLICATE KEY UPDATE a = 100",
            "INSERT INTO u VALUES (0, 10) ON DUPLICATE KEY UPDATE a = 100",
        ],
    );
    assert_eq!(
        numbers(&mut s, "SELECT a FROM u ORDER BY id"),
        [5, 6, 7, 8, 9, 10]
    );
    assert_eq!(
        rows(&mut s, "SELECT @gone, @changed"),
        [[Value::Null, Value::Null]]
    );
}

/// Every row and every trigger of a statement has the same time.
#[test]
fn now_is_one_time_for_a_statement_and_its_triggers() {
    let mut s = session();
    run(
        &mut s,
        &[
            "CREATE TABLE q (id INT PRIMARY KEY, at DATETIME(6), s INT)",
            "CREATE TABLE log (id INT PRIMARY KEY, at DATETIME(6))",
            "CREATE TRIGGER qi AFTER INSERT ON q FOR EACH ROW INSERT INTO log VALUES (NEW.id, NOW(6))",
            "CREATE TRIGGER qi2 AFTER INSERT ON q FOR EACH ROW SET @s = SLEEP(0.01)",
            "CREATE TRIGGER qu BEFORE UPDATE ON q FOR EACH ROW SET NEW.at = NOW(6), NEW.s = SLEEP(0.01)",
            "CREATE TRIGGER qd AFTER DELETE ON q FOR EACH ROW UPDATE log SET at = NOW(6) WHERE id = OLD.id AND SLEEP(0.01) = 0",
            "INSERT INTO q (id, at) VALUES (1, NOW(6)), (2, NOW(6)), (3, NOW(6))",
        ],
    );
    let times = "SELECT COUNT(DISTINCT at) FROM (SELECT at FROM q UNION ALL SELECT at FROM log) x";
    assert_eq!(numbers(&mut s, times), [1]);
    run(&mut s, &["UPDATE q SET at = NULL"]);
    assert_eq!(numbers(&mut s, "SELECT COUNT(DISTINCT at) FROM q"), [1]);
    assert_eq!(
        numbers(&mut s, times),
        [2],
        "a later statement has a later time"
    );
    run(&mut s, &["DELETE FROM q"]);
    assert_eq!(numbers(&mut s, "SELECT COUNT(DISTINCT at) FROM log"), [1]);
}

/// A trigger runs with the rights of its definer, but `USER()` is still the client.
#[test]
fn user_is_the_client_and_current_user_the_definer() {
    let accounts = AccountStore::new_in_memory("root", "Root#1234").unwrap();
    let catalog = SharedCatalog::new();
    let session = |user: &str, host: &str| {
        let config = SessionConfig {
            current_user: Some(user.to_owned()),
            current_host: host.to_owned(),
            database: Some("app".to_owned()),
            ..SessionConfig::default()
        };
        Session::with_shared_catalog(config, catalog.clone()).with_account_store(accounts.clone())
    };
    let mut root = session("root", "127.0.0.1");
    run(
        &mut root,
        &[
            "CREATE TABLE orders (id INT PRIMARY KEY)",
            "CREATE TABLE log (id INT, client VARCHAR(80), session VARCHAR(80), definer VARCHAR(80))",
            "CREATE TRIGGER second AFTER INSERT ON log FOR EACH ROW SET @client = USER()",
            "CREATE TRIGGER first AFTER INSERT ON orders FOR EACH ROW
             INSERT INTO log VALUES (NEW.id, USER(), SESSION_USER(), CURRENT_USER())",
            "CREATE USER 'app_u'@'%' IDENTIFIED BY 'App#12345'",
            "GRANT INSERT ON app.orders TO 'app_u'@'%'",
        ],
    );
    let mut client = session("app_u", "%");
    run(&mut client, &["INSERT INTO orders VALUES (1)"]);
    let text = |values: &[&str]| -> Vec<Value> {
        values
            .iter()
            .map(|v| Value::Text((*v).to_owned()))
            .collect()
    };
    assert_eq!(
        rows(&mut root, "SELECT client, session, definer FROM log"),
        [text(&["app_u@%", "app_u@%", "root@127.0.0.1"])]
    );
    assert_eq!(
        rows(&mut client, "SELECT @client, USER(), CURRENT_USER()"),
        [text(&["app_u@%", "app_u@%", "app_u@%"])]
    );
}

/// Runs `scenario` with the stack that a connection has.
fn on_connection_stack(scenario: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(scenario)
        .unwrap()
        .join()
        .unwrap();
}

/// As many triggers may fire each other as the stack takes, and one more is an error.
#[test]
fn a_long_chain_of_triggers_ends_before_the_stack_does() {
    const TABLES: usize = 170;
    on_connection_stack(|| {
        let mut s = session();
        run(&mut s, &["CREATE VIEW v AS SELECT MAX(id) AS id FROM src"]);
        for i in 0..TABLES {
            run(&mut s, &[&format!("CREATE TABLE c{i} (a INT, b INT)")]);
        }
        for i in 1..TABLES {
            // Something at every level that needs stack of its own.
            let sum = "1 + ".repeat(20);
            run(
                &mut s,
                &[&format!(
                    "CREATE TRIGGER t{i} BEFORE INSERT ON c{} FOR EACH ROW BEGIN IF NEW.a > 0 THEN \
                     INSERT INTO c{i} SELECT NEW.a + 1, {sum} (SELECT id FROM v) FROM src WHERE id = 1; \
                     END IF; END",
                    i - 1
                )],
            );
        }
        let first = TABLES - 100;
        run(&mut s, &[&format!("INSERT INTO c{first} VALUES (1, 1)")]);
        let last = format!("SELECT a FROM c{}", TABLES - 1);
        assert_eq!(numbers(&mut s, &last), [100]);

        let err = s.execute_one("INSERT INTO c0 VALUES (1, 1)").unwrap_err();
        assert_eq!(err.errno, 1436, "{err}");
        assert_eq!(numbers(&mut s, &last), [100], "nothing of it is left");
        run(
            &mut s,
            &["SELECT 1", &format!("INSERT INTO c{first} VALUES (1, 1)")],
        );
        assert_eq!(numbers(&mut s, &last), [100, 100]);
    });
}
