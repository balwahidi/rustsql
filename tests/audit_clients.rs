//! What ordinary clients do when they connect and set up a session. Expected values follow
//! MySQL 8.4.9.

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

fn rows(s: &mut Session, sql: &str) -> Vec<String> {
    match s
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("`{sql}`: {} {}", e.errno, e.message))
    {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect(),
        QueryOutput::Exec { .. } => Vec::new(),
    }
}

fn run(s: &mut Session, statements: &[&str]) {
    for sql in statements {
        rows(s, sql);
    }
}

fn check(s: &mut Session, sql: &str, expected: &[&str]) {
    assert_eq!(rows(s, sql), expected, "`{sql}`");
}

fn errno(s: &mut Session, sql: &str) -> u16 {
    match s.execute_one(sql) {
        Ok(_) => 0,
        Err(e) => e.errno,
    }
}

fn warnings(s: &Session) -> Vec<u16> {
    s.last_warnings().iter().map(|w| w.code).collect()
}

#[test]
fn connector_variables_are_known_and_settable() {
    let mut s = Session::new();
    check(
        &mut s,
        "SELECT @@init_connect, @@interactive_timeout, @@license, @@wait_timeout, \
         @@net_write_timeout, @@performance_schema, @@system_time_zone, \
         @@transaction_read_only",
        &[",28800,GPL,28800,60,1,UTC,0"],
    );
    run(
        &mut s,
        &[
            "SET SESSION wait_timeout = 100, interactive_timeout = 200",
            "SET sql_safe_updates = 0, sql_select_limit = DEFAULT, sql_auto_is_null = 0",
            "SET SESSION group_concat_max_len = 1000000",
            "SET optimizer_switch = 'mrr=off'",
        ],
    );
    check(&mut s, "SELECT @@wait_timeout", &["100"]);
    check(
        &mut s,
        "SHOW VARIABLES WHERE Variable_name = 'sql_safe_updates'",
        &["sql_safe_updates,OFF"],
    );
    assert_eq!(errno(&mut s, "SET license = 'x'"), 1238);
    assert_eq!(errno(&mut s, "SET init_connect = 'x'"), 1229);
    assert_eq!(errno(&mut s, "SET sql_auto_is_null = 1"), 1231);
    assert_eq!(errno(&mut s, "SELECT @@session.license"), 1238);
    assert_eq!(errno(&mut s, "SELECT @@global.last_insert_id"), 1238);
}

#[test]
fn set_global_reaches_new_sessions_only() {
    let catalog = SharedCatalog::new();
    let admin = SessionConfig {
        current_user: None,
        ..SessionConfig::default()
    };
    let mut a = Session::with_shared_catalog(admin.clone(), catalog.clone());
    run(&mut a, &["SET GLOBAL group_concat_max_len = 2000"]);
    check(&mut a, "SELECT @@group_concat_max_len > 2000", &["1"]);
    check(&mut a, "SELECT @@global.group_concat_max_len", &["2000"]);
    let mut b = Session::with_shared_catalog(admin, catalog);
    check(&mut b, "SELECT @@group_concat_max_len", &["2000"]);
}

#[test]
fn sql_modes_are_accepted_and_reported_in_mysql_order() {
    let mut s = Session::new();
    run(&mut s, &["SET sql_mode = 'TRADITIONAL'"]);
    check(
        &mut s,
        "SELECT @@sql_mode",
        &[
            "STRICT_TRANS_TABLES,STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,\
           ERROR_FOR_DIVISION_BY_ZERO,TRADITIONAL,NO_ENGINE_SUBSTITUTION",
        ],
    );
    run(&mut s, &["SET sql_mode = 'ANSI'"]);
    check(
        &mut s,
        "SELECT @@sql_mode",
        &["REAL_AS_FLOAT,PIPES_AS_CONCAT,ANSI_QUOTES,IGNORE_SPACE,ONLY_FULL_GROUP_BY,ANSI"],
    );
    run(&mut s, &["SET sql_mode = 'STRICT_TRANS_TABLES'"]);
    assert_eq!(warnings(&s), [3135]);
    run(&mut s, &["SET sql_mode = ''"]);
    check(&mut s, "SELECT @@sql_mode", &[""]);
    assert_eq!(errno(&mut s, "SET sql_mode = 'NO_SUCH_MODE'"), 1231);
}

#[test]
fn division_by_zero_follows_the_mode() {
    let mut s = Session::new();
    run(&mut s, &["CREATE TABLE t (a INT)"]);
    check(&mut s, "SELECT 1 / 0", &["NULL"]);
    assert_eq!(warnings(&s), [0u16; 0]);
    run(
        &mut s,
        &["SET sql_mode = 'STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO'"],
    );
    check(&mut s, "SELECT 1 DIV 0", &["NULL"]);
    assert_eq!(warnings(&s), [1365]);
    assert_eq!(errno(&mut s, "INSERT INTO t VALUES (1 % 0)"), 1365);
}

#[test]
fn charsets_of_the_connection() {
    let mut s = Session::new();
    for (charset, collation) in [
        ("utf8", "utf8mb3_general_ci"),
        ("latin1", "latin1_swedish_ci"),
        ("ascii", "ascii_general_ci"),
        ("binary", "binary"),
        ("utf8mb4", "utf8mb4_0900_ai_ci"),
    ] {
        run(&mut s, &[&format!("SET NAMES {charset}")]);
        check(&mut s, "SELECT @@collation_connection", &[collation]);
    }
    run(&mut s, &["SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"]);
    assert_eq!(errno(&mut s, "SET NAMES klingon"), 1115);
    assert_eq!(errno(&mut s, "SET NAMES latin1 COLLATE utf8mb4_bin"), 1253);
}

#[test]
fn transaction_characteristics() {
    let mut s = Session::new();
    run(&mut s, &["CREATE TABLE t (a INT)"]);
    run(&mut s, &["START TRANSACTION READ ONLY"]);
    assert_eq!(errno(&mut s, "INSERT INTO t VALUES (1)"), 1792);
    run(&mut s, &["COMMIT", "INSERT INTO t VALUES (1)"]);
    // Without a scope: the next transaction only.
    run(&mut s, &["SET TRANSACTION READ ONLY"]);
    assert_eq!(errno(&mut s, "INSERT INTO t VALUES (2)"), 1792);
    run(&mut s, &["INSERT INTO t VALUES (2)"]);
    run(&mut s, &["SET SESSION TRANSACTION READ ONLY"]);
    check(&mut s, "SELECT @@transaction_read_only", &["1"]);
    assert_eq!(errno(&mut s, "DELETE FROM t"), 1792);
    run(&mut s, &["SET SESSION TRANSACTION READ WRITE", "BEGIN"]);
    assert_eq!(
        errno(&mut s, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"),
        1568
    );
    run(&mut s, &["INSERT INTO t VALUES (3)", "ROLLBACK AND CHAIN"]);
    assert!(s.in_transaction());
    run(&mut s, &["COMMIT WORK AND NO CHAIN NO RELEASE"]);
    assert!(!s.in_transaction());
    for level in ["READ UNCOMMITTED", "SERIALIZABLE"] {
        run(
            &mut s,
            &[&format!("SET SESSION TRANSACTION ISOLATION LEVEL {level}")],
        );
        check(
            &mut s,
            "SELECT @@transaction_isolation",
            &[&level.replace(' ', "-")],
        );
    }
    check(&mut s, "SELECT COUNT(*) FROM t", &["2"]);
}

#[test]
fn variables_that_change_results_really_do() {
    let mut s = Session::new();
    run(
        &mut s,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
            "SET auto_increment_increment = 10, auto_increment_offset = 5",
            "INSERT INTO t (a) VALUES (1), (2), (3)",
        ],
    );
    check(&mut s, "SELECT id FROM t", &["5", "15", "25"]);
    run(&mut s, &["SET sql_select_limit = 2"]);
    check(&mut s, "SELECT a FROM t ORDER BY a", &["1", "2"]);
    check(
        &mut s,
        "SELECT a FROM t ORDER BY a LIMIT 3",
        &["1", "2", "3"],
    );
    run(&mut s, &["SET sql_select_limit = DEFAULT"]);
    run(&mut s, &["SET group_concat_max_len = 4"]);
    check(
        &mut s,
        "SELECT GROUP_CONCAT(a ORDER BY a) FROM t",
        &["1,2,"],
    );
    assert_eq!(warnings(&s), [1260]);
    run(&mut s, &["SET div_precision_increment = 6"]);
    check(&mut s, "SELECT 1 / 3", &["0.333333"]);
    run(&mut s, &["SET timestamp = 1000000000"]);
    check(&mut s, "SELECT NOW()", &["2001-09-09 01:46:40"]);
    run(&mut s, &["SET sql_safe_updates = 1"]);
    assert_eq!(errno(&mut s, "DELETE FROM t"), 1175);
    assert_eq!(errno(&mut s, "UPDATE t SET a = 0 WHERE a = 1"), 1175);
    run(
        &mut s,
        &["DELETE FROM t WHERE id = 5", "DELETE FROM t LIMIT 1"],
    );
    run(&mut s, &["SET sql_require_primary_key = 1"]);
    assert_eq!(errno(&mut s, "CREATE TABLE u (a INT)"), 3750);
}

#[test]
fn time_zone_converts_timestamps_and_not_datetimes() {
    let dir = std::env::temp_dir().join(format!("rustsql_audit_clients_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let catalog = SharedCatalog::open(&dir).unwrap();
    let mut s = Session::with_shared_catalog(SessionConfig::default(), catalog);
    run(
        &mut s,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, ts TIMESTAMP NULL, dt DATETIME, KEY (ts))",
            "SET time_zone = '+02:00'",
            "INSERT INTO t VALUES (1, '2024-01-01 12:00:00', '2024-01-01 12:00:00')",
            "BEGIN",
            "INSERT INTO t VALUES (2, '2024-01-01 13:00:00', '2024-01-01 13:00:00')",
        ],
    );
    check(
        &mut s,
        "SELECT ts FROM t ORDER BY id",
        &["2024-01-01 12:00:00", "2024-01-01 13:00:00"],
    );
    run(&mut s, &["COMMIT", "SET time_zone = '-05:30'"]);
    check(
        &mut s,
        "SELECT ts, dt FROM t WHERE id = 2",
        &["2024-01-01 05:30:00,2024-01-01 13:00:00"],
    );
    check(
        &mut s,
        "SELECT id FROM t WHERE ts = '2024-01-01 04:30:00'",
        &["1"],
    );
    run(&mut s, &["SET time_zone = 'UTC'"]);
    check(
        &mut s,
        "SELECT ts FROM t ORDER BY ts",
        &["2024-01-01 10:00:00", "2024-01-01 11:00:00"],
    );
    assert_eq!(errno(&mut s, "SET time_zone = 'Mars/Olympus'"), 1298);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn show_statements_of_gui_tools() {
    let mut s = Session::new();
    for sql in [
        "SHOW ENGINES",
        "SHOW STORAGE ENGINES",
        "SHOW PLUGINS",
        "SHOW PRIVILEGES",
        "SHOW TRIGGERS",
        "SHOW EVENTS FROM app_db",
        "SHOW FUNCTION STATUS WHERE Db = 'app_db'",
        "SHOW PROCEDURE STATUS LIKE 'x%'",
        "SHOW BINARY LOG STATUS",
        "SHOW OPEN TABLES",
        "SHOW ERRORS",
    ] {
        rows(&mut s, sql);
    }
    check(&mut s, "SHOW COUNT(*) WARNINGS", &["0"]);
    check(&mut s, "SHOW COUNT(*) ERRORS", &["0"]);
    run(&mut s, &["CREATE TABLE t (id INT PRIMARY KEY, a INT)"]);
    check(
        &mut s,
        "SHOW COLUMNS FROM t WHERE Field = 'a'",
        &["a,int,YES,,NULL,"],
    );
    assert_eq!(
        rows(&mut s, "SHOW INDEX FROM t WHERE Key_name = 'PRIMARY'").len(),
        1
    );
}

#[test]
fn only_full_group_by_checks_dependencies() {
    let mut s = Session::new();
    run(
        &mut s,
        &[
            "CREATE TABLE p (id INT PRIMARY KEY, name VARCHAR(10), v INT)",
            "INSERT INTO p VALUES (1, 'a', 10), (2, 'a', 20)",
        ],
    );
    check(&mut s, "SELECT name, v FROM p GROUP BY name", &["a,10"]);
    run(&mut s, &["SET sql_mode = 'ONLY_FULL_GROUP_BY'"]);
    assert_eq!(errno(&mut s, "SELECT name, v FROM p GROUP BY name"), 1055);
    assert_eq!(errno(&mut s, "SELECT name, COUNT(*) FROM p"), 1140);
    assert_eq!(
        errno(&mut s, "SELECT DISTINCT name FROM p ORDER BY v"),
        3065
    );
    for sql in [
        "SELECT id, name, v FROM p GROUP BY id",
        "SELECT name AS n, SUM(v) FROM p GROUP BY n ORDER BY n",
        "SELECT v + 1, COUNT(*) FROM p GROUP BY v + 1",
        "SELECT name, v FROM p WHERE v = 10 GROUP BY name",
        "SELECT DISTINCT name FROM p ORDER BY name",
    ] {
        rows(&mut s, sql);
    }
}

#[test]
fn non_strict_mode_clips_and_warns() {
    let mut s = Session::new();
    run(
        &mut s,
        &[
            "CREATE TABLE q (id INT PRIMARY KEY, a INT NOT NULL, b VARCHAR(3) NOT NULL, c TINYINT)",
            "SET sql_mode = ''",
            "INSERT INTO q (id, c) VALUES (1, 1000)",
        ],
    );
    let mut codes = warnings(&s);
    codes.sort_unstable();
    assert_eq!(codes, [1264, 1364, 1364]);
    run(&mut s, &["INSERT INTO q VALUES (2, '12abc', 'toolong', 1)"]);
    assert_eq!(warnings(&s), [1265, 1265]);
    check(&mut s, "SELECT * FROM q", &["1,0,,127", "2,12,too,1"]);
    // Zero dates cannot be stored, so an omitted date is refused rather than given another value.
    run(
        &mut s,
        &["CREATE TABLE qd (id INT PRIMARY KEY, d DATE NOT NULL)"],
    );
    assert_eq!(errno(&mut s, "INSERT INTO qd (id) VALUES (1)"), 1364);
    // An ENUM has an implicit default in every mode: no error and no warning.
    run(
        &mut s,
        &[
            "SET sql_mode = 'STRICT_ALL_TABLES'",
            "CREATE TABLE qe (id INT PRIMARY KEY, e ENUM('x','y') NOT NULL)",
            "INSERT INTO qe (id) VALUES (1)",
            "INSERT INTO qe VALUES (2, DEFAULT)",
        ],
    );
    assert!(warnings(&s).is_empty());
    check(&mut s, "SELECT * FROM qe", &["1,x", "2,x"]);
}

#[test]
fn names_among_other_assignments() {
    let mut s = Session::new();
    run(
        &mut s,
        &["SET NAMES latin1, @@SESSION.sql_auto_is_null = 0, @@SESSION.wait_timeout = 2147483"],
    );
    check(&mut s, "SELECT @@character_set_client", &["latin1"]);
    run(
        &mut s,
        &["SET sql_notes = 1, NAMES utf8mb4 COLLATE utf8mb4_bin"],
    );
    check(&mut s, "SELECT @@collation_connection", &["utf8mb4_bin"]);
    run(&mut s, &["CREATE TABLE b (f BOOLEAN)"]);
    check(&mut s, "SHOW COLUMNS FROM b", &["f,tinyint(1),YES,,NULL,"]);
}

#[test]
fn information_schema_columns_that_orms_select() {
    let mut s = Session::new();
    run(&mut s, &["CREATE TABLE t (id INT PRIMARY KEY, a INT)"]);
    check(
        &mut s,
        "SELECT data_length + index_length, table_comment FROM information_schema.tables \
         WHERE table_schema = DATABASE() AND table_name = 't'",
        &["0,"],
    );
    check(
        &mut s,
        "SELECT generation_expression, srs_id FROM information_schema.columns \
         WHERE table_schema = DATABASE() AND table_name = 't' AND column_name = 'a'",
        &[",NULL"],
    );
    rows(
        &mut s,
        "SELECT column_name FROM information_schema.column_statistics",
    );
}

#[test]
fn performance_schema_variable_tables() {
    let mut s = Session::new();
    run(&mut s, &["SET SESSION wait_timeout = 99"]);
    check(
        &mut s,
        "SELECT variable_value FROM performance_schema.session_variables \
         WHERE variable_name = 'wait_timeout'",
        &["99"],
    );
    check(
        &mut s,
        "SELECT variable_value FROM performance_schema.global_variables \
         WHERE variable_name = 'wait_timeout'",
        &["28800"],
    );
}
