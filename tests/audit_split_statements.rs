//! A text of several statements is cut where the server reads the end of each: quotes follow the
//! `sql_mode`, and the body of a trigger is one statement. Also files of `mysqldump` that change
//! the mode on the way.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use rustsql::protocol::{CLIENT_MULTI_RESULTS, CLIENT_MULTI_STATEMENTS, COM_QUERY};
use rustsql::{
    LoopbackServer, QueryOutput, QuoteRules, ServerConfig, Session, Value, check_import_sql,
    export_logical_sql_from_dir, import_logical_sql, split_statements,
};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, TempDir};

fn server() -> LoopbackServer {
    LoopbackServer::bind(ServerConfig::new(0, "root", "root", "app")).unwrap()
}

fn connect(server: &LoopbackServer) -> Client {
    Login::new("root", "root")
        .db("app")
        .caps(CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS)
        .connect(server.port())
        .unwrap()
}

/// The first value of each result of a text of several statements, `ok` for one without rows.
fn results(client: &mut Client, sql: &str) -> Vec<String> {
    client.command(COM_QUERY, sql.as_bytes());
    let mut out = Vec::new();
    loop {
        let (reply, more) = client.reply();
        out.push(match reply {
            Reply::Rows { rows, .. } => rows[0][0].clone().unwrap_or("NULL".to_owned()),
            Reply::Err(error) => format!("{} {}", error.0, error.2),
            _ => "ok".to_owned(),
        });
        if !more {
            return out;
        }
    }
}

fn count(session: &mut Session, sql: &str) -> i64 {
    match session.execute_one(sql).unwrap() {
        QueryOutput::Rows { rows, .. } => match rows[0][0] {
            Value::BigInt(n) => n,
            ref other => panic!("{sql}: {other:?}"),
        },
        other => panic!("{sql}: {other:?}"),
    }
}

#[test]
fn a_semicolon_in_double_quotes_ends_no_statement() {
    let server = server();
    let mut c = connect(&server);
    c.ok("CREATE TABLE t (id INT, a INT, s VARCHAR(20))");
    assert_eq!(
        results(
            &mut c,
            r#"INSERT INTO t VALUES (1,9,"a;b"); SELECT s FROM t; SELECT "it's; ok"; SELECT 3"#
        ),
        ["ok", "a;b", "it's; ok", "3"]
    );
    assert_eq!(
        results(
            &mut c,
            r#"SELECT "a\";b"; SELECT "a"";b"; SELECT 'a";b'; SELECT 2"#
        ),
        ["a\";b", "a\";b", "a\";b", "2"]
    );
}

#[test]
fn double_quotes_follow_the_mode_that_the_same_text_sets() {
    let server = server();
    let mut c = connect(&server);
    assert_eq!(
        results(
            &mut c,
            r#"SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT "a\"; SELECT 'b\'; SELECT "c;d""#
        ),
        ["ok", r"a\", r"b\", "c;d"]
    );
    // A quoted name knows no backslash, the string beside it does.
    assert_eq!(
        results(
            &mut c,
            r#"SET sql_mode='ANSI_QUOTES'; SELECT 1 AS "a\"; SELECT 'a\';b'; SELECT 2 AS "x;y""#
        ),
        ["ok", "1", "a';b", "2"]
    );
    let ansi = QuoteRules {
        ansi_quotes: true,
        no_backslash_escapes: false,
    };
    let sql = r#"SELECT 1 AS "a\"; SELECT 2"#;
    assert_eq!(split_statements(sql, ansi).len(), 2);
    assert_eq!(split_statements(sql, false).len(), 1);
}

#[test]
fn an_if_without_begin_is_one_statement() {
    let server = server();
    let mut c = connect(&server);
    c.ok("CREATE TABLE t (id INT)");
    let head = "TRIGGER x AFTER INSERT ON t FOR EACH ROW";
    // The body, the inserted id, and what `@a` is then.
    for (body, id, a) in [
        (
            "IF NEW.id > 1 THEN SET @a = 1; SET @b = 1; ELSEIF NEW.id = 1 THEN SET @a = 7; \
             ELSE SET @a = 3; END IF",
            1,
            "7",
        ),
        (
            "IF IF(NEW.id > 1, 1, 0) THEN IF 1 THEN SET @a = 11; END IF; SET @b = IF(1, 2, 3); \
             END IF",
            2,
            "11",
        ),
        (
            "BEGIN IF CASE WHEN NEW.id > 1 THEN 1 ELSE 0 END THEN BEGIN SET @a = 21; END; \
             END IF; SET @b = CASE NEW.id WHEN 1 THEN 3 END; END",
            2,
            "21",
        ),
        (
            "IF 1 THEN BEGIN BEGIN END; SET @a = 31; END; END IF",
            2,
            "31",
        ),
        (
            "IF EXISTS (SELECT 1 FROM t WHERE id = 2) THEN SET @b = 'END IF; '; SET @a = \"x;y\"; \
             END IF",
            2,
            "x;y",
        ),
        (
            "BEGIN SET @end = 5, @if = 1; SET @a = CASE WHEN @if THEN @end END; END",
            2,
            "5",
        ),
        ("IF 1 THEN SET @a = CASE WHEN 1 THEN 1. END; END IF", 2, "1"),
        (
            "IF 1 THEN DELETE FROM q WHERE `end` = 1 AND q.end = 1 AND `begin` = 1; SET @a = 41; \
             END IF",
            2,
            "41",
        ),
    ] {
        c.ok("CREATE TABLE IF NOT EXISTS q (`begin` INT, `end` INT, `if` INT)");
        for create in ["CREATE", "CREATE /* ; */ DEFINER = CURRENT_USER()"] {
            let sql = format!(
                "SET @a = 0; {create} {head} {body}; INSERT INTO t VALUES ({id}); \
                 SELECT CONCAT(@a); DROP TRIGGER IF EXISTS x"
            );
            assert_eq!(results(&mut c, &sql), ["ok", "ok", "ok", a, "ok"], "{sql}");
        }
        c.ok("DELETE FROM t");
    }
    assert_eq!(
        results(
            &mut c,
            "CREATE TRIGGER IF NOT EXISTS x BEFORE INSERT ON t FOR EACH ROW IF NEW.id = 0 THEN \
             SET NEW.id = 9; END IF; INSERT INTO t VALUES (0); SELECT id FROM t"
        ),
        ["ok", "ok", "9"]
    );
}

#[test]
fn only_a_trigger_body_keeps_its_semicolons() {
    let parts = |sql| split_statements(sql, false).len();
    for (sql, statements) in [
        ("BEGIN; INSERT INTO t VALUES (1); COMMIT", 3),
        ("BEGIN WORK; SELECT IF(1, 2, 3); ROLLBACK WORK; SELECT 1", 4),
        (
            "DROP TABLE IF EXISTS a; CREATE TABLE IF NOT EXISTS a (b INT); SELECT 1",
            3,
        ),
        (
            "SELECT 1 AS `begin`; SELECT CASE WHEN 1 THEN 2 END; SELECT 1 AS `if`",
            3,
        ),
        ("CREATE VIEW trigger_v AS SELECT IF(1, 2, 3); SELECT 1", 2),
        ("CREATE TRIGGER a AFTER INSERT ON t; SELECT 1", 2),
        (
            "CREATE TRIGGER a AFTER INSERT ON t FOR EACH ROW FOLLOWS `if` IF 1 THEN SET @a = 1; \
             END IF; SELECT 1",
            2,
        ),
        // What only MySQL runs is at least refused as a whole.
        (
            "CREATE TRIGGER a AFTER INSERT ON t FOR EACH ROW x: BEGIN WHILE @a < 5 DO IF @a THEN \
             SET @a = REPEAT('1', 2); END IF; END WHILE; REPEAT SET @a = 1; UNTIL 1 END REPEAT; \
             CASE @a WHEN 1 THEN DELETE FROM t; ELSE IF 1 THEN SET @a = 1; END IF; END CASE; \
             END x; SELECT 1",
            2,
        ),
        (
            "/*!50003 CREATE*/ /*!50017 DEFINER=`a;b`@`%`*/ /*!50003 TRIGGER a AFTER INSERT ON t \
             FOR EACH ROW IF 1 THEN SET @a = 1; END IF */; SELECT 1",
            2,
        ),
        (
            "CREATE DEFINER = \"a;b\"@\"%\" TRIGGER a AFTER INSERT ON t FOR EACH ROW IF 1 THEN \
             SET @a = 1; END IF; SELECT 1",
            2,
        ),
    ] {
        assert_eq!(parts(sql), statements, "{sql}");
    }
}

fn dump(dir: &Path) -> String {
    export_logical_sql_from_dir(dir).unwrap()
}

#[test]
fn a_dump_of_an_if_without_begin_can_be_imported() {
    let from = TempDir::new("split_dump");
    let to = TempDir::new("split_import");
    let mut s = Session::open(from.path()).unwrap();
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20))",
        "CREATE TABLE lg (w VARCHAR(20))",
        r#"CREATE TRIGGER t1 AFTER INSERT ON t FOR EACH ROW IF NEW.id > 1 THEN
             INSERT INTO lg VALUES ("big;"); ELSE INSERT INTO lg VALUES ('small'); END IF"#,
        "SET sql_mode = 'ANSI_QUOTES,NO_BACKSLASH_ESCAPES'",
        r#"CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW
             IF NEW."s" = '\' THEN SET NEW.s = 'back;'; END IF"#,
    ] {
        s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    s.flush().unwrap();
    drop(s);

    let sql = dump(from.path());
    let check = check_import_sql(&sql);
    assert!(check.ok, "{check}");
    let mut s = Session::open(to.path()).unwrap();
    import_logical_sql(&mut s, &sql).unwrap();
    s.execute_one(r"INSERT INTO t VALUES (1, 'x'), (2, '\\')")
        .unwrap();
    assert_eq!(
        count(
            &mut s,
            "SELECT COUNT(*) FROM lg WHERE w IN ('big;', 'small')"
        ),
        2
    );
    assert_eq!(count(&mut s, "SELECT COUNT(*) FROM t WHERE s = 'back;'"), 1);
}

/// The lines around a trigger in a file of `mysqldump` 8.4.
fn mysqldump_file(mode: &str, body: &str) -> String {
    format!(
        "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n\
         CREATE TABLE `a` (`id` int, `s` varchar(20));\n\
         /*!50003 SET @saved_sql_mode       = @@sql_mode */ ;\n\
         /*!50003 SET sql_mode              = '{mode}' */ ;\n\
         DELIMITER ;;\n\
         /*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `x` \
         BEFORE INSERT ON `a` FOR EACH ROW {body} */;;\n\
         DELIMITER ;\n\
         /*!50003 SET sql_mode              = @saved_sql_mode */ ;\n\
         CREATE TABLE `b` (`s` varchar(20));\n\
         INSERT INTO `b` VALUES ('it\\'s; one'),(\"a\\\";b\");\n\
         /*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n"
    )
}

#[test]
fn an_import_follows_a_mode_that_is_kept_in_a_variable() {
    for (mode, body) in [
        (
            "NO_BACKSLASH_ESCAPES",
            "IF NEW.s = '\\' THEN\nSET NEW.s = 'back;';\nEND IF",
        ),
        (
            "ANSI_QUOTES,NO_BACKSLASH_ESCAPES",
            "BEGIN SET NEW.\"s\" = '\\'; END",
        ),
    ] {
        let sql = mysqldump_file(mode, body);
        let check = check_import_sql(&sql);
        assert!(check.ok, "{check}");
        let dir = TempDir::new("split_mysqldump");
        let mut s = Session::open(dir.path()).unwrap();
        import_logical_sql(&mut s, &sql).unwrap();
        assert_eq!(count(&mut s, "SELECT COUNT(*) FROM b"), 2);
    }
    // From a string, in another variable, and in one statement with the mode.
    let sql = "SET @m = 'NO_BACKSLASH_ESCAPES'; SET @n = @m, @old = @@sql_mode; SET sql_mode = @n;\n\
               CREATE TABLE c (s VARCHAR(9)); INSERT INTO c VALUES ('a\\');\n\
               SET @x = (SELECT COUNT(*) FROM c), sql_mode = @old;\n\
               INSERT INTO c VALUES ('a\\'b');";
    let check = check_import_sql(sql);
    assert!(check.ok, "{check}");
    let dir = TempDir::new("split_variable");
    let mut s = Session::open(dir.path()).unwrap();
    import_logical_sql(&mut s, sql).unwrap();
    assert_eq!(count(&mut s, "SELECT COUNT(*) FROM c"), 2);

    // A mode that does not exist is still found before anything runs.
    let check = check_import_sql("SET @m = 'NONE_SUCH'; SET sql_mode = @m; SELECT 1");
    assert!(check.syntax_errors[0].contains("NONE_SUCH"), "{check}");
}

#[test]
fn a_script_on_the_command_line_is_cut_by_the_mode_it_sets() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let script = r#"SELECT "a;b";
        SET sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT 'c\'; SELECT "d\"; ;
        CREATE TABLE t (id INT);
        CREATE TRIGGER x BEFORE INSERT ON t FOR EACH ROW IF NEW.id = 0 THEN SET NEW.id = 77; END IF;
        INSERT INTO t VALUES (0); SELECT id FROM t;"#;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(script.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}{errors}");
    for value in ["a;b", r"c\", r"d\", "77"] {
        assert!(text.lines().any(|line| line == value), "{value}: {text}");
    }
}

/// The server refuses `DECLARE`, but a script that goes on after an error must not run the rest of
/// the body as statements of their own.
#[test]
fn the_body_of_a_handler_belongs_to_the_trigger() {
    for handler in [
        "EXIT HANDLER FOR SQLEXCEPTION BEGIN SET @x = 0; END",
        "CONTINUE HANDLER FOR NOT FOUND, SQLWARNING, 1062 BEGIN DECLARE EXIT HANDLER FOR 1 SET @x = 1; END",
        "EXIT HANDLER FOR SQLSTATE '23000', SQLSTATE VALUE 'HY000', gone IF 1 THEN SET @x = 1; END IF",
        "CONTINUE HANDLER FOR SQLSTATE '23000' SET @x = CASE WHEN 1 THEN 2 END",
    ] {
        let trigger = format!(
            "CREATE TRIGGER x AFTER INSERT ON t FOR EACH ROW BEGIN DECLARE i INT; \
             DECLARE {handler}; DELETE FROM kept; END"
        );
        let script = format!("{trigger}; SELECT 1");
        assert_eq!(split_statements(&script, false), [&trigger, "SELECT 1"]);
    }
}

/// Only the lines with `DELIMITER` are commands. The blanks at the ends of the others can be data.
#[test]
fn an_import_with_delimiter_keeps_the_ends_of_lines() {
    let dir = TempDir::new("split_line_ends");
    let mut s = Session::open(dir.path()).unwrap();
    let sql = "CREATE TABLE t (s TEXT);\nINSERT INTO t VALUES ('a  \nb\t\r\nc');\nDELIMITER ;;\r\n\
               CREATE TRIGGER x BEFORE INSERT ON t FOR EACH ROW BEGIN\r\n\
               SET NEW.s = CONCAT(NEW.s, '  \n'); END ;; \r\nDELIMITER ;\nINSERT INTO t VALUES ('d');";
    import_logical_sql(&mut s, sql).unwrap();
    for text in [r"a  \nb\t\r\nc", r"d  \n"] {
        let sql = format!("SELECT COUNT(*) FROM t WHERE BINARY s = '{text}'");
        assert_eq!(count(&mut s, &sql), 1, "{text}");
    }
}

/// A line of a text can start with the word, too.
#[test]
fn an_import_keeps_lines_of_a_text_that_look_like_a_delimiter() {
    let dir = TempDir::new("split_word_in_text");
    let mut s = Session::open(dir.path()).unwrap();
    let sql = "CREATE TABLE t (s TEXT); -- it's\nINSERT INTO t VALUES ('The\ndelimiter is a sign;\nis\n');\n\
               DELIMITER //\nCREATE TRIGGER x BEFORE INSERT ON t FOR EACH ROW BEGIN\n\
               SET NEW.s = CONCAT(NEW.s, '\nDELIMITER ;\n'); END //\nDELIMITER ;\n\
               SET sql_mode = 'NO_BACKSLASH_ESCAPES';\nINSERT INTO t VALUES ('\\');\n\
               DELIMITER $$\nINSERT INTO t VALUES ('d') $$\nDELIMITER ;\nINSERT INTO t VALUES ('e');";
    import_logical_sql(&mut s, sql).unwrap();
    s.execute_one("SET sql_mode = ''").unwrap();
    for text in [
        r"The\ndelimiter is a sign;\nis\n",
        r"\\\nDELIMITER ;\n",
        r"d\nDELIMITER ;\n",
        r"e\nDELIMITER ;\n",
    ] {
        let sql = format!("SELECT COUNT(*) FROM t WHERE BINARY s = '{text}'");
        assert_eq!(count(&mut s, &sql), 1, "{text}");
    }
}
