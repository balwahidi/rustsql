//! What the body of a trigger may contain, and the errors for what it may not. The expected
//! results are those of MySQL 8.4.

use rustsql::parser::parse_trigger_body_standalone;
use rustsql::{QueryOutput, Session, SessionConfig};

fn session() -> Session {
    let mut s = Session::new();
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, n INT)",
        "INSERT INTO t VALUES (1, 3)",
        "CREATE TABLE lg (x INT)",
        "INSERT INTO lg VALUES (1), (2)",
        "CREATE TABLE o (a INT)",
        "CREATE TRIGGER other BEFORE INSERT ON o FOR EACH ROW SET @z = 1",
        "CREATE TRIGGER tb BEFORE INSERT ON t FOR EACH ROW SET @z = 1",
    ] {
        run(&mut s, sql);
    }
    s
}

fn run(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

fn refused(trigger: &str) -> (u16, String, String) {
    match session().execute_one(&format!("CREATE TRIGGER {trigger}")) {
        Ok(_) => panic!("{trigger}: accepted"),
        Err(e) => (e.errno, e.sqlstate.to_string(), e.message.clone()),
    }
}

#[test]
fn signal_checks_its_state_and_items() {
    for (signal, errno, message) in [
        (
            "'45000' SET MESSAGE_TEXT = 'a', MESSAGE_TEXT = 'b'",
            1641,
            "Duplicate condition information item 'MESSAGE_TEXT'",
        ),
        (
            "'45000' SET MYSQL_ERRNO = 1, message_text = 'a', mysql_errno = 2",
            1641,
            "Duplicate condition information item 'MYSQL_ERRNO'",
        ),
        ("'4500a'", 1407, "Bad SQLSTATE: '4500a'"),
        ("VALUE 'hy000'", 1407, "Bad SQLSTATE: 'hy000'"),
        ("'450'", 1407, "Bad SQLSTATE: '450'"),
        ("'450000'", 1407, "Bad SQLSTATE: '450000'"),
        ("'45 00'", 1407, "Bad SQLSTATE: '45 00'"),
        ("'00000'", 1407, "Bad SQLSTATE: '00000'"),
    ] {
        let error = refused(&format!(
            "tr BEFORE INSERT ON t FOR EACH ROW SIGNAL SQLSTATE {signal}"
        ));
        assert_eq!(
            error,
            (errno, "42000".to_owned(), message.to_owned()),
            "{signal}"
        );
    }
}

/// Such a trigger could be created before; refusing it now would stop every write to its table.
#[test]
fn a_stored_state_in_lower_case_stays_readable() {
    let config = SessionConfig::default();
    parse_trigger_body_standalone("SIGNAL SQLSTATE '4500a'", &config).unwrap();
    assert!(parse_trigger_body_standalone("SIGNAL SQLSTATE '450'", &config).is_err());
}

#[test]
fn an_order_names_a_trigger_of_the_same_time_and_event() {
    for (when, order) in [
        ("BEFORE INSERT", "FOLLOWS nope"),
        ("BEFORE INSERT", "PRECEDES nope"),
        ("BEFORE INSERT", "FOLLOWS other"),
        ("AFTER INSERT", "FOLLOWS tb"),
        ("BEFORE UPDATE", "PRECEDES tb"),
    ] {
        let name = order.rsplit(' ').next().unwrap();
        let message = format!(
            "Referenced trigger '{name}' for the given action time and event type does not exist."
        );
        assert_eq!(
            refused(&format!("tr {when} ON t FOR EACH ROW {order} SET @x = 1")),
            (3011, "HY000".to_owned(), message)
        );
    }
}

#[test]
fn old_is_never_assigned() {
    let message = "Updating of OLD row is not allowed in trigger";
    for when in [
        "BEFORE INSERT",
        "AFTER INSERT",
        "BEFORE UPDATE",
        "AFTER DELETE",
    ] {
        for target in ["OLD.n", "old.nope", "`OLD`.n", "NEW.n = 1, OLD.n"] {
            if when == "AFTER DELETE" && target.starts_with("NEW") {
                continue;
            }
            let trigger = format!("tr {when} ON t FOR EACH ROW SET {target} = 1");
            assert_eq!(
                refused(&trigger),
                (1362, "HY000".to_owned(), message.to_owned()),
                "{trigger}"
            );
        }
    }
}

#[test]
fn a_quoted_new_is_the_row_too() {
    let mut s = session();
    run(
        &mut s,
        "CREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW SET `new`.`n` = OLD.n + 1",
    );
    run(&mut s, "SET sql_mode = 'ANSI_QUOTES'");
    run(
        &mut s,
        "CREATE TRIGGER t2 BEFORE UPDATE ON t FOR EACH ROW SET \"NEW\".\"n\" = NEW.n * 10",
    );
    run(&mut s, "UPDATE t SET n = 0");
    assert_eq!(column(&mut s, "SELECT n FROM t"), ["40"]);
}

fn column(s: &mut Session, sql: &str) -> Vec<String> {
    let QueryOutput::Rows { rows, .. } = run(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows.iter().map(|row| row[0].to_string()).collect()
}

#[test]
fn a_change_may_start_with_with() {
    for (body, expected) in [
        (
            "WITH c AS (SELECT 2 q) UPDATE lg JOIN c ON lg.x = c.q SET lg.x = 9",
            &["1", "9"][..],
        ),
        (
            "WITH c AS (SELECT NEW.id q) UPDATE lg SET x = 9 WHERE x IN (SELECT q FROM c)",
            &["2", "9"],
        ),
        (
            "WITH c AS (SELECT OLD.id q) DELETE FROM lg WHERE x IN (SELECT q FROM c)",
            &["2"],
        ),
        (
            "WITH c AS (SELECT 1 q) DELETE lg FROM lg JOIN c ON lg.x = c.q",
            &["2"],
        ),
        (
            "WITH RECURSIVE c AS (SELECT NEW.id q UNION ALL SELECT q + 1 FROM c WHERE q < 3) \
             UPDATE lg SET x = (SELECT MAX(q) FROM c)",
            &["3", "3"],
        ),
        (
            "BEGIN WITH c AS (SELECT 1 q) UPDATE lg, c SET x = 9 WHERE x = q; \
             IF 1 THEN WITH c AS (SELECT 2 q) DELETE FROM lg WHERE x IN (SELECT q FROM c); \
             END IF; END",
            &["9"],
        ),
    ] {
        let mut s = session();
        run(
            &mut s,
            &format!("CREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW {body}"),
        );
        run(&mut s, "UPDATE t SET n = 8");
        assert_eq!(
            column(&mut s, "SELECT x FROM lg ORDER BY x"),
            expected,
            "{body}"
        );
    }
}

#[test]
fn a_query_has_nowhere_to_send_its_rows() {
    let message = "Not allowed to return a result set from a trigger";
    for body in [
        "SELECT 1",
        "BEGIN SET @x = 1; SELECT NEW.n FROM t; END",
        "SELECT 1 UNION SELECT 2",
        "WITH c AS (SELECT 1) SELECT * FROM c",
    ] {
        assert_eq!(
            refused(&format!("tr BEFORE UPDATE ON t FOR EACH ROW {body}")),
            (1415, "0A000".to_owned(), message.to_owned()),
            "{body}"
        );
    }
}

#[test]
fn signal_checks_the_values_of_its_items() {
    let null = |item: &str| format!("Variable '{item}' can't be set to the value of 'NULL'");
    let long = "Data too long for condition item 'MESSAGE_TEXT'".to_owned();
    for (items, errno, message) in [
        ("MESSAGE_TEXT = NULL", 1231, null("MESSAGE_TEXT")),
        ("MESSAGE_TEXT = NEW.n", 1231, null("MESSAGE_TEXT")),
        ("MYSQL_ERRNO = NEW.n", 1231, null("MYSQL_ERRNO")),
        (
            "MYSQL_ERRNO = 0",
            1231,
            "Variable 'MYSQL_ERRNO' can't be set to the value of '0'".to_owned(),
        ),
        (
            "MYSQL_ERRNO = 65536",
            1231,
            "Variable 'MYSQL_ERRNO' can't be set to the value of '65536'".to_owned(),
        ),
        (
            "MYSQL_ERRNO = 65535, MESSAGE_TEXT = 'm'",
            65535,
            "m".to_owned(),
        ),
        ("MESSAGE_TEXT = @long", 1648, long),
        ("MESSAGE_TEXT = @fits", 1644, "é".repeat(128)),
    ] {
        let mut s = session();
        run(
            &mut s,
            "SET @long = REPEAT('x', 129), @fits = REPEAT('é', 128)",
        );
        run(
            &mut s,
            &format!(
                "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SIGNAL SQLSTATE '45000' SET {items}"
            ),
        );
        let error = s.execute_one("INSERT INTO t VALUES (2, NULL)").unwrap_err();
        assert_eq!((error.errno, &error.message), (errno, &message), "{items}");
    }
}

#[test]
fn an_unknown_column_is_missing_in_new() {
    let (errno, _, message) = refused("tr BEFORE INSERT ON t FOR EACH ROW SET NEW.zz = 1");
    assert_eq!(
        (errno, message.as_str()),
        (1054, "Unknown column 'zz' in 'NEW'")
    );
}
