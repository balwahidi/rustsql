//! Which columns a referential action must not change: those that a stored generated column is
//! computed from, and those that a `CHECK` reads. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

const ACTIONS: [&str; 6] = [
    "",
    "CASCADE",
    "SET NULL",
    "RESTRICT",
    "NO ACTION",
    "SET DEFAULT",
];

fn clause(delete: &str, update: &str) -> String {
    let part = |event: &str, action: &str| match action {
        "" => String::new(),
        action => format!(" ON {event} {action}"),
    };
    part("DELETE", delete) + &part("UPDATE", update)
}

fn error_of(s: &mut Session, sql: &str) -> u16 {
    match s.execute_one(sql) {
        Ok(_) => 0,
        Err(e) => e.errno,
    }
}

fn parent(s: &mut Session) {
    run(s, "CREATE TABLE p (id INT PRIMARY KEY)");
}

#[test]
fn an_action_cannot_change_the_base_of_a_stored_generated_column() {
    on_each_backend("fk_stored_base", |s| {
        parent(s);
        for delete in ACTIONS {
            for update in ACTIONS {
                let changes = matches!(delete, "CASCADE" | "SET NULL")
                    || matches!(update, "CASCADE" | "SET NULL");
                let key = format!(
                    "FOREIGN KEY (a) REFERENCES p (id){}",
                    clause(delete, update)
                );
                let refused = if changes { 1215 } else { 0 };
                run(s, "DROP TABLE IF EXISTS c");
                let table = format!("CREATE TABLE c (a INT, g INT AS (a + 1) STORED, {key})");
                assert_eq!(error_of(s, &table), refused, "{table}");
                run(s, "DROP TABLE IF EXISTS c");
                run(s, &format!("CREATE TABLE c (a INT, {key})"));
                let add = "ALTER TABLE c ADD g INT AS (a) STORED";
                assert_eq!(error_of(s, add), refused, "{add} {key}");
            }
        }
    });
}

#[test]
fn the_base_is_also_found_through_other_columns_and_in_later_statements() {
    on_each_backend("fk_stored_base_later", |s| {
        parent(s);
        let key = "FOREIGN KEY (a) REFERENCES p (id) ON DELETE CASCADE";
        for columns in [
            "h INT AS (a) VIRTUAL, g INT AS (h) STORED",
            "h INT AS (a) STORED, g INT AS (h) VIRTUAL",
            "g INT AS (a) STORED PRIMARY KEY",
        ] {
            let table = format!("CREATE TABLE c (a INT, {columns}, {key})");
            assert_eq!(error_of(s, &table), 1215, "{table}");
        }
        run(s, "CREATE TABLE c (a INT, b INT)");
        run(
            s,
            "ALTER TABLE c ADD g INT AS (a) STORED, ADD h INT AS (b) VIRTUAL",
        );
        for (more, errno) in [("", 1215), (", ALGORITHM=COPY", 1215)] {
            let add = format!("ALTER TABLE c ADD {key}{more}");
            assert_eq!(error_of(s, &add), errno, "{add}");
        }
        run(s, "SET foreign_key_checks = 0");
        // MySQL has another error for a key that it adds in place.
        assert_eq!(error_of(s, &format!("ALTER TABLE c ADD {key}")), 3192);
        let add = format!("ALTER TABLE c ADD {key}, ADD i INT");
        assert_eq!(error_of(s, &add), 3192);
        let add = format!("ALTER TABLE c ADD {key}, ALGORITHM=COPY");
        assert_eq!(error_of(s, &add), 1215);
        // Without the column that reads `a`, the key can be there.
        run(s, &format!("ALTER TABLE c DROP g, ADD {key}"));
        assert_eq!(error_of(s, "ALTER TABLE c ADD g INT AS (a) STORED"), 1215);
        run(s, "ALTER TABLE c ADD g INT AS (b) STORED");
        assert_eq!(
            error_of(s, "ALTER TABLE c MODIFY g INT AS (a) STORED"),
            1215
        );
        assert_eq!(
            rows(
                s,
                "SELECT COUNT(*) FROM information_schema.columns \
                 WHERE table_schema = DATABASE() AND table_name = 'c'"
            ),
            "4"
        );
    });
}

#[test]
fn a_virtual_column_is_told_apart_by_the_action() {
    on_each_backend("fk_virtual_column", |s| {
        parent(s);
        for (action, errno) in [
            ("ON DELETE CASCADE", 3733),
            ("", 3733),
            ("ON UPDATE CASCADE", 3104),
            ("ON DELETE SET NULL", 3104),
        ] {
            let table = format!(
                "CREATE TABLE c (b INT, g INT AS (b) VIRTUAL, KEY (g), \
                 FOREIGN KEY (g) REFERENCES p (id) {action})"
            );
            assert_eq!(error_of(s, &table), errno, "{table}");
        }
    });
}

#[test]
fn a_check_cannot_read_a_column_that_an_action_changes() {
    on_each_backend("fk_check_column", |s| {
        parent(s);
        for delete in ACTIONS {
            for update in ACTIONS {
                // `ON DELETE CASCADE` removes the row and changes no value.
                let changes = matches!(delete, "SET NULL" | "SET DEFAULT")
                    || matches!(update, "CASCADE" | "SET NULL" | "SET DEFAULT");
                let key = format!(
                    "FOREIGN KEY (a) REFERENCES p (id){}",
                    clause(delete, update)
                );
                let refused = if changes { 3823 } else { 0 };
                run(s, "DROP TABLE IF EXISTS c");
                let table = format!("CREATE TABLE c (a INT, CHECK (a > 0), {key})");
                assert_eq!(error_of(s, &table), refused, "{table}");
                run(s, "DROP TABLE IF EXISTS c");
                run(s, &format!("CREATE TABLE c (a INT, {key})"));
                let add = "ALTER TABLE c ADD CHECK (a > 0) NOT ENFORCED";
                assert_eq!(error_of(s, add), refused, "{add} {key}");
            }
        }
    });
}

#[test]
fn a_check_and_a_key_that_come_later_are_refused_before_any_row_is_read() {
    on_each_backend("fk_check_later", |s| {
        parent(s);
        let key = "FOREIGN KEY (a) REFERENCES p (id) ON UPDATE CASCADE";
        run(s, "CREATE TABLE c (a INT, b INT)");
        run(s, "INSERT INTO c VALUES (7, 7)");
        for add in [
            format!("ALTER TABLE c ADD CHECK (a < 0), ADD {key}"),
            format!("ALTER TABLE c ADD {key}, ADD CHECK (a < 0)"),
            format!("ALTER TABLE c MODIFY a INT CHECK (a < 0), ADD {key}"),
        ] {
            assert_eq!(error_of(s, &add), 3823, "{add}");
        }
        // The rows are checked before their parents are looked up.
        let add = "ALTER TABLE c ADD FOREIGN KEY (a) REFERENCES p (id), ADD CHECK (a < 0)";
        assert_eq!(error_of(s, add), 3819);
        run(s, "DELETE FROM c");
        run(s, &format!("ALTER TABLE c ADD CHECK (b > 0), ADD {key}"));
        assert_eq!(error_of(s, "ALTER TABLE c ADD CHECK (a < b)"), 3823);
        assert_eq!(
            error_of(s, "ALTER TABLE c MODIFY a INT CHECK (a > 0)"),
            3823
        );
        // A check that goes and a key that goes count for nothing.
        run(
            s,
            "ALTER TABLE c ADD CHECK (a < b), DROP FOREIGN KEY c_ibfk_1",
        );
        assert_eq!(error_of(s, &format!("ALTER TABLE c ADD {key}")), 3823);
    });
}
