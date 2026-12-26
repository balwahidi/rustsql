//! What one `ALTER TABLE` of several clauses does with keys, `AUTO_INCREMENT` and columns. Every
//! expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

fn errno(s: &mut Session, sql: &str) -> u16 {
    error(s, sql).0
}

/// The table `t` again, with the columns `id`, `a` and `b` and the rows `rows`.
fn table(s: &mut Session, columns: &str, rows: &str) {
    run(s, "DROP TABLE IF EXISTS t");
    run(s, &format!("CREATE TABLE t ({columns})"));
    if !rows.is_empty() {
        run(s, &format!("INSERT INTO t VALUES {rows}"));
    }
}

#[test]
fn the_key_of_an_auto_increment_column_can_be_made_anew() {
    on_each_backend("alter_auto_rekey", |s| {
        let columns = "id INT NOT NULL PRIMARY KEY, a INT";
        for clauses in [
            "DROP PRIMARY KEY, ADD PRIMARY KEY (id), MODIFY id INT AUTO_INCREMENT",
            "MODIFY id INT AUTO_INCREMENT, ADD PRIMARY KEY (id), DROP PRIMARY KEY",
            "DROP PRIMARY KEY, ADD KEY (id), MODIFY id BIGINT AUTO_INCREMENT",
            "CHANGE id n INT AUTO_INCREMENT, DROP PRIMARY KEY, ADD UNIQUE KEY (n)",
            "MODIFY id INT AUTO_INCREMENT UNIQUE, DROP PRIMARY KEY",
        ] {
            table(s, columns, "(5,1),(9,2)");
            run(s, &format!("ALTER TABLE t {clauses}"));
            run(s, "INSERT INTO t (a) VALUES (3)");
            assert_eq!(
                rows(s, "SELECT * FROM t ORDER BY a"),
                "5,1;9,2;10,3",
                "{clauses}"
            );
        }
    });
}

#[test]
fn a_column_that_starts_counting_numbers_null_and_zero() {
    on_each_backend("alter_auto_numbers", |s| {
        let columns = "id INT, a INT NOT NULL PRIMARY KEY";
        let rows_in = "(NULL,1),(10,2),(0,3),(NULL,4),(-2,5)";
        table(s, columns, rows_in);
        assert_eq!(
            affected(
                s,
                "ALTER TABLE t MODIFY id INT AUTO_INCREMENT, ADD KEY (id)"
            ),
            5
        );
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY a"), "1;10;11;12;-2");
        run(s, "INSERT INTO t (a) VALUES (6)");
        assert_eq!(rows(s, "SELECT id FROM t WHERE a = 6"), "14");

        // The numbers start at the option, and a unique key can meet one of them.
        table(s, columns, "(NULL,1),(0,2),(100,3)");
        run(
            s,
            "ALTER TABLE t AUTO_INCREMENT = 100, MODIFY id INT AUTO_INCREMENT, ADD KEY (id)",
        );
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY a"), "100;101;100");
        table(s, columns, "(NULL,1),(1,2)");
        let unique = "ALTER TABLE t MODIFY id INT AUTO_INCREMENT, ADD UNIQUE KEY (id)";
        assert_eq!(errno(s, unique), 1062);
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY a"), "NULL;1");

        run(
            s,
            "SET sql_mode = 'NO_AUTO_VALUE_ON_ZERO,STRICT_TRANS_TABLES'",
        );
        table(s, columns, "(NULL,1),(0,2),(5,3)");
        run(
            s,
            "ALTER TABLE t MODIFY id INT AUTO_INCREMENT, ADD KEY (id)",
        );
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY a"), "1;0;5");
        run(s, "SET sql_mode = DEFAULT");

        // A column that counted before keeps its zero.
        run(s, "ALTER TABLE t CHANGE id n BIGINT AUTO_INCREMENT");
        assert_eq!(rows(s, "SELECT n FROM t ORDER BY a"), "1;0;5");
    });
}

#[test]
fn an_added_column_counts_from_the_option_or_the_counter_of_the_table() {
    on_each_backend("alter_auto_added", |s| {
        table(s, "a INT PRIMARY KEY", "(1),(2),(3)");
        run(
            s,
            "ALTER TABLE t AUTO_INCREMENT = 100, ADD c INT AUTO_INCREMENT UNIQUE",
        );
        assert_eq!(rows(s, "SELECT c FROM t ORDER BY a"), "100;101;102");
        run(s, "INSERT INTO t (a) VALUES (4)");
        assert_eq!(rows(s, "SELECT c FROM t WHERE a = 4"), "103");
        // The counter goes with the column.
        run(s, "ALTER TABLE t DROP c, ADD d INT AUTO_INCREMENT UNIQUE");
        assert_eq!(rows(s, "SELECT d FROM t ORDER BY a"), "1;2;3;4");
        // And stays if the column only stops counting.
        run(
            s,
            "ALTER TABLE t MODIFY d INT, ADD e INT AUTO_INCREMENT UNIQUE",
        );
        let first = rows(s, "SELECT MIN(e) FROM t");
        assert!(first.parse::<u64>().unwrap() > 4, "{first}");
        run(s, "SHOW CREATE TABLE t");
    });
}

#[test]
fn a_column_that_leaves_the_primary_key_can_be_null_again() {
    on_each_backend("alter_auto_leaves", |s| {
        for clauses in [
            "MODIFY id INT, DROP PRIMARY KEY",
            "DROP PRIMARY KEY, CHANGE id id INT",
        ] {
            table(s, "id INT AUTO_INCREMENT PRIMARY KEY, a INT", "(1,1)");
            run(s, &format!("ALTER TABLE t {clauses}"));
            run(s, "INSERT INTO t VALUES (NULL,2)");
            assert_eq!(rows(s, "SELECT id FROM t WHERE a = 2"), "NULL", "{clauses}");
        }
    });
}

#[test]
fn the_names_and_keys_of_a_statement_are_checked_before_the_rows() {
    on_each_backend("alter_names", |s| {
        let columns = "id INT PRIMARY KEY, a INT, b INT, KEY k (a)";
        table(s, columns, "(1,NULL,1),(2,NULL,1)");
        for (clauses, expected) in [
            ("MODIFY nope INT, DROP KEY nokey", 1054),
            ("DROP KEY nokey, ADD c INT AFTER nope", 1054),
            ("DROP a, MODIFY a INT", 1054),
            ("MODIFY a INT, MODIFY a INT", 1054),
            ("RENAME COLUMN a TO z, MODIFY z INT", 1054),
            ("MODIFY a INT, ALTER COLUMN a SET DEFAULT 1", 1054),
            (
                "ALTER COLUMN a SET DEFAULT 1, ALTER COLUMN a DROP DEFAULT",
                1054,
            ),
            ("MODIFY a INT AFTER a", 1054),
            ("MODIFY a INT AFTER b, CHANGE b c INT AFTER a", 1054),
            ("DROP KEY nokey, ADD c INT AUTO_INCREMENT", 1091),
            ("DROP KEY k, DROP KEY k", 1091),
            ("ADD a INT, ADD KEY (nope)", 1060),
            ("MODIFY a INT NOT NULL, ADD KEY (nope)", 1072),
            ("MODIFY a INT NOT NULL, ADD PRIMARY KEY (b)", 1068),
            ("ADD KEY k (b), ADD PRIMARY KEY (b)", 1061),
            ("ADD c INT AUTO_INCREMENT, ADD KEY (nope)", 1072),
            ("ADD c INT AUTO_INCREMENT, ADD PRIMARY KEY (b)", 1068),
            ("MODIFY a INT NOT NULL, ADD c INT AUTO_INCREMENT", 1075),
            ("MODIFY a INT NOT NULL, MODIFY b INT AUTO_INCREMENT", 1075),
            (
                "MODIFY a INT AUTO_INCREMENT, ADD c INT AUTO_INCREMENT UNIQUE",
                1075,
            ),
            (
                "ADD c INT AUTO_INCREMENT, ADD d INT AUTO_INCREMENT KEY",
                1075,
            ),
        ] {
            let sql = format!("ALTER TABLE t {clauses}");
            assert_eq!(errno(s, &sql), expected, "{sql}");
        }
        assert_eq!(rows(s, "SELECT * FROM t"), "1,NULL,1;2,NULL,1");
        // The column's own key takes the next name if another clause has its name.
        run(s, "ALTER TABLE t ADD KEY a (b), MODIFY a INT UNIQUE");
        run(s, "SHOW CREATE TABLE t");
    });
}

#[test]
fn a_statement_that_takes_the_stored_key_away_copies_the_rows() {
    on_each_backend("alter_stored_key", |s| {
        let keyed = "id INT PRIMARY KEY, a INT NOT NULL, b INT, UNIQUE KEY u (b)";
        let unique = "id INT NOT NULL, a INT NOT NULL, b INT NOT NULL, UNIQUE u (a), UNIQUE w (b)";
        for (columns, clauses, expected) in [
            (keyed, "DROP PRIMARY KEY", 2),
            (keyed, "DROP PRIMARY KEY, MODIFY b INT NOT NULL", 2),
            (keyed, "DROP PRIMARY KEY, ADD UNIQUE x (a)", 0),
            (keyed, "DROP PRIMARY KEY, ADD UNIQUE x (id)", 0),
            (
                keyed,
                "DROP PRIMARY KEY, ADD UNIQUE x (b), MODIFY b INT NOT NULL",
                0,
            ),
            (keyed, "DROP COLUMN id, ADD UNIQUE x (a)", 0),
            (unique, "DROP KEY u", 2),
            (unique, "DROP KEY w", 0),
            (unique, "DROP KEY u, ADD PRIMARY KEY (id)", 0),
            (unique, "DROP KEY u, ADD UNIQUE x (id)", 2),
            (unique, "DROP KEY u, DROP KEY w, ADD UNIQUE x (id)", 0),
            (unique, "DROP KEY u, DROP KEY w", 2),
            (unique, "DROP COLUMN a", 2),
        ] {
            table(s, columns, "(1,1,1),(2,2,2)");
            let sql = format!("ALTER TABLE t {clauses}");
            assert_eq!(affected(s, &sql), expected, "{sql}");
        }
    });
}

#[test]
fn null_under_not_null_is_an_error_of_the_copy_or_of_the_change_in_place() {
    on_each_backend("alter_null", |s| {
        let columns = "id INT, a INT NOT NULL, b INT";
        table(s, columns, "(NULL,1,1),(2,2,NULL)");
        for (clauses, expected) in [
            ("ADD PRIMARY KEY (id)", 1138),
            ("ADD PRIMARY KEY (id), ADD KEY (a)", 1138),
            ("MODIFY b INT NOT NULL", 1138),
            ("ADD PRIMARY KEY (id), ALGORITHM=COPY", 1265),
            ("ADD PRIMARY KEY (id), MODIFY b VARCHAR(10)", 1265),
            ("MODIFY b INT NOT NULL, ALGORITHM=COPY", 1265),
            ("MODIFY b INT NOT NULL, MODIFY a BIGINT NOT NULL", 1265),
        ] {
            let sql = format!("ALTER TABLE t {clauses}");
            assert_eq!(errno(s, &sql), expected, "{sql}");
        }
        run(s, "SET sql_mode = ''");
        assert_eq!(affected(s, "ALTER TABLE t ADD PRIMARY KEY (id)"), 2);
        assert_eq!(rows(s, "SELECT id FROM t ORDER BY a"), "0;2");
        run(s, "SET sql_mode = DEFAULT");
    });
}

#[test]
fn columns_take_their_places_in_the_order_of_the_clauses() {
    on_each_backend("alter_places", |s| {
        for (clauses, expected) in [
            ("MODIFY a INT AFTER b, MODIFY b INT AFTER a", "1,2,3"),
            ("MODIFY a INT AFTER c, MODIFY b INT AFTER a", "3,1,2"),
            (
                "ADD e INT DEFAULT 5 AFTER b, MODIFY b INT AFTER e",
                "1,5,2,3",
            ),
            (
                "ADD e INT DEFAULT 5 AFTER a, MODIFY a INT AFTER b",
                "5,2,1,3",
            ),
            ("CHANGE b x INT AFTER a, MODIFY a INT AFTER x", "2,1,3"),
            ("CHANGE a x INT, MODIFY c INT AFTER x", "1,3,2"),
        ] {
            table(s, "a INT, b INT, c INT", "(1,2,3)");
            run(s, &format!("ALTER TABLE t {clauses}"));
            assert_eq!(rows(s, "SELECT * FROM t"), expected, "{clauses}");
        }
    });
}
