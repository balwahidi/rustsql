//! `CHECK` constraints and what depends on a column. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::{Catalog, Session, SessionConfig};

const NAMES: &str = "SELECT CONSTRAINT_NAME, ENFORCED FROM information_schema.TABLE_CONSTRAINTS \
     WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = 't' AND CONSTRAINT_TYPE = 'CHECK' \
     ORDER BY CONSTRAINT_NAME";

fn not_found(name: &str) -> (u16, String) {
    let text = format!("Check constraint '{name}' is not found in the table.");
    (3821, text)
}

fn violated(name: &str) -> (u16, String) {
    (3819, format!("Check constraint '{name}' is violated."))
}

fn duplicate(name: &str) -> (u16, String) {
    (3822, format!("Duplicate check constraint name '{name}'."))
}

fn uses_column(check: &str, column: &str) -> (u16, String) {
    let text = format!(
        "Check constraint '{check}' uses column '{column}', hence column cannot be dropped or renamed."
    );
    (3959, text)
}

/// The constraints of `SHOW CREATE TABLE`, one a line.
fn constraints(s: &mut Session, table: &str) -> Vec<String> {
    let text = rows(s, &format!("SHOW CREATE TABLE {table}"));
    let lines = text.lines().map(|line| line.trim().trim_end_matches(','));
    lines
        .filter(|line| line.starts_with("CONSTRAINT"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_check_cannot_read_an_auto_increment_column() {
    on_each_backend("chk_auto", |s| {
        let refused = |name: &str| {
            let text =
                format!("Check constraint '{name}' cannot refer to an auto-increment column.");
            (3818, text)
        };
        for (sql, name) in [
            (
                "CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT CHECK (id > 0))",
                "a_chk_1",
            ),
            (
                "CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT, v INT, CONSTRAINT c CHECK (v > id))",
                "c",
            ),
            (
                "CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT, CHECK (id > 0) NOT ENFORCED)",
                "a_chk_1",
            ),
        ] {
            assert_eq!(error(s, sql), refused(name), "{sql}");
        }
        run(
            s,
            "CREATE TABLE b (id INT PRIMARY KEY AUTO_INCREMENT, v INT CHECK (v > 0))",
        );
        assert_eq!(
            error(s, "ALTER TABLE b ADD CHECK (id > 0)"),
            refused("b_chk_2")
        );
        run(s, "CREATE TABLE c (id INT PRIMARY KEY, CHECK (id > 0))");
        assert_eq!(
            error(s, "ALTER TABLE c MODIFY id INT AUTO_INCREMENT"),
            refused("c_chk_1")
        );
        run(s, "CREATE TABLE d (v INT)");
        let add = "ALTER TABLE d ADD n INT AUTO_INCREMENT PRIMARY KEY CHECK (n > 0)";
        assert_eq!(error(s, add), refused("d_chk_1"));
    });
}

#[test]
fn a_check_has_to_be_a_condition() {
    on_each_backend("chk_cond", |s| {
        run(s, "CREATE TABLE t (a INT, b VARCHAR(9), j JSON)");
        for expr in [
            "a",
            "a + 1",
            "1",
            "NULL",
            "'x'",
            "b",
            "IF(a > 1, TRUE, FALSE)",
            "CASE WHEN a > 1 THEN TRUE ELSE FALSE END",
            "COALESCE(a > 1, TRUE)",
            "IFNULL(a > 1, 1)",
            "GREATEST(a > 1, 0)",
            "LENGTH(b)",
            "FIND_IN_SET(b, 'a,b')",
            "j->'$.a'",
            "JSON_VALUE(j, '$.a')",
        ] {
            assert_eq!(
                error(s, &format!("ALTER TABLE t ADD CONSTRAINT c CHECK ({expr})")),
                (
                    3812,
                    "An expression of non-boolean type specified to a check constraint 'c'."
                        .to_owned()
                ),
                "{expr}"
            );
        }
        for expr in [
            "TRUE",
            "+TRUE",
            "a > 1",
            "NOT a",
            "a AND b",
            "a OR b",
            "a XOR b",
            "a IS NULL",
            "a IS TRUE",
            "ISNULL(a)",
            "a IN (1, 2)",
            "a BETWEEN 1 AND 2",
            "b LIKE 'x%'",
            "b REGEXP 'x'",
            "REGEXP_LIKE(b, 'x')",
            "STRCMP(b, 'x')",
            "a <=> 1",
            "JSON_VALID(b)",
            "JSON_CONTAINS(j, '1')",
            "a MEMBER OF (j)",
            "IS_UUID(b)",
        ] {
            run(s, &format!("ALTER TABLE t ADD CONSTRAINT c CHECK ({expr})"));
            run(s, "ALTER TABLE t DROP CONSTRAINT c");
        }
        // This comes before what the expression reads.
        assert_eq!(error(s, "ALTER TABLE t ADD CHECK (nope)").0, 3812);
        assert_eq!(
            error(s, "ALTER TABLE t ADD CHECK (nope > 1)"),
            (
                1054,
                "Unknown column 'nope' in 'check constraint t_chk_1 expression'".to_owned()
            )
        );
        assert_eq!(error(s, "CREATE TABLE u (a INT, CHECK (nope > 1))").0, 3820);
        assert_eq!(error(s, "CREATE TABLE u (a INT CHECK (nope > 1))").0, 3813);
        assert_eq!(error(s, "ALTER TABLE t ADD c INT CHECK (nope > 1)").0, 3813);
        assert_eq!(error(s, "ALTER TABLE t ADD CHECK (nope > RAND())").0, 3814);
        assert_eq!(error(s, "ALTER TABLE t ADD CHECK (RAND())").0, 3812);
        assert_eq!(error(s, "ALTER TABLE t ADD CHECK (RAND() > 1)").0, 3814);
    });
}

#[test]
fn a_check_that_is_not_enforced_lets_every_row_in() {
    on_each_backend("chk_off", |s| {
        run(
            s,
            "CREATE TABLE t (a INT CHECK (a > 0) NOT ENFORCED, b INT CHECK (b > 0) ENFORCED, \
             CONSTRAINT c CHECK (a < b) NOT ENFORCED)",
        );
        assert_eq!(rows(s, NAMES), "c,NO;t_chk_1,NO;t_chk_2,YES");
        assert_eq!(
            constraints(s, "t"),
            [
                "CONSTRAINT `c` CHECK (a < b) /*!80016 NOT ENFORCED */",
                "CONSTRAINT `t_chk_1` CHECK (a > 0) /*!80016 NOT ENFORCED */",
                "CONSTRAINT `t_chk_2` CHECK (b > 0)",
            ]
        );
        run(s, "INSERT INTO t VALUES (-1, 1), (5, 2)");
        run(s, "UPDATE t SET a = -2 WHERE a = -1");
        assert_eq!(error(s, "INSERT INTO t VALUES (1, 0)"), violated("t_chk_2"));

        assert_eq!(
            error(s, "ALTER TABLE t ALTER CHECK c ENFORCED"),
            violated("c")
        );
        assert_eq!(
            error(s, "ALTER TABLE t ALTER CONSTRAINT t_chk_1 ENFORCED"),
            violated("t_chk_1")
        );
        run(s, "UPDATE t SET a = 1, b = 2");
        // The rows are copied to look at them, but only when the check was off.
        assert_eq!(affected(s, "ALTER TABLE t ALTER CHECK c ENFORCED"), 2);
        assert_eq!(affected(s, "ALTER TABLE t ALTER CHECK c ENFORCED"), 0);
        assert_eq!(error(s, "INSERT INTO t VALUES (3, 2)"), violated("c"));
        assert_eq!(affected(s, "ALTER TABLE t ALTER CHECK C NOT ENFORCED"), 0);
        run(s, "INSERT INTO t VALUES (3, 2)");
        assert_eq!(rows(s, NAMES), "c,NO;t_chk_1,NO;t_chk_2,YES");

        let add = "ALTER TABLE t ADD CONSTRAINT d CHECK (a > 100)";
        assert_eq!(error(s, add), violated("d"));
        assert_eq!(affected(s, &format!("{add} NOT ENFORCED")), 0);
        assert_eq!(
            affected(s, "ALTER TABLE t ADD c INT CHECK (c > 9) NOT ENFORCED"),
            0
        );
        assert_eq!(
            affected(
                s,
                "ALTER TABLE t ALTER CHECK d NOT ENFORCED, ALGORITHM=INSTANT"
            ),
            0
        );
        let instant = "ALTER TABLE t ALTER CHECK c ENFORCED, ALGORITHM=INSTANT";
        assert_eq!(
            error(s, instant),
            (
                1845,
                "ALGORITHM=INSTANT is not supported for this operation. Try ALGORITHM=COPY."
                    .to_owned()
            )
        );
        // SHOW CREATE TABLE makes the same table.
        let text = rows(s, "SHOW CREATE TABLE t");
        let create = text.strip_prefix("t,").unwrap().to_owned();
        run(s, "DROP TABLE t");
        run(s, &create);
        assert_eq!(rows(s, "SHOW CREATE TABLE t"), text);
        assert_eq!(
            rows(s, NAMES),
            "c,NO;d,NO;t_chk_1,NO;t_chk_2,YES;t_chk_3,NO"
        );
    });
}

#[test]
fn enforced_is_only_read_after_a_check() {
    on_each_backend("chk_syntax", |s| {
        for sql in [
            "CREATE TABLE t (a INT CHECK (a > 1) NOT NULL ENFORCED)",
            "CREATE TABLE t (a INT CHECK (a > 1) NOT NULL NOT ENFORCED)",
            "CREATE TABLE t (a INT NOT ENFORCED)",
            "CREATE TABLE t (a INT, CHECK (a > 1) NOT NULL)",
            "CREATE TABLE t (a INT, CHECK (a > 1) NOT ENFORCED ENFORCED)",
        ] {
            assert_eq!(error(s, sql).0, 1064, "{sql}");
        }
        run(
            s,
            "CREATE TABLE t (a INT CHECK (a > 1) NOT ENFORCED NOT NULL, \
             b INT CHECK (b > 1) NOT ENFORCED ENFORCED, CONSTRAINT CHECK (a > b) ENFORCED)",
        );
        assert_eq!(rows(s, NAMES), "t_chk_1,NO;t_chk_2,YES;t_chk_3,YES");
    });
}

#[test]
fn names_are_given_in_order() {
    on_each_backend("chk_names", |s| {
        run(
            s,
            "CREATE TABLE t (a INT CHECK (a > 1), CHECK (b > 2), b INT CHECK (b > 3), \
             CONSTRAINT T_CHK_9 CHECK (a > 4), CONSTRAINT zz CHECK (a > 5))",
        );
        assert_eq!(
            constraints(s, "t"),
            [
                "CONSTRAINT `t_chk_1` CHECK (a > 1)",
                "CONSTRAINT `t_chk_2` CHECK (b > 2)",
                "CONSTRAINT `t_chk_3` CHECK (b > 3)",
                "CONSTRAINT `T_CHK_9` CHECK (a > 4)",
                "CONSTRAINT `zz` CHECK (a > 5)",
            ]
        );
        run(s, "DROP TABLE t");
        assert_eq!(
            error(
                s,
                "CREATE TABLE t (a INT CHECK (a > 1), CONSTRAINT t_chk_1 CHECK (a > 2))"
            ),
            duplicate("t_chk_1")
        );
        run(
            s,
            "CREATE TABLE t (a INT, b INT, CONSTRAINT t_chk_7 CHECK (a > 1), CONSTRAINT x CHECK (b > 1))",
        );
        // One more than the highest number.
        run(
            s,
            "ALTER TABLE t ADD CHECK (a > 2), ADD c INT CHECK (c > 3), ADD CHECK (b > 4), \
             MODIFY b BIGINT CHECK (b > 5)",
        );
        assert_eq!(
            constraints(s, "t"),
            [
                "CONSTRAINT `t_chk_10` CHECK (b > 4)",
                "CONSTRAINT `t_chk_11` CHECK (b > 5)",
                "CONSTRAINT `t_chk_7` CHECK (a > 1)",
                "CONSTRAINT `t_chk_8` CHECK (a > 2)",
                "CONSTRAINT `t_chk_9` CHECK (c > 3)",
                "CONSTRAINT `x` CHECK (b > 1)",
            ]
        );
        // The names follow the table, and a copy counts from 1.
        run(s, "CREATE TABLE copy LIKE t");
        assert_eq!(
            constraints(s, "copy")[0],
            "CONSTRAINT `copy_chk_1` CHECK (b > 4)"
        );
        assert_eq!(
            constraints(s, "copy")[5],
            "CONSTRAINT `copy_chk_6` CHECK (b > 1)"
        );
        run(s, "RENAME TABLE t TO u");
        assert_eq!(
            constraints(s, "u")[0],
            "CONSTRAINT `u_chk_10` CHECK (b > 4)"
        );
        assert_eq!(constraints(s, "u")[5], "CONSTRAINT `x` CHECK (b > 1)");
        run(s, "ALTER TABLE u RENAME TO v, ADD CHECK (a <> 0)");
        assert_eq!(
            constraints(s, "v")[2],
            "CONSTRAINT `v_chk_12` CHECK (a <> 0)"
        );
        run(s, "INSERT INTO v VALUES (3, 6, 4)");
        assert_eq!(error(s, "UPDATE v SET b = 5"), violated("v_chk_11"));
    });
}

#[test]
fn a_name_is_used_once_in_a_database() {
    on_each_backend("chk_unique", |s| {
        run(s, "CREATE TABLE a (x INT, CONSTRAINT c CHECK (x > 0))");
        run(s, "CREATE TABLE p (id INT PRIMARY KEY)");
        run(
            s,
            "CREATE TABLE f (x INT, y INT, CONSTRAINT k FOREIGN KEY (x) REFERENCES p (id))",
        );
        let duplicate_key = (1826, "Duplicate foreign key constraint name 'k'".to_owned());
        assert_eq!(
            error(s, "CREATE TABLE b (x INT, CONSTRAINT C CHECK (x > 0))"),
            duplicate("C")
        );
        assert_eq!(
            error(
                s,
                "CREATE TABLE b (x INT, CONSTRAINT k FOREIGN KEY (x) REFERENCES p (id))"
            ),
            duplicate_key
        );
        // Foreign keys and checks do not see each other.
        run(
            s,
            "CREATE TABLE b (x INT, y INT, CONSTRAINT k CHECK (x > 0), \
             CONSTRAINT c FOREIGN KEY (x) REFERENCES p (id))",
        );
        assert_eq!(
            error(s, "ALTER TABLE b ADD CONSTRAINT c CHECK (y > 0)"),
            duplicate("c")
        );
        assert_eq!(
            error(
                s,
                "ALTER TABLE b ADD z INT, ADD CONSTRAINT k FOREIGN KEY (y) REFERENCES p (id)"
            ),
            duplicate_key
        );
        assert_eq!(rows(s, "SELECT * FROM b"), "");
        assert_eq!(error(s, "SELECT z FROM b").0, 1054);
        run(
            s,
            "ALTER TABLE b DROP CHECK k, ADD CONSTRAINT k CHECK (y > 0)",
        );
        // The generated names of a renamed table count too.
        run(
            s,
            "CREATE TABLE n (x INT, CONSTRAINT m_chk_1 CHECK (x > 0))",
        );
        run(s, "CREATE TABLE o (x INT CHECK (x > 0))");
        assert_eq!(error(s, "RENAME TABLE o TO m"), duplicate("m_chk_1"));
        assert_eq!(error(s, "ALTER TABLE o RENAME TO m"), duplicate("m_chk_1"));
        run(s, "RENAME TABLE o TO q, n TO w");
        // Another database has names of its own.
        run(s, "CREATE DATABASE other");
        run(
            s,
            "CREATE TABLE other.a (x INT, CONSTRAINT c CHECK (x > 0))",
        );
        assert_eq!(error(s, "RENAME TABLE other.a TO moved"), duplicate("c"));
        assert_eq!(
            error(s, "ALTER TABLE other.a RENAME TO moved"),
            duplicate("c")
        );
        run(s, "RENAME TABLE other.a TO other.b");
        assert_eq!(rows(s, "SHOW TABLES FROM other"), "b");
        // The new name is one of the current database unless it says otherwise.
        run(s, "ALTER TABLE other.b DROP CHECK c, RENAME TO moved");
        assert_eq!(rows(s, "SHOW TABLES FROM other"), "");
        assert_eq!(rows(s, "SHOW TABLES LIKE 'mov%'"), "moved");
        run(s, "CREATE TEMPORARY TABLE other.tt (x INT)");
        run(s, "ALTER TABLE other.tt RENAME TO tt");
        assert_eq!(rows(s, "SELECT * FROM tt"), "");
    });
}

#[test]
fn foreign_keys_are_numbered_like_checks() {
    on_each_backend("chk_fk", |s| {
        run(s, "CREATE TABLE p (id INT PRIMARY KEY)");
        assert_eq!(
            error(
                s,
                "CREATE TABLE t (a INT, b INT, CONSTRAINT T_ibfk_1 FOREIGN KEY (a) REFERENCES p (id), \
                 FOREIGN KEY (b) REFERENCES p (id))"
            ),
            (
                1826,
                "Duplicate foreign key constraint name 't_ibfk_1'".to_owned()
            )
        );
        run(
            s,
            "CREATE TABLE t (a INT, b INT, CONSTRAINT t_ibfk_4 FOREIGN KEY (a) REFERENCES p (id), \
             FOREIGN KEY (b) REFERENCES p (id))",
        );
        let key = |number: u32, column: &str| {
            format!("CONSTRAINT `t_ibfk_{number}` FOREIGN KEY (`{column}`) REFERENCES `p` (`id`)")
        };
        assert_eq!(constraints(s, "t"), [key(1, "b"), key(4, "a")]);
        run(
            s,
            "ALTER TABLE t ADD c INT, ADD FOREIGN KEY (c) REFERENCES p (id)",
        );
        assert_eq!(constraints(s, "t"), [key(1, "b"), key(4, "a"), key(5, "c")]);
        run(
            s,
            "ALTER TABLE t DROP FOREIGN KEY t_ibfk_5, ADD FOREIGN KEY (c) REFERENCES p (id)",
        );
        assert_eq!(constraints(s, "t"), [key(1, "b"), key(4, "a"), key(6, "c")]);
    });
}

#[test]
fn a_constraint_is_dropped_by_its_name() {
    on_each_backend("chk_drop", |s| {
        run(s, "CREATE TABLE p (id INT PRIMARY KEY)");
        run(
            s,
            "CREATE TABLE t (id INT, a INT, b INT, PRIMARY KEY (id), CONSTRAINT u UNIQUE (a), \
             KEY plain (b), CONSTRAINT f FOREIGN KEY (b) REFERENCES p (id), CONSTRAINT c CHECK (a > 0), \
             CONSTRAINT same CHECK (b > 0), CONSTRAINT same UNIQUE (b))",
        );
        let absent = |name: &str| {
            let text = format!("Constraint '{name}' does not exist.");
            (3940, text)
        };
        assert_eq!(error(s, "ALTER TABLE t DROP CHECK nope"), not_found("nope"));
        assert_eq!(
            error(s, "ALTER TABLE t ALTER CHECK nope ENFORCED"),
            not_found("nope")
        );
        assert_eq!(
            error(s, "ALTER TABLE t DROP CONSTRAINT nope"),
            absent("nope")
        );
        assert_eq!(
            error(s, "ALTER TABLE t DROP CONSTRAINT plain"),
            absent("plain")
        );
        assert_eq!(
            error(s, "ALTER TABLE t ALTER CONSTRAINT nope NOT ENFORCED"),
            absent("nope")
        );
        assert_eq!(
            error(s, "ALTER TABLE t DROP CONSTRAINT same"),
            (
                3939,
                "Table has multiple constraints with the name 'same'. Please use constraint \
                 specific 'DROP' clause."
                    .to_owned()
            )
        );
        assert_eq!(
            error(s, "ALTER TABLE t ALTER CONSTRAINT f NOT ENFORCED").0,
            3941
        );
        run(
            s,
            "ALTER TABLE t DROP CONSTRAINT u, DROP CONSTRAINT f, DROP CONSTRAINT c, \
             DROP CONSTRAINT `PRIMARY`, DROP CHECK same",
        );
        assert_eq!(constraints(s, "t"), Vec::<String>::new());
        assert_eq!(
            rows(
                s,
                "SELECT CONSTRAINT_NAME FROM information_schema.TABLE_CONSTRAINTS \
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 't'"
            ),
            "same"
        );
    });
}

#[test]
fn a_column_that_a_check_reads() {
    on_each_backend("chk_column", |s| {
        run(
            s,
            "CREATE TABLE t (a INT, b INT, c INT, d INT CHECK (d > 0), \
             CONSTRAINT ab CHECK (a > b) NOT ENFORCED)",
        );
        assert_eq!(error(s, "ALTER TABLE t DROP a"), uses_column("ab", "a"));
        assert_eq!(
            error(s, "ALTER TABLE t DROP a, DROP b"),
            uses_column("ab", "a")
        );
        assert_eq!(
            error(s, "ALTER TABLE t RENAME COLUMN b TO x"),
            uses_column("ab", "b")
        );
        assert_eq!(
            error(s, "ALTER TABLE t CHANGE d x INT"),
            uses_column("t_chk_1", "d")
        );
        run(s, "ALTER TABLE t CHANGE d D BIGINT, MODIFY a BIGINT");
        run(s, "INSERT INTO t VALUES (1, 2, 3, 4)");
        assert_eq!(error(s, "UPDATE t SET d = 0"), violated("t_chk_1"));
        // A check that reads nothing else goes with its column.
        run(s, "ALTER TABLE t DROP d");
        run(
            s,
            "ALTER TABLE t DROP CHECK ab, RENAME COLUMN a TO x, ADD CHECK (x < b)",
        );
        assert_eq!(constraints(s, "t"), ["CONSTRAINT `t_chk_1` CHECK (x < b)"]);
        assert_eq!(rows(s, "SELECT * FROM t"), "1,2,3");
        run(s, "ALTER TABLE t DROP x, DROP b, DROP CONSTRAINT t_chk_1");
        assert_eq!(rows(s, "SELECT * FROM t"), "3");
    });
}

#[test]
fn a_column_that_a_functional_index_or_a_generated_column_reads() {
    on_each_backend("chk_index", |s| {
        run(
            s,
            "CREATE TABLE t (a INT, b INT, c INT, g INT AS (c + 1), h INT AS (g + 1) STORED, \
             KEY f ((a + 1)), KEY two (b, (a * 2)))",
        );
        run(s, "INSERT INTO t (a, b, c) VALUES (1, 2, 3)");
        let index = (
            3837,
            "Column 'a' has a functional index dependency and cannot be dropped or renamed."
                .to_owned(),
        );
        for action in [
            "DROP a",
            "RENAME COLUMN a TO x",
            "CHANGE a x INT",
            "DROP a, DROP INDEX f",
        ] {
            assert_eq!(
                error(s, &format!("ALTER TABLE t {action}")),
                index,
                "{action}"
            );
        }
        let generated = |column: &str| {
            let text = format!("Column '{column}' has a generated column dependency.");
            (3108, text)
        };
        assert_eq!(error(s, "ALTER TABLE t DROP c"), generated("c"));
        assert_eq!(
            error(s, "ALTER TABLE t RENAME COLUMN c TO x"),
            generated("c")
        );
        // `h` reads `c` too, as `g` is not stored.
        assert_eq!(error(s, "ALTER TABLE t DROP g, DROP c"), generated("c"));
        run(s, "ALTER TABLE t CHANGE a A BIGINT, MODIFY c BIGINT");
        assert_eq!(rows(s, "SELECT * FROM t"), "1,2,3,4,5");
        run(s, "ALTER TABLE t DROP c, DROP g, DROP h");
        run(
            s,
            "ALTER TABLE t DROP INDEX f, DROP INDEX two, RENAME COLUMN a TO x, ADD KEY f ((x + 1))",
        );
        assert_eq!(rows(s, "SELECT x, b FROM t WHERE x + 1 = 2"), "1,2");
        assert_eq!(rows(s, "SELECT * FROM t"), "1,2");
    });
}

#[test]
fn temporary_tables_have_names_of_their_own() {
    on_each_backend("chk_temp", |s| {
        run(s, "CREATE TABLE a (x INT, CONSTRAINT c CHECK (x > 0))");
        for table in ["t1", "t2"] {
            run(
                s,
                &format!("CREATE TEMPORARY TABLE {table} (x INT, CONSTRAINT c CHECK (x > 1))"),
            );
        }
        assert_eq!(error(s, "INSERT INTO t1 VALUES (1)"), violated("c"));
        run(s, "ALTER TABLE t1 ALTER CHECK c NOT ENFORCED");
        run(s, "INSERT INTO t1 VALUES (1)");
        assert_eq!(
            error(s, "ALTER TABLE t1 ALTER CHECK c ENFORCED"),
            violated("c")
        );
        run(s, "ALTER TABLE t1 ADD CONSTRAINT d CHECK (x < 5)");
        assert_eq!(error(s, "INSERT INTO t1 VALUES (6)"), violated("d"));
    });
}

#[test]
fn a_reopened_database_has_the_same_checks() {
    let dir = TempDir::new("chk_reopen");
    {
        let catalog = shared(&dir);
        let mut s = session(&catalog);
        run(
            &mut s,
            "CREATE TABLE t (a INT, b INT, CONSTRAINT z CHECK (a > 0) NOT ENFORCED, CHECK (b > 0))",
        );
        run(&mut s, "ALTER TABLE t ADD CONSTRAINT m CHECK (a > b)");
        run(&mut s, "ALTER TABLE t ALTER CHECK m NOT ENFORCED");
        run(&mut s, "INSERT INTO t VALUES (-1, 1)");
    }
    for _ in 0..2 {
        let mut s = Session::with_owned_catalog(
            SessionConfig::default(),
            Catalog::open(dir.0.to_str().unwrap()).unwrap(),
        );
        assert_eq!(rows(&mut s, NAMES), "m,NO;t_chk_1,YES;z,NO");
        assert_eq!(
            error(&mut s, "ALTER TABLE t ALTER CHECK z ENFORCED"),
            violated("z")
        );
        run(&mut s, "INSERT INTO t VALUES (-1, 1)");
        assert_eq!(
            error(&mut s, "INSERT INTO t VALUES (-1, 0)"),
            violated("t_chk_1")
        );
    }
}
