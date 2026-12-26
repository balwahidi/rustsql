//! Which columns a foreign key can have at its two ends, and which values refer to each other.
//! InnoDB goes by how the values are stored. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

/// Makes `p` with a column of type `parent` and `c` with one of type `child` that refers to it.
/// Returns the error of the second.
fn pair(s: &mut Session, parent: &str, child: &str) -> Option<u16> {
    run(s, "DROP TABLE IF EXISTS c");
    run(s, "DROP TABLE IF EXISTS p");
    run(s, &format!("CREATE TABLE p (x {parent}, UNIQUE KEY (x))"));
    let sql = format!("CREATE TABLE c (x {child}, KEY (x), FOREIGN KEY (x) REFERENCES p (x))");
    match s.execute_one(&sql) {
        Ok(_) => None,
        Err(e) => Some(e.errno),
    }
}

#[test]
fn types_that_are_stored_alike_can_refer_to_each_other() {
    on_each_backend("fk_types_alike", |s| {
        for (parent, child) in [
            ("DECIMAL(10,2)", "DECIMAL(10,4)"),
            ("DECIMAL(10,2)", "BIT(3)"),
            ("DECIMAL(10,0)", "BINARY(5)"),
            ("DATETIME", "TIMESTAMP NULL"),
            ("DATETIME(3)", "VARBINARY(9)"),
            ("TIME", "DECIMAL(65,30)"),
            ("BIT(8)", "BIT(64)"),
            ("YEAR", "TINYINT UNSIGNED"),
            ("YEAR", "ENUM('a')"),
            ("ENUM('a')", "SET('b','c')"),
            ("DATE", "MEDIUMINT"),
            ("FLOAT(10,2)", "FLOAT UNSIGNED"),
        ] {
            assert_eq!(pair(s, parent, child), None, "{child} -> {parent}");
        }
        for (parent, child) in [
            ("DECIMAL(10,2)", "INT"),
            ("DATE", "MEDIUMINT UNSIGNED"),
            ("DATE", "DATETIME"),
            ("YEAR", "TINYINT"),
            ("YEAR", "SMALLINT UNSIGNED"),
            ("FLOAT", "DOUBLE"),
            ("VARBINARY(9)", "VARCHAR(9)"),
            (
                "VARCHAR(9) CHARACTER SET latin1",
                "VARCHAR(9) CHARACTER SET ascii",
            ),
            ("VARCHAR(9) CHARACTER SET utf8mb3", "VARCHAR(9)"),
        ] {
            assert_eq!(pair(s, parent, child), Some(3780), "{child} -> {parent}");
        }
    });
}

#[test]
fn a_child_refers_to_the_parent_that_has_the_same_bytes() {
    on_each_backend("fk_types_bytes", |s| {
        // Both zeros take five bytes, the ones are apart.
        assert_eq!(pair(s, "DECIMAL(10,2)", "DECIMAL(10,4)"), None);
        run(s, "INSERT INTO p VALUES (0), (1)");
        run(s, "INSERT INTO c VALUES (0)");
        assert_eq!(error(s, "INSERT INTO c VALUES (1)").0, 1452);
        assert_eq!(error(s, "DELETE FROM p WHERE x = 0").0, 1451);
        assert_eq!(affected(s, "DELETE FROM p WHERE x = 1"), 1);

        // The same scale, but one more byte before the point.
        assert_eq!(pair(s, "DECIMAL(10,2)", "DECIMAL(12,2)"), None);
        run(s, "INSERT INTO p VALUES (1)");
        assert_eq!(error(s, "INSERT INTO c VALUES (1)").0, 1452);
        // One more digit that fits into the same bytes.
        assert_eq!(pair(s, "DECIMAL(10,2)", "DECIMAL(11,2)"), None);
        run(s, "INSERT INTO p VALUES (1)");
        run(s, "INSERT INTO c VALUES (1)");

        assert_eq!(pair(s, "BIT(1)", "BIT(8)"), None);
        run(s, "INSERT INTO p VALUES (1)");
        run(s, "INSERT INTO c VALUES (1)");
        assert_eq!(error(s, "DELETE FROM p").0, 1451);

        for (parent, child, moment, is_found) in [
            ("DATETIME", "DATETIME(3)", "'2024-01-02 03:04:05'", false),
            (
                "DATETIME(1)",
                "DATETIME(2)",
                "'2024-01-02 03:04:05.5'",
                true,
            ),
            ("DATETIME", "TIMESTAMP NULL", "'2024-01-02 03:04:05'", false),
        ] {
            assert_eq!(pair(s, parent, child), None);
            run(s, &format!("INSERT INTO p VALUES ({moment})"));
            let insert = format!("INSERT INTO c VALUES ({moment})");
            if is_found {
                run(s, &insert);
            } else {
                assert_eq!(error(s, &insert).0, 1452, "{child} -> {parent}");
            }
        }

        // A `YEAR` is stored as the years since 1900, a `DATE` as one number.
        assert_eq!(pair(s, "YEAR", "TINYINT UNSIGNED"), None);
        run(s, "INSERT INTO p VALUES (1901), (2024)");
        run(s, "INSERT INTO c VALUES (1), (124)");
        assert_eq!(error(s, "INSERT INTO c VALUES (2)").0, 1452);
        assert_eq!(error(s, "DELETE FROM p WHERE x = 2024").0, 1451);
        assert_eq!(pair(s, "DATE", "MEDIUMINT"), None);
        run(s, "INSERT INTO p VALUES ('2024-01-02')");
        run(s, "INSERT INTO c VALUES (1036322)");
        assert_eq!(error(s, "INSERT INTO c VALUES (1036321)").0, 1452);

        // Binary strings spell the bytes of a `DECIMAL`, in both directions.
        assert_eq!(pair(s, "DECIMAL(10,0)", "BINARY(5)"), None);
        run(s, "INSERT INTO p VALUES (0)");
        run(s, "INSERT INTO c VALUES (x'8000000000')");
        assert_eq!(error(s, "DELETE FROM p").0, 1451);
        assert_eq!(pair(s, "BINARY(5)", "DECIMAL(10,0)"), None);
        run(s, "INSERT INTO p VALUES (x'8000000000')");
        run(s, "INSERT INTO c VALUES (0)");
        assert_eq!(error(s, "DELETE FROM p").0, 1451);
    });
}

#[test]
fn a_cascade_and_a_new_key_compare_the_bytes_too() {
    on_each_backend("fk_types_cascade", |s| {
        run(s, "CREATE TABLE p (x ENUM('a','b','c') PRIMARY KEY)");
        run(
            s,
            "CREATE TABLE c (x SET('p','q','r'), FOREIGN KEY (x) REFERENCES p (x) \
             ON UPDATE CASCADE ON DELETE CASCADE)",
        );
        run(s, "INSERT INTO p VALUES ('a'), ('b')");
        run(s, "INSERT INTO c VALUES ('p'), ('q')");
        run(s, "UPDATE p SET x = 'c' WHERE x = 'b'");
        assert_eq!(
            rows(s, "SELECT x, x + 0 FROM c ORDER BY x + 0"),
            "p,1;p,q,3"
        );
        run(s, "DELETE FROM p WHERE x = 'a'");
        assert_eq!(rows(s, "SELECT x + 0 FROM c"), "3");

        run(s, "CREATE TABLE d (x DECIMAL(10,2) UNIQUE)");
        run(s, "CREATE TABLE e (x DECIMAL(12,2))");
        run(s, "INSERT INTO d VALUES (1)");
        run(s, "INSERT INTO e VALUES (1)");
        let add = "ALTER TABLE e ADD FOREIGN KEY (x) REFERENCES d (x)";
        assert_eq!(error(s, add).0, 1452);
    });
}

#[test]
fn without_checks_a_column_of_a_foreign_key_takes_another_collation() {
    on_each_backend("fk_types_collation", |s| {
        run(s, "CREATE TABLE p (x VARCHAR(9) PRIMARY KEY)");
        run(
            s,
            "CREATE TABLE c (x VARCHAR(9), FOREIGN KEY (x) REFERENCES p (x))",
        );
        let change = "ALTER TABLE c MODIFY x VARCHAR(9) COLLATE utf8mb4_general_ci";
        assert_eq!(error(s, change).0, 3780);
        let json = "ALTER TABLE c MODIFY x JSON";
        assert_eq!(error(s, json).0, 3152);
        run(s, "SET foreign_key_checks = 0");
        run(s, change);
        run(s, "ALTER TABLE p MODIFY x VARCHAR(9) CHARACTER SET latin1");
    });
}

#[test]
fn a_table_that_refers_to_itself_compares_the_bytes() {
    on_each_backend("fk_types_own", |s| {
        run(
            s,
            "CREATE TABLE t (id DECIMAL(10,2) PRIMARY KEY, up DECIMAL(10,4), \
             FOREIGN KEY (up) REFERENCES t (id))",
        );
        // 1.00 and 1.0000 are other bytes, also for the rows of one statement.
        assert_eq!(error(s, "INSERT INTO t VALUES (1, NULL), (2, 1)").0, 1452);
        assert_eq!(error(s, "INSERT INTO t VALUES (3, 3)").0, 1452);
        run(s, "INSERT INTO t VALUES (1, NULL), (2, NULL)");
        assert_eq!(error(s, "UPDATE t SET up = 1 WHERE id = 2").0, 1452);
        assert_eq!(affected(s, "DELETE FROM t ORDER BY id"), 2);
    });
}
