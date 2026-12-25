//! Primary keys with a prefix of a column, primary keys that lose a column, and `PRIMARY` as the
//! name of an index. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Catalog;

fn message(text: &str, code: u16) -> (u16, String) {
    (code, text.to_owned())
}

#[test]
fn a_primary_key_can_hold_the_start_of_a_column() {
    on_each_backend("prefix_pk", |s| {
        run(
            s,
            "CREATE TABLE t (a VARCHAR(20), b INT, UNIQUE KEY ub (b), PRIMARY KEY (a(3)))",
        );
        assert_eq!(
            keys(s, "t"),
            ["PRIMARY KEY (`a`(3))", "UNIQUE KEY `ub` (`b`)"]
        );
        run(s, "INSERT INTO t VALUES ('abc1', 1), ('def1', 2)");
        let duplicate = message("Duplicate entry 'abc' for key 't.PRIMARY'", 1062);
        assert_eq!(error(s, "INSERT INTO t VALUES ('abcd', 3)"), duplicate);
        assert_eq!(error(s, "UPDATE t SET a = 'abcx' WHERE b = 2"), duplicate);
        run(s, "UPDATE t SET a = 'abcx' WHERE b = 1");
        run(
            s,
            "INSERT INTO t VALUES ('abcz', 9) ON DUPLICATE KEY UPDATE b = b + 10",
        );
        run(s, "INSERT IGNORE INTO t VALUES ('defz', 9), ('ghi', 3)");
        run(s, "REPLACE INTO t VALUES ('defy', 4)");
        assert_eq!(
            rows(s, "SELECT * FROM t ORDER BY a"),
            "abcx,11;defy,4;ghi,3"
        );
        assert_eq!(rows(s, "SELECT * FROM t WHERE a = 'abcx'"), "abcx,11");
        assert_eq!(rows(s, "SELECT * FROM t WHERE a = 'abc'"), "");
        // The columns of a primary key hold no `NULL`.
        assert_eq!(error(s, "INSERT INTO t VALUES (NULL, 7)").0, 1048);
        assert_eq!(
            rows(
                s,
                "SELECT COLUMN_NAME, IS_NULLABLE, COLUMN_KEY FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_NAME = 't' ORDER BY ORDINAL_POSITION"
            ),
            "a,NO,PRI;b,YES,UNI"
        );
        assert_eq!(
            rows(
                s,
                "SELECT INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, SUB_PART FROM \
                 INFORMATION_SCHEMA.STATISTICS WHERE TABLE_NAME = 't'"
            ),
            "PRIMARY,0,1,a,3;ub,0,1,b,NULL"
        );
        assert_eq!(
            rows(
                s,
                "SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE FROM \
                 INFORMATION_SCHEMA.TABLE_CONSTRAINTS WHERE TABLE_NAME = 't' ORDER BY 2"
            ),
            "PRIMARY,PRIMARY KEY;ub,UNIQUE"
        );
        assert_eq!(
            rows(
                s,
                "SELECT CONSTRAINT_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE \
                 WHERE TABLE_NAME = 't' ORDER BY 2"
            ),
            "PRIMARY,a;ub,b"
        );
        run(s, "CREATE TABLE l LIKE t");
        assert_eq!(keys(s, "l"), keys(s, "t"));

        run(s, "ALTER TABLE t DROP PRIMARY KEY");
        assert_eq!(keys(s, "t"), ["UNIQUE KEY `ub` (`b`)"]);
        run(s, "INSERT INTO t VALUES ('abcd', 30)");
        assert_eq!(error(s, "ALTER TABLE t ADD PRIMARY KEY (a(3))"), duplicate);
        run(s, "ALTER TABLE t ADD PRIMARY KEY (a(4) DESC)");
        assert_eq!(
            keys(s, "t"),
            ["PRIMARY KEY (`a`(4) DESC)", "UNIQUE KEY `ub` (`b`)"]
        );
    });
}

#[test]
fn a_prefix_of_a_primary_key_has_to_fit_its_column() {
    on_each_backend("prefix_pk_errors", |s| {
        let sub_part = "Incorrect prefix key; the used key part isn't a string, the used length \
                        is longer than the key part, or the storage engine doesn't support unique \
                        prefix keys";
        for (columns, expected) in [
            ("a VARCHAR(5), PRIMARY KEY (a(6))", message(sub_part, 1089)),
            ("a INT, PRIMARY KEY (a(2))", message(sub_part, 1089)),
            (
                "a VARCHAR(5), PRIMARY KEY (a(0))",
                message("Key part 'a' length cannot be 0", 1391),
            ),
            (
                "a TEXT, PRIMARY KEY (a)",
                message(
                    "BLOB/TEXT column 'a' used in key specification without a key length",
                    1170,
                ),
            ),
            (
                "a VARCHAR(5), PRIMARY KEY (zz(2))",
                message("Key column 'zz' doesn't exist in table", 1072),
            ),
            (
                "a VARCHAR(5), PRIMARY KEY (a(2), a(3))",
                message("Duplicate column name 'a'", 1060),
            ),
            (
                "a VARCHAR(5), PRIMARY KEY ((a))",
                message("The primary key cannot be a functional index", 3756),
            ),
            (
                "a VARCHAR(5), b INT AS (1) VIRTUAL, PRIMARY KEY (a(3), b)",
                message(
                    "'Defining a virtual generated column as primary key' is not supported for \
                     generated columns.",
                    3106,
                ),
            ),
            (
                "a VARCHAR(5) PRIMARY KEY, b VARCHAR(5), PRIMARY KEY (b(2))",
                message("Multiple primary key defined", 1068),
            ),
        ] {
            let sql = format!("CREATE TABLE t ({columns})");
            assert_eq!(error(s, &sql), expected, "{sql}");
        }
        let sql = "CREATE TABLE t (a VARCHAR(5) NULL, PRIMARY KEY (a(3)))";
        assert_eq!(error(s, sql).0, 1171);
        let sql = "CREATE TABLE t (a VARCHAR(1000), PRIMARY KEY (a(800)))";
        assert_eq!(error(s, sql).0, 1071);
        // A prefix as long as the column is the column.
        run(s, "CREATE TABLE t (a VARCHAR(5), PRIMARY KEY (a(5)))");
        assert_eq!(keys(s, "t"), ["PRIMARY KEY (`a`)"]);
        // Only the first column can count.
        let counts = "id INT AUTO_INCREMENT, a VARCHAR(9), PRIMARY KEY";
        let sql = format!("CREATE TABLE u ({counts} (a(3), id))");
        assert_eq!(error(s, &sql).0, 1075);
        run(s, &format!("CREATE TABLE u ({counts} (id, a(3)))"));
        run(s, "INSERT INTO u (a) VALUES ('x'), ('y')");
        assert_eq!(rows(s, "SELECT * FROM u ORDER BY id"), "1,x;2,y");
        run(
            s,
            "CREATE TABLE b (a BLOB, b BINARY(9), c TEXT, PRIMARY KEY (a(2), b(3), c(4)))",
        );
        assert_eq!(keys(s, "b"), ["PRIMARY KEY (`a`(2),`b`(3),`c`(4))"]);
        run(s, "INSERT INTO b VALUES ('ab1', 'cde1', 'fghi1')");
        assert_eq!(
            error(s, "INSERT INTO b VALUES ('ab2', 'cde2', 'fghi2')").0,
            1062
        );
        run(s, "INSERT INTO b VALUES ('ab2', 'cde2', 'fghj2')");
    });
}

#[test]
fn a_primary_key_shrinks_with_its_columns() {
    on_each_backend("pk_shrinks", |s| {
        run(
            s,
            "CREATE TABLE t (a INT, b INT, c INT, PRIMARY KEY (a, b), KEY (c))",
        );
        run(s, "INSERT INTO t VALUES (1, 1, 1), (1, 2, 2), (3, 3, 3)");
        let duplicate = message("Duplicate entry '1' for key 't.PRIMARY'", 1062);
        assert_eq!(error(s, "ALTER TABLE t DROP COLUMN b"), duplicate);
        assert_eq!(rows(s, "SELECT * FROM t"), "1,1,1;1,2,2;3,3,3");
        assert_eq!(affected(s, "ALTER TABLE t DROP COLUMN a"), 0);
        assert_eq!(keys(s, "t"), ["PRIMARY KEY (`b`)", "KEY `c` (`c`)"]);
        assert_eq!(error(s, "INSERT INTO t VALUES (2, 9)").0, 1062);
        // The last column takes the key with it, and MySQL copies the table.
        assert_eq!(affected(s, "ALTER TABLE t DROP COLUMN b"), 3);
        assert_eq!(keys(s, "t"), ["KEY `c` (`c`)"]);
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY c"), "1;2;3");

        run(
            s,
            "CREATE TABLE p (a VARCHAR(9), b VARCHAR(9), PRIMARY KEY (a(2), b(3)))",
        );
        run(s, "INSERT INTO p VALUES ('aa1', 'bbb1'), ('aa2', 'ccc1')");
        run(s, "ALTER TABLE p DROP COLUMN a");
        assert_eq!(keys(s, "p"), ["PRIMARY KEY (`b`(3))"]);
        assert_eq!(error(s, "INSERT INTO p VALUES ('bbb7')").0, 1062);

        run(s, "CREATE TABLE both_keys (id INT PRIMARY KEY UNIQUE)");
        assert_eq!(
            keys(s, "both_keys"),
            ["PRIMARY KEY (`id`)", "UNIQUE KEY `id` (`id`)"]
        );
    });
}

#[test]
fn primary_is_the_name_of_the_primary_key_only() {
    on_each_backend("primary_name", |s| {
        run(
            s,
            "CREATE TABLE t (a INT PRIMARY KEY, b VARCHAR(9), KEY k (b))",
        );
        run(s, "DROP INDEX `PRIMARY` ON t");
        assert_eq!(keys(s, "t"), ["KEY `k` (`b`)"]);
        let gone = message("Can't DROP 'PRIMARY'; check that column/key exists", 1091);
        assert_eq!(error(s, "DROP INDEX `PRIMARY` ON t"), gone);
        run(s, "ALTER TABLE t ADD PRIMARY KEY (b(2))");
        run(s, "ALTER TABLE t DROP KEY `primary`");
        assert_eq!(keys(s, "t"), ["KEY `k` (`b`)"]);
        let wrong = message("Incorrect index name 'PRIMARY'", 1280);
        assert_eq!(error(s, "CREATE INDEX `PRIMARY` ON t (a)"), wrong);
        assert_eq!(error(s, "ALTER TABLE t RENAME INDEX k TO `PRIMARY`"), wrong);
        assert_eq!(
            error(s, "CREATE TABLE u (a INT, UNIQUE KEY `PRIMARY` (a))"),
            wrong
        );
    });
}

#[test]
fn a_prefix_primary_key_survives_a_restart_and_a_dump() {
    let dir = TempDir::new("prefix_pk_restart");
    let setup = [
        "CREATE TABLE t (a VARCHAR(20) COLLATE utf8mb4_0900_ai_ci, b INT, PRIMARY KEY (a(3) DESC), \
         KEY kb (b) INVISIBLE)",
        "INSERT INTO t VALUES ('abc1', 1), ('def1', 2)",
    ];
    let listed;
    {
        let s = &mut session(&shared(&dir));
        for sql in setup {
            run(s, sql);
        }
        listed = keys(s, "t");
        assert_eq!(
            listed,
            [
                "PRIMARY KEY (`a`(3) DESC)",
                "KEY `kb` (`b`) /*!80000 INVISIBLE */"
            ]
        );
    }
    let mut catalog = Catalog::open(dir.0.to_str().unwrap()).unwrap();
    let dump = rustsql::admin::export_logical_sql(&mut catalog).unwrap();
    drop(catalog);
    {
        let s = &mut session(&shared(&dir));
        assert_eq!(keys(s, "t"), listed);
        assert_eq!(error(s, "INSERT INTO t VALUES ('ABCx', 3)").0, 1062);
    }
    let copy = TempDir::new("prefix_pk_dump");
    let s = &mut session(&shared(&copy));
    rustsql::admin::import_logical_sql(s, &dump).unwrap();
    assert_eq!(keys(s, "t"), listed);
    assert_eq!(rows(s, "SELECT * FROM t ORDER BY a"), "abc1,1;def1,2");
    assert_eq!(error(s, "INSERT INTO t VALUES ('ABCx', 3)").0, 1062);
}

#[test]
fn a_name_that_is_taken_is_found_before_a_wrong_column() {
    on_each_backend("taken_name", |s| {
        run(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b VARCHAR(20), KEY k (a))",
        );
        for (parts, code) in [
            ("(nosuch)", 1061),
            ("(b(30))", 1061),
            ("(a, a)", 1061),
            ("((JSON_EXTRACT(b, '$.a')))", 1061),
            ("((nosuch + 1))", 1054),
            ("((RAND()))", 3758),
            ("((a))", 3762),
        ] {
            for sql in [
                format!("CREATE INDEX k ON t {parts}"),
                format!("ALTER TABLE t ADD INDEX k {parts}"),
            ] {
                assert_eq!(error(s, &sql).0, code, "{sql}");
            }
        }
        assert_eq!(error(s, "CREATE FULLTEXT INDEX k ON t (a)").0, 1061);
        assert_eq!(error(s, "CREATE INDEX `PRIMARY` ON t (nosuch)").0, 1280);
        assert_eq!(error(s, "CREATE INDEX n ON t (nosuch)").0, 1072);
        assert_eq!(
            error(s, "CREATE TABLE u (a INT, KEY k (a), KEY k (nosuch))").0,
            1061
        );
    });
}
