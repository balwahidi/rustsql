//! Error 1146 names the table with its database, also when the statement does not. Every message
//! was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;

#[test]
fn a_missing_table_is_named_with_its_database() {
    on_each_backend("missing_table", |s| {
        run(s, "CREATE DATABASE d");
        run(s, "USE d");
        run(s, "CREATE TABLE t (a INT)");
        for sql in [
            "SELECT * FROM nosuch",
            "SELECT * FROM d.nosuch",
            "SELECT * FROM t JOIN nosuch n ON 1",
            "SELECT (SELECT 1 FROM nosuch)",
            "WITH c AS (SELECT * FROM nosuch) SELECT * FROM c",
            "TABLE nosuch",
            "INSERT INTO nosuch VALUES (1)",
            "INSERT INTO nosuch SELECT 1",
            "INSERT INTO t SELECT * FROM nosuch",
            "REPLACE INTO nosuch VALUES (1)",
            "UPDATE nosuch SET a = 1",
            "UPDATE t, nosuch SET t.a = 1",
            "DELETE FROM nosuch",
            "DELETE nosuch FROM nosuch",
            "TRUNCATE TABLE nosuch",
            "SHOW COLUMNS FROM nosuch",
            "SHOW INDEX FROM nosuch",
            "SHOW CREATE TABLE nosuch",
            "SHOW CREATE VIEW nosuch",
            "DESCRIBE nosuch",
            "EXPLAIN SELECT * FROM nosuch",
            "ALTER TABLE nosuch ADD a INT",
            "ALTER VIEW nosuch AS SELECT 1",
            "CREATE INDEX a ON nosuch (a)",
            "DROP INDEX a ON nosuch",
            "CREATE TABLE x LIKE nosuch",
            "CREATE TABLE x SELECT * FROM nosuch",
            "CREATE VIEW x AS SELECT * FROM nosuch",
            "CREATE TRIGGER x BEFORE INSERT ON nosuch FOR EACH ROW SET @a = 1",
            "RENAME TABLE nosuch TO b",
            "PREPARE s FROM 'SELECT * FROM nosuch'",
        ] {
            let expected = (1146, "Table 'd.nosuch' doesn't exist".to_owned());
            assert_eq!(error(s, sql), expected, "{sql}");
        }
        assert_eq!(
            error(s, "SELECT * FROM NoSuch").1,
            "Table 'd.NoSuch' doesn't exist"
        );
    });
}
