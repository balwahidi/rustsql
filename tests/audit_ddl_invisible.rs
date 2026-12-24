//! `INVISIBLE` columns. Every expected value was read from MySQL 8.4, except that an `INSERT`
//! without a column list gives an invisible column its `DEFAULT (expr)` or `CURRENT_TIMESTAMP`,
//! where MySQL 8.4.10 leaves `NULL` or 0 in it.

mod ddl_support;

use ddl_support::*;
use rustsql::{Catalog, Session, SessionConfig};

const NONE_LEFT: &str = "A table must have at least one visible column.";

#[test]
fn a_star_and_an_insert_without_columns_leave_them_out() {
    on_each_backend("inv_star", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, h INT INVISIBLE DEFAULT 5, v INT)",
        );
        run(s, "INSERT INTO a VALUES (1, 10)");
        let counts = "Column count doesn't match value count at row 1";
        assert_eq!(
            error(s, "INSERT INTO a VALUES (2, 3, 4)"),
            (1136, counts.to_owned())
        );
        assert_eq!(error(s, "INSERT INTO a SELECT 3, 4, 5").0, 1136);
        run(s, "INSERT INTO a (id, h, v) VALUES (2, 3, 4)");
        run(s, "INSERT INTO a SELECT 3, 4");
        run(s, "INSERT INTO a VALUES ROW(4, 5)");
        run(s, "REPLACE INTO a VALUES (4, 6)");
        run(s, "INSERT INTO a SET id = 8, h = 9");
        let visible = "1,10;2,4;3,4;4,6;8,NULL";
        assert_eq!(rows(s, "SELECT * FROM a ORDER BY id"), visible);
        assert_eq!(rows(s, "SELECT a.* FROM a ORDER BY id"), visible);
        assert_eq!(rows(s, "TABLE a ORDER BY id"), visible);
        assert_eq!(
            rows(s, "SELECT *, h FROM a WHERE h < 9 ORDER BY id"),
            "1,10,5;2,4,3;3,4,5;4,6,5"
        );
        assert_eq!(
            rows(s, "SELECT * FROM (SELECT * FROM a) d WHERE id = 1"),
            "1,10"
        );
        assert_eq!(
            rows(s, "SELECT * FROM (SELECT id, h FROM a) d WHERE id = 1"),
            "1,5"
        );
        assert_eq!(error(s, "SELECT h FROM (SELECT * FROM a) d").0, 1054);
        assert_eq!(
            rows(
                s,
                "WITH c AS (SELECT * FROM a) SELECT * FROM c WHERE id = 2"
            ),
            "2,4"
        );
        assert_eq!(
            rows(s, "SELECT * FROM a WHERE id < 2 UNION SELECT 7, 8"),
            "1,10;7,8"
        );
        assert_eq!(
            rows(s, "SELECT * FROM a GROUP BY id HAVING id = 1 ORDER BY v"),
            "1,10"
        );
        run(s, "CREATE TABLE n (a INT, b INT NOT NULL INVISIBLE)");
        let required = "Field 'b' doesn't have a default value";
        assert_eq!(
            error(s, "INSERT INTO n VALUES (1)"),
            (1364, required.to_owned())
        );
        run(
            s,
            "CREATE TABLE d (id INT, e INT DEFAULT (3) INVISIBLE, t TIMESTAMP DEFAULT \
             CURRENT_TIMESTAMP INVISIBLE, g INT AS (id * 2) INVISIBLE)",
        );
        run(s, "INSERT INTO d VALUES (1)");
        assert_eq!(rows(s, "SELECT id, e, t IS NULL, g FROM d"), "1,3,0,2");
    });
}

#[test]
fn joins_see_them_only_by_name() {
    on_each_backend("inv_join", |s| {
        run(s, "CREATE TABLE j (id INT, k INT INVISIBLE)");
        run(s, "CREATE TABLE l (id INT, k INT INVISIBLE)");
        run(s, "INSERT INTO j (id, k) VALUES (1, 2), (2, 3)");
        run(s, "INSERT INTO l (id, k) VALUES (1, 5), (2, 3)");
        assert_eq!(rows(s, "SELECT * FROM j NATURAL JOIN l ORDER BY id"), "1;2");
        assert_eq!(
            rows(s, "SELECT * FROM j JOIN l USING (id) ORDER BY id"),
            "1;2"
        );
        assert_eq!(rows(s, "SELECT * FROM j JOIN l USING (k)"), "3,2,2");
        assert_eq!(rows(s, "SELECT * FROM j JOIN l USING (id, k)"), "2,3");
        assert_eq!(rows(s, "SELECT * FROM j JOIN l ON j.k = l.k"), "2,2");
        assert_eq!(
            rows(s, "SELECT l.*, j.k FROM j JOIN l USING (id) ORDER BY id"),
            "1,2;2,3"
        );
    });
}

#[test]
fn definitions_show_them() {
    on_each_backend("inv_show", |s| {
        run(
            s,
            "CREATE TABLE b (id INT VISIBLE, x INT INVISIBLE NOT NULL AUTO_INCREMENT PRIMARY KEY \
             COMMENT 'cc', y TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP \
             INVISIBLE, z INT AS (id) STORED INVISIBLE, d INT DEFAULT (3) INVISIBLE, n INT \
             INVISIBLE VISIBLE, h INT DEFAULT 4 INVISIBLE)",
        );
        let shown = rows(s, "SHOW CREATE TABLE b");
        for line in [
            "  `id` int DEFAULT NULL,",
            "  `x` int NOT NULL AUTO_INCREMENT /*!80023 INVISIBLE */ COMMENT 'cc',",
            "  `y` timestamp NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP \
             /*!80023 INVISIBLE */,",
            "  `z` int GENERATED ALWAYS AS (id) STORED /*!80023 INVISIBLE */,",
            "  `d` int DEFAULT (3) /*!80023 INVISIBLE */,",
            "  `n` int DEFAULT NULL,",
            "  `h` int DEFAULT '4' /*!80023 INVISIBLE */,",
        ] {
            assert!(shown.contains(line), "{line}\n{shown}");
        }
        let extra = "NONE;auto_increment INVISIBLE;DEFAULT_GENERATED on update CURRENT_TIMESTAMP \
                     INVISIBLE;STORED GENERATED INVISIBLE;DEFAULT_GENERATED INVISIBLE;NONE;INVISIBLE";
        assert_eq!(
            rows(
                s,
                "SELECT IF(EXTRA = '', 'NONE', EXTRA) FROM information_schema.COLUMNS WHERE \
                 TABLE_NAME = 'b' ORDER BY ORDINAL_POSITION"
            ),
            extra
        );
        assert!(rows(s, "SHOW COLUMNS FROM b").contains("h,int,YES,,4,INVISIBLE"));
        assert!(rows(s, "SHOW FULL COLUMNS FROM b LIKE 'h'").contains(",INVISIBLE,"));
        // The statement makes the same table again.
        let create = shown.strip_prefix("b,").unwrap().to_owned();
        run(s, "DROP TABLE b");
        run(s, &create);
        assert_eq!(rows(s, "SHOW CREATE TABLE b"), shown);
        // The words are not reserved.
        run(s, "CREATE TABLE words (invisible INT, visible INT)");
        run(s, "SELECT invisible, visible FROM words");
    });
}

#[test]
fn alter_table_changes_the_visibility() {
    on_each_backend("inv_alter", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, h INT INVISIBLE, v INT)",
        );
        run(s, "INSERT INTO a (id, h, v) VALUES (1, 2, 3)");
        assert_eq!(affected(s, "ALTER TABLE a ALTER COLUMN h SET VISIBLE"), 0);
        assert_eq!(rows(s, "SELECT * FROM a"), "1,2,3");
        assert_eq!(affected(s, "ALTER TABLE a ALTER h SET INVISIBLE"), 0);
        assert_eq!(rows(s, "SELECT * FROM a"), "1,3");
        let unknown = "Unknown column 'nope' in 'a'";
        assert_eq!(
            error(s, "ALTER TABLE a ALTER nope SET INVISIBLE"),
            (1054, unknown.to_owned())
        );
        for refused in [
            "ALTER TABLE a ALTER id SET INVISIBLE, ALTER v SET INVISIBLE",
            "ALTER TABLE a DROP COLUMN id, DROP COLUMN v",
            "ALTER TABLE a DROP COLUMN id, MODIFY v INT INVISIBLE, ADD COLUMN w INT INVISIBLE",
            "CREATE TABLE z (a INT INVISIBLE)",
            "CREATE TABLE z (a INT INVISIBLE, b INT INVISIBLE)",
        ] {
            assert_eq!(error(s, refused), (4028, NONE_LEFT.to_owned()), "{refused}");
        }
        assert_eq!(rows(s, "SELECT * FROM a"), "1,3");
        // A definition without the word makes the column visible.
        run(s, "ALTER TABLE a MODIFY h INT");
        assert_eq!(rows(s, "SELECT * FROM a"), "1,2,3");
        run(s, "ALTER TABLE a CHANGE h hh INT INVISIBLE FIRST");
        run(
            s,
            "ALTER TABLE a ADD COLUMN w INT INVISIBLE DEFAULT 6 AFTER hh",
        );
        assert_eq!(rows(s, "SELECT * FROM a"), "1,3");
        run(s, "ALTER TABLE a RENAME COLUMN w TO ww");
        assert_eq!(rows(s, "SELECT hh, ww, id FROM a"), "2,6,1");
        assert_eq!(rows(s, "SELECT * FROM a"), "1,3");
        run(s, "CREATE TABLE l LIKE a");
        run(s, "INSERT INTO l VALUES (4, 5)");
        assert_eq!(rows(s, "SELECT *, hh, ww FROM l"), "4,5,NULL,6");
        // `CREATE TABLE ... SELECT` makes visible columns.
        run(s, "CREATE TABLE c AS SELECT * FROM a");
        assert_eq!(rows(s, "SELECT * FROM c"), "1,3");
        run(s, "CREATE TABLE c2 AS SELECT id, ww FROM a");
        assert_eq!(rows(s, "SELECT * FROM c2"), "1,6");
        run(
            s,
            "CREATE TABLE c3 (ww INT INVISIBLE) AS SELECT id, ww FROM a",
        );
        assert_eq!(rows(s, "SELECT *, ww FROM c3"), "1,6");
        run(s, "CREATE TABLE c4 (q INT INVISIBLE) AS SELECT id FROM a");
        assert_eq!(rows(s, "SELECT *, q FROM c4"), "1,NULL");
    });
}

#[test]
fn views_keep_the_columns_that_they_name() {
    on_each_backend("inv_views", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, h INT INVISIBLE, v INT)",
        );
        run(s, "INSERT INTO a (id, h, v) VALUES (1, 2, 3)");
        run(s, "CREATE VIEW va AS SELECT * FROM a");
        run(s, "CREATE VIEW vb AS SELECT id, h FROM a");
        run(s, "CREATE VIEW vc AS SELECT * FROM vb");
        assert_eq!(rows(s, "SELECT * FROM va"), "1,3");
        assert_eq!(rows(s, "SELECT * FROM vb"), "1,2");
        assert_eq!(rows(s, "SELECT * FROM vc"), "1,2");
        run(s, "INSERT INTO va VALUES (2, 4)");
        run(s, "INSERT INTO vb VALUES (3, 5)");
        run(s, "INSERT INTO vc VALUES (4, 6)");
        run(s, "UPDATE vc SET h = 7 WHERE id = 4");
        assert_eq!(
            rows(s, "SELECT id, h, v FROM a ORDER BY id"),
            "1,2,3;2,NULL,4;3,5,NULL;4,7,NULL"
        );
        run(s, "ALTER TABLE a ALTER h SET VISIBLE");
        assert_eq!(rows(s, "SELECT * FROM va WHERE id = 1"), "1,3");
    });
}

#[test]
fn upserts_triggers_and_prepared_statements() {
    on_each_backend("inv_dml", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, h INT INVISIBLE DEFAULT 5, v INT)",
        );
        run(s, "PREPARE p FROM 'INSERT INTO a VALUES (?, ?)'");
        run(s, "SET @x = 1, @y = 2");
        run(s, "EXECUTE p USING @x, @y");
        assert_eq!(
            s.prepare_statement("INSERT INTO a VALUES (?, ?, ?)")
                .unwrap_err()
                .errno,
            1136
        );
        run(
            s,
            "INSERT INTO a VALUES (1, 3) AS n ON DUPLICATE KEY UPDATE v = n.v, h = n.id + 1",
        );
        run(
            s,
            "INSERT INTO a VALUES (1, 4) AS n(x, y) ON DUPLICATE KEY UPDATE v = x + y + a.v",
        );
        assert_eq!(rows(s, "SELECT id, h, v FROM a"), "1,2,8");
        // The row alias has the inserted columns only.
        for (sql, name) in [
            (
                "INSERT INTO a VALUES (1, 4) AS n ON DUPLICATE KEY UPDATE v = n.h",
                "n.h",
            ),
            (
                "INSERT INTO a (id) VALUES (1) AS n ON DUPLICATE KEY UPDATE v = n.v",
                "n.v",
            ),
        ] {
            let message = format!("Unknown column '{name}' in 'field list'");
            assert_eq!(error(s, sql), (1054, message));
        }
        run(
            s,
            "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET NEW.v = NEW.h + 1",
        );
        run(s, "INSERT INTO a VALUES (2, 0)");
        assert_eq!(rows(s, "SELECT id, h, v FROM a WHERE id = 2"), "2,5,6");
    });
}

#[test]
fn a_database_keeps_them() {
    let dir = TempDir::new("inv_reopen");
    {
        let mut s = session(&shared(&dir));
        run(
            &mut s,
            "CREATE TABLE a (id INT PRIMARY KEY, h INT INVISIBLE COMMENT 'c', v INT)",
        );
        run(&mut s, "INSERT INTO a (id, h, v) VALUES (1, 2, 3)");
        run(&mut s, "ALTER TABLE a ALTER v SET INVISIBLE");
    }
    let mut s = Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::open(dir.0.to_str().unwrap()).unwrap(),
    );
    assert_eq!(rows(&mut s, "SELECT * FROM a"), "1");
    assert_eq!(rows(&mut s, "SELECT *, h, v FROM a"), "1,2,3");
    let shown = rows(&mut s, "SHOW CREATE TABLE a");
    assert!(shown.contains("`h` int DEFAULT NULL /*!80023 INVISIBLE */ COMMENT 'c',"));
}
