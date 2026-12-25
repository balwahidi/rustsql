//! `DEFAULT (expr)` that reads other columns. Every expected value was read from MySQL 8.4,
//! except where a test says that MySQL computes the default from something other than the row.

mod ddl_support;

use std::fs;

use ddl_support::*;
use rustsql::{Catalog, Session, SessionConfig};

const LATER: &str = "cannot refer to a column defined after it if that column is a generated \
                     column or has an expression as default value.";

fn later(column: &str) -> (u16, String) {
    let message = format!("Default value expression of column '{column}' {LATER}");
    (3767, message)
}

#[test]
fn an_omitted_default_reads_the_inserted_values() {
    on_each_backend("def_omitted", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, v INT DEFAULT 3, d INT DEFAULT (v + 1), \
             e INT NOT NULL DEFAULT (d * 2), g INT AS (v * 10), h INT DEFAULT (g))",
        );
        run(s, "INSERT INTO a (id) VALUES (1)");
        run(s, "INSERT INTO a (id, v) VALUES (2, 10), (3, 11)");
        run(s, "INSERT INTO a SET id = 4, d = 7");
        run(s, "INSERT INTO a (id, v) SELECT 5, 20");
        run(s, "REPLACE INTO a (id, v) VALUES (5, 21)");
        run(s, "INSERT INTO a (v, id) VALUES (id + 6, 6)");
        let all = "SELECT id, v, d, e, h FROM a ORDER BY id";
        assert_eq!(
            rows(s, all),
            "1,3,4,8,30;2,10,11,22,100;3,11,12,24,110;4,3,7,14,30;5,21,22,44,210;6,6,7,14,60"
        );
        let null = (1048, "Column 'e' cannot be null".to_owned());
        assert_eq!(error(s, "INSERT INTO a (id, v) VALUES (7, NULL)"), null);
        assert_eq!(error(s, "INSERT INTO a (id, e) VALUES (7, NULL)"), null);
        run(s, "INSERT IGNORE INTO a (id, v) VALUES (7, NULL)");
        assert_eq!(warnings(s), "Warning,1048,Column 'e' cannot be null");
        assert_eq!(rows(s, "SELECT v, d, e FROM a WHERE id = 7"), "NULL,NULL,0");
    });
}

#[test]
fn a_given_default_is_computed_where_it_stands() {
    on_each_backend("def_given", |s| {
        run(s, "CREATE TABLE p (id INT, x INT DEFAULT (y), y INT)");
        run(s, "INSERT INTO p VALUES (1, DEFAULT, 3), (2, DEFAULT, 4)");
        run(s, "INSERT INTO p (id, y, x) VALUES (3, 5, DEFAULT)");
        run(s, "INSERT INTO p SET id = 4, x = DEFAULT, y = 5");
        run(s, "INSERT INTO p SET id = 5, y = 5, x = DEFAULT");
        run(s, "INSERT INTO p VALUES (6, DEFAULT, id + 50)");
        assert_eq!(
            rows(s, "SELECT x, y FROM p ORDER BY id"),
            "NULL,3;NULL,4;5,5;NULL,5;5,5;NULL,56"
        );
        run(
            s,
            "CREATE TABLE q (id INT, x INT DEFAULT (y), y INT DEFAULT 4)",
        );
        run(s, "INSERT INTO q VALUES (1, DEFAULT, 3)");
        run(s, "INSERT INTO q (id) VALUES (2)");
        run(s, "INSERT INTO q (id, y) VALUES (3, 9)");
        assert_eq!(rows(s, "SELECT x, y FROM q ORDER BY id"), "4,3;4,4;9,9");
        run(
            s,
            "CREATE TABLE r (id INT NOT NULL, x INT DEFAULT (y), y INT NOT NULL)",
        );
        run(s, "INSERT INTO r VALUES (1, DEFAULT, 3)");
        assert_eq!(rows(s, "SELECT * FROM r"), "1,0,3");
        // A generated column has its value before the omitted defaults, not before a given one.
        run(
            s,
            "CREATE TABLE t (x INT DEFAULT (y + 100), y VARCHAR(9), g INT AS (y + 1), \
             z INT DEFAULT (g))",
        );
        run(s, "INSERT INTO t VALUES (DEFAULT, 3, DEFAULT, DEFAULT)");
        run(s, "INSERT INTO t (y) VALUES (6), (7)");
        run(s, "INSERT INTO t (x, y) VALUES (DEFAULT, 8)");
        assert_eq!(
            rows(s, "SELECT * FROM t ORDER BY g"),
            "NULL,3,4,NULL;106,6,7,7;107,7,8,8;NULL,8,9,9"
        );
    });
}

#[test]
fn the_time_of_the_insert_is_a_default_like_the_others() {
    on_each_backend("def_now", |s| {
        run(
            s,
            "CREATE TABLE b (i INT, u DATETIME DEFAULT (t), t TIMESTAMP DEFAULT CURRENT_TIMESTAMP, \
             w DATETIME DEFAULT (t))",
        );
        run(s, "INSERT INTO b (i) VALUES (1)");
        run(s, "INSERT INTO b (i, t) VALUES (2, '2020-01-01')");
        assert_eq!(
            rows(s, "SELECT i, u, t IS NULL, w = t FROM b ORDER BY i"),
            "1,NULL,0,1;2,2020-01-01 00:00:00,0,1"
        );
    });
}

#[test]
fn updates_compute_a_default_from_the_row_so_far() {
    on_each_backend("def_update", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, v INT DEFAULT 3, d INT DEFAULT (v + 1), \
             e INT NOT NULL DEFAULT (d * 2))",
        );
        run(
            s,
            "INSERT INTO a VALUES (1, 100, 101, 102), (2, 200, 201, 202)",
        );
        run(
            s,
            "UPDATE a SET v = 8, d = DEFAULT, e = DEFAULT WHERE id = 1",
        );
        run(
            s,
            "UPDATE a SET e = DEFAULT, v = DEFAULT(v) + 1, d = DEFAULT WHERE id = 2",
        );
        let all = "SELECT v, d, e FROM a ORDER BY id";
        assert_eq!(rows(s, all), "8,9,18;4,5,402");
        run(
            s,
            "INSERT INTO a (id) VALUES (1) ON DUPLICATE KEY UPDATE v = DEFAULT(v) + 7, \
             d = DEFAULT, e = DEFAULT",
        );
        assert_eq!(rows(s, all), "10,11,22;4,5,402");
        // MySQL stores NULL in `d` here: it forgets the row when it updates several tables.
        run(
            s,
            "UPDATE a x JOIN a y ON x.id = y.id SET x.v = 50, x.d = DEFAULT WHERE x.id = 1",
        );
        assert_eq!(rows(s, all), "50,51,22;4,5,402");
    });
}

#[test]
fn a_value_that_does_not_fit_is_reported_for_the_column() {
    on_each_backend("def_types", |s| {
        run(
            s,
            "CREATE TABLE t (a INT, c VARCHAR(3) DEFAULT (a), u INT UNIQUE DEFAULT (a DIV 1000))",
        );
        run(s, "INSERT INTO t (a) VALUES (5)");
        assert_eq!(
            error(s, "INSERT INTO t (a) VALUES (1000), (12345)"),
            (1406, "Data too long for column 'c' at row 1".to_owned())
        );
        run(s, "INSERT IGNORE INTO t (a) VALUES (12345)");
        assert_eq!(
            warnings(s),
            "Warning,1265,Data truncated for column 'c' at row 1"
        );
        assert_eq!(
            error(s, "INSERT INTO t (a) VALUES (999)"),
            (1062, "Duplicate entry '0' for key 't.u'".to_owned())
        );
        assert_eq!(rows(s, "SELECT * FROM t ORDER BY a"), "5,5,0;12345,123,12");
        run(s, "CREATE TABLE par (id INT PRIMARY KEY)");
        run(s, "INSERT INTO par VALUES (2)");
        run(
            s,
            "CREATE TABLE chi (a INT, p INT DEFAULT (a + 1), FOREIGN KEY (p) REFERENCES par (id))",
        );
        run(s, "INSERT INTO chi (a) VALUES (1)");
        assert_eq!(error(s, "INSERT INTO chi (a) VALUES (5)").0, 1452);
        assert_eq!(rows(s, "SELECT * FROM chi"), "1,2");
    });
}

#[test]
fn a_trigger_sees_the_default_and_can_change_it() {
    on_each_backend("def_trigger", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, v INT DEFAULT 3, d INT DEFAULT (v + 1), \
             e INT NOT NULL DEFAULT (d * 2), seen VARCHAR(40))",
        );
        run(
            s,
            "CREATE TRIGGER ta BEFORE INSERT ON a FOR EACH ROW \
             SET NEW.seen = CONCAT_WS(',', NEW.v, NEW.d, IFNULL(NEW.e, 'null'))",
        );
        run(s, "INSERT INTO a (id) VALUES (1)");
        run(
            s,
            "INSERT INTO a (id, v, d, e) VALUES (2, 7, DEFAULT, DEFAULT)",
        );
        run(
            s,
            "INSERT INTO a VALUES (3, DEFAULT, DEFAULT, DEFAULT, DEFAULT)",
        );
        // MySQL computes 4 and 8 from the default of `v`, not from the 10 of the row.
        run(s, "INSERT INTO a (id, v) VALUES (4, 10)");
        run(s, "INSERT INTO a (id, v) SELECT 5, 20");
        assert_eq!(
            rows(s, "SELECT v, d, e, seen FROM a ORDER BY id"),
            "3,4,8,3,4,8;7,8,16,7,8,16;3,4,8,3,4,8;10,11,22,10,11,22;20,21,42,20,21,42"
        );
        let null = (1048, "Column 'e' cannot be null".to_owned());
        assert_eq!(error(s, "INSERT INTO a (id, v) VALUES (6, NULL)"), null);
        run(s, "DROP TRIGGER ta");
        run(
            s,
            "CREATE TRIGGER ta BEFORE INSERT ON a FOR EACH ROW SET NEW.v = 100, \
             NEW.e = IFNULL(NEW.e, 5)",
        );
        run(s, "INSERT INTO a (id) VALUES (7)");
        run(s, "INSERT INTO a (id, d) VALUES (8, NULL)");
        assert_eq!(
            rows(s, "SELECT v, d, e FROM a WHERE id > 6 ORDER BY id"),
            "100,4,8;100,NULL,5"
        );
    });
}

#[test]
fn the_function_gives_the_literal_default() {
    on_each_backend("def_function", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY, v INT DEFAULT 3, d INT DEFAULT (v + 1), \
             n INT NOT NULL, g INT AS (id), t DATETIME DEFAULT CURRENT_TIMESTAMP)",
        );
        run(
            s,
            "INSERT INTO a SET id = 1, v = DEFAULT(v) + 1, n = DEFAULT(a.v)",
        );
        run(s, "INSERT INTO a (id, n, v) VALUES (2, DEFAULT(v), 9)");
        run(s, "UPDATE a SET n = DEFAULT(v) + 4 WHERE id = 2");
        assert_eq!(
            rows(s, "SELECT id, v, d, n, DEFAULT(t) FROM a ORDER BY id"),
            "1,4,5,3,NULL;2,9,10,7,NULL"
        );
        assert_eq!(rows(s, "SELECT id FROM a WHERE v = DEFAULT(v) + 1"), "1");
        let expression = (
            3773,
            "DEFAULT function cannot be used with default value expressions".to_owned(),
        );
        for sql in [
            "SELECT DEFAULT(d) FROM a",
            "INSERT INTO a SET id = 3, n = DEFAULT(d)",
            "UPDATE a SET n = DEFAULT(d)",
            "CREATE TABLE x (a INT DEFAULT (4), b INT DEFAULT (DEFAULT(a)))",
        ] {
            assert_eq!(error(s, sql), expression, "{sql}");
        }
        for (column, sql) in [
            ("n", "SELECT DEFAULT(n) FROM a"),
            ("g", "SELECT DEFAULT(g) FROM a"),
            ("n", "INSERT INTO a SET id = 3, n = DEFAULT(n)"),
            (
                "a",
                "CREATE TABLE x (a INT NOT NULL, b INT DEFAULT (DEFAULT(a)))",
            ),
        ] {
            let message = format!("Field '{column}' doesn't have a default value");
            assert_eq!(error(s, sql), (1364, message), "{sql}");
        }
        run(
            s,
            "CREATE TABLE x (a INT, b INT DEFAULT (DEFAULT(a)), c INT DEFAULT 5, \
             d INT DEFAULT (DEFAULT(c)))",
        );
        run(s, "ALTER TABLE x ALTER c SET DEFAULT 6");
        run(s, "INSERT INTO x (a, c) VALUES (3, 1)");
        assert_eq!(rows(s, "SELECT * FROM x"), "3,NULL,1,6");
    });
}

#[test]
fn what_an_expression_may_read() {
    on_each_backend("def_rules", |s| {
        for (sql, expected) in [
            ("(a INT DEFAULT (b), b INT DEFAULT (3))", later("a")),
            ("(a INT DEFAULT (b), b INT AS (3))", later("a")),
            ("(a INT DEFAULT (a))", later("a")),
            (
                "(a INT DEFAULT (zz))",
                (
                    1054,
                    "Unknown column 'zz' in 'default value expression'".to_owned(),
                ),
            ),
            (
                "(a INT DEFAULT (id), id INT AUTO_INCREMENT PRIMARY KEY)",
                (
                    3768,
                    "Default value expression of column 'a' cannot refer to an auto-increment \
                     column."
                        .to_owned(),
                ),
            ),
            (
                "(a INT DEFAULT ((1, 2)))",
                (
                    3771,
                    "Default value expression of column 'a' cannot refer to a row value."
                        .to_owned(),
                ),
            ),
            (
                "(a INT, b INT DEFAULT (a + @x))",
                (
                    3772,
                    "Default value expression of column 'b' cannot refer user or system variables."
                        .to_owned(),
                ),
            ),
            (
                "(a INT, b INT DEFAULT (a + SLEEP(1)))",
                (
                    3770,
                    "Default value expression of column 'b' contains a disallowed function: sleep."
                        .to_owned(),
                ),
            ),
            (
                "(a INT, b INT DEFAULT ((SELECT a)))",
                (
                    3769,
                    "Default value expression of column 'b' contains a disallowed function."
                        .to_owned(),
                ),
            ),
        ] {
            assert_eq!(
                error(s, &format!("CREATE TABLE x {sql}")),
                expected,
                "{sql}"
            );
        }
        run(
            s,
            "CREATE TABLE x (a INT DEFAULT (b), b INT DEFAULT 3, c INT DEFAULT (x.b + zz.a), \
             d DATETIME DEFAULT (t), t DATETIME DEFAULT CURRENT_TIMESTAMP)",
        );
        run(s, "RENAME TABLE x TO y");
        run(s, "CREATE TABLE z LIKE y");
        run(s, "INSERT INTO z (b) VALUES (4)");
        assert_eq!(rows(s, "SELECT a, b, c FROM z"), "4,4,8");
        assert_eq!(
            rows(
                s,
                "SELECT EXTRA FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_NAME = 'z' AND COLUMN_NAME = 'c'"
            ),
            "DEFAULT_GENERATED"
        );
    });
}

#[test]
fn a_table_may_be_renamed_when_its_expressions_name_it() {
    on_each_backend("def_rename_table", |s| {
        run(
            s,
            "CREATE TABLE q (a INT, b INT DEFAULT (q.a + 1), c INT AS (q.a + q.b), \
             `select` INT DEFAULT (q.b), d INT DEFAULT (q.`select` + 1), CHECK (q.a > 0), \
             INDEX ((q.a + 2)))",
        );
        run(s, "RENAME TABLE q TO r");
        run(s, "INSERT INTO r (a) VALUES (4)");
        assert_eq!(rows(s, "SELECT * FROM r"), "4,5,9,5,6");
        assert_eq!(error(s, "INSERT INTO r (a) VALUES (0)").0, 3819);
    });
}

#[test]
fn alter_changes_defaults_and_keeps_the_columns_they_read() {
    on_each_backend("def_alter", |s| {
        run(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY, v INT DEFAULT 3, d INT DEFAULT (v + 1), w INT)",
        );
        let used = |column: &str| {
            let message = format!(
                "Column '{column}' of table 't' has a default value expression dependency and \
                 cannot be dropped or renamed."
            );
            (3766, message)
        };
        for sql in [
            "DROP v",
            "DROP w, DROP v",
            "RENAME COLUMN v TO v2",
            "CHANGE v v2 INT",
            "RENAME COLUMN d TO d2, DROP v",
        ] {
            assert_eq!(
                error(s, &format!("ALTER TABLE t {sql}")),
                used("v"),
                "{sql}"
            );
        }
        run(s, "ALTER TABLE t MODIFY v BIGINT DEFAULT 4");
        run(s, "INSERT INTO t (id) VALUES (1)");
        run(s, "ALTER TABLE t ALTER w SET DEFAULT (d + v)");
        run(s, "INSERT INTO t (id, v) VALUES (2, 7)");
        assert_eq!(
            rows(s, "SELECT * FROM t ORDER BY id"),
            "1,4,5,NULL;2,7,8,15"
        );
        assert_eq!(
            error(s, "ALTER TABLE t ALTER v SET DEFAULT (w)"),
            later("v")
        );
        assert_eq!(
            error(s, "ALTER TABLE t MODIFY d INT DEFAULT (v + 1) AFTER w"),
            later("w")
        );
        run(
            s,
            "ALTER TABLE t ALTER d DROP DEFAULT, RENAME COLUMN v TO v2, DROP w",
        );
        // Not even `NULL` is left.
        assert_eq!(
            error(s, "INSERT INTO t (id) VALUES (3)"),
            (1364, "Field 'd' doesn't have a default value".to_owned())
        );
        run(s, "ALTER TABLE t MODIFY d INT");
        run(s, "INSERT INTO t (id) VALUES (3)");
        assert_eq!(rows(s, "SELECT * FROM t WHERE id = 3"), "3,4,NULL");
    });
}

#[test]
fn an_added_column_is_computed_for_the_rows() {
    on_each_backend("def_add", |s| {
        run(s, "CREATE TABLE m (id INT PRIMARY KEY, x INT)");
        let unsafe_function = "Statement is unsafe because it uses a system function that may \
                               return a different value on the replica.";
        assert_eq!(
            error(s, "ALTER TABLE m ADD u CHAR(36) DEFAULT (UUID())"),
            (1674, unsafe_function.to_owned())
        );
        run(s, "INSERT INTO m VALUES (1, 10), (2, 20)");
        assert_eq!(affected(s, "ALTER TABLE m ADD a INT DEFAULT (x + 1)"), 2);
        assert_eq!(
            affected(
                s,
                "ALTER TABLE m ADD b INT DEFAULT (a + 1), ADD c INT AS (b * 2) STORED, \
                 ADD d INT DEFAULT (c)"
            ),
            2
        );
        assert_eq!(
            rows(s, "SELECT * FROM m ORDER BY id"),
            "1,10,11,12,24,24;2,20,21,22,44,44"
        );
        // One that reads a column which the same statement adds later.
        run(
            s,
            "ALTER TABLE m ADD p INT DEFAULT (q) AFTER id, ADD r INT AS (p + q), \
             ADD q INT DEFAULT 7, ADD t DATETIME DEFAULT ('2020-01-01') FIRST",
        );
        assert_eq!(
            rows(s, "SELECT * FROM m WHERE id = 2"),
            "2020-01-01 00:00:00,2,7,20,21,22,44,44,14,7"
        );
        assert_eq!(
            rows(
                s,
                "SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY ORDINAL_POSITION) \
                 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'm'"
            ),
            "t,id,p,x,a,b,c,d,r,q"
        );
        for (sql, expected) in [
            (
                "ADD y INT DEFAULT (nope)",
                (
                    1054,
                    "Unknown column 'nope' in 'default value expression'".to_owned(),
                ),
            ),
            ("ADD y INT DEFAULT (y)", later("y")),
            ("ADD y INT DEFAULT (z), ADD z INT DEFAULT (4)", later("y")),
            ("ADD y INT DEFAULT (a) FIRST", later("y")),
            (
                "ADD y INT NOT NULL DEFAULT (NULLIF(x, 20))",
                (1048, "Column 'y' cannot be null".to_owned()),
            ),
            (
                "ADD y VARCHAR(3) DEFAULT (REPEAT('a', x))",
                (1406, "Data too long for column 'y' at row 1".to_owned()),
            ),
            (
                "ADD y INT UNIQUE DEFAULT (x DIV 100)",
                (1062, "Duplicate entry '0' for key 'm.y'".to_owned()),
            ),
            (
                "ADD y INT DEFAULT (x - 15) CHECK (y > 0)",
                (3819, "Check constraint 'm_chk_1' is violated.".to_owned()),
            ),
            (
                "ADD y INT DEFAULT (x), ALGORITHM = INPLACE",
                (
                    1845,
                    "ALGORITHM=INPLACE is not supported for this operation. Try ALGORITHM=COPY."
                        .to_owned(),
                ),
            ),
            (
                "ADD y INT DEFAULT (x), LOCK = NONE",
                (
                    1845,
                    "LOCK=NONE is not supported for this operation. Try LOCK=SHARED.".to_owned(),
                ),
            ),
        ] {
            assert_eq!(error(s, &format!("ALTER TABLE m {sql}")), expected, "{sql}");
        }
        assert_eq!(
            rows(
                s,
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'm'"
            ),
            "10"
        );
        run(s, "CREATE TABLE par (id INT PRIMARY KEY)");
        run(s, "INSERT INTO par VALUES (10)");
        assert_eq!(
            error(
                s,
                "ALTER TABLE m ADD f INT DEFAULT (x), ADD FOREIGN KEY (f) REFERENCES par (id)"
            )
            .0,
            1452
        );
        run(
            s,
            "ALTER TABLE m ADD f INT DEFAULT (x DIV x * 10), \
             ADD FOREIGN KEY (f) REFERENCES par (id)",
        );
        assert_eq!(rows(s, "SELECT f FROM m"), "10;10");
    });
}

#[test]
fn create_table_as_select_keeps_defaults_whose_columns_come_along() {
    on_each_backend("def_ctas", |s| {
        run(
            s,
            "CREATE TABLE a (v INT DEFAULT 3, d INT DEFAULT (v + 1), l INT)",
        );
        run(s, "INSERT INTO a (l) VALUES (1)");
        assert_eq!(
            error(s, "CREATE TABLE n AS SELECT d, l FROM a"),
            (
                1054,
                "Unknown column 'v' in 'default value expression'".to_owned()
            )
        );
        run(s, "CREATE TABLE n AS SELECT d, v FROM a");
        run(s, "INSERT INTO n (v) VALUES (10)");
        assert_eq!(rows(s, "SELECT * FROM n ORDER BY v"), "4,3;11,10");
        run(
            s,
            "CREATE TABLE o (v INT, x INT DEFAULT (v + l)) AS SELECT l FROM a",
        );
        run(s, "INSERT INTO o (v) VALUES (5)");
        assert_eq!(rows(s, "SELECT v, x, l FROM o"), "NULL,NULL,1;5,NULL,NULL");
    });
}

#[test]
fn a_temporary_table_computes_them_too() {
    on_each_backend("def_temp", |s| {
        run(
            s,
            "CREATE TEMPORARY TABLE a (v INT DEFAULT 3, d INT DEFAULT (v + 1))",
        );
        run(s, "INSERT INTO a (v) VALUES (4)");
        assert_eq!(affected(s, "ALTER TABLE a ADD e INT DEFAULT (d * 2)"), 1);
        run(s, "INSERT INTO a () VALUES ()");
        assert_eq!(rows(s, "SELECT * FROM a ORDER BY v"), "3,4,8;4,5,10");
    });
}

#[test]
fn load_data_fills_the_columns_that_the_file_does_not_give() {
    let dir = TempDir::new("def_load");
    fs::write(
        dir.0.join("t.csv"),
        "1,2024-05-05 10:00:00\n2,2024-05-05 11:00:00\n",
    )
    .unwrap();
    let server = rustsql::server::ServerConfig::new(0, "app", "pass", "app_db")
        .with_secure_file_priv(&dir.0);
    let config =
        rustsql::runtime_config::RuntimeConfig::from_server_config(&server, None, None).unwrap();
    let mut s = Session::with_owned_catalog(SessionConfig::default(), Catalog::new())
        .with_runtime_config(config);
    run(
        &mut s,
        "CREATE TABLE t (a INT, e INT DEFAULT (a + 100), b DATETIME DEFAULT (NOW()), \
         g INT DEFAULT (7), m INT AS (a * 2))",
    );
    let load = |s: &mut Session, rest: &str| {
        run(s, "TRUNCATE t");
        run(
            s,
            &format!("LOAD DATA INFILE 't.csv' INTO TABLE t FIELDS TERMINATED BY ',' {rest}"),
        );
        rows(s, "SELECT a, e, b IS NULL, g FROM t ORDER BY a")
    };
    assert_eq!(load(&mut s, "(a, b)"), "1,101,0,7;2,102,0,7");
    assert_eq!(load(&mut s, "(a, @x)"), "1,101,0,7;2,102,0,7");
    // `SET` sees NULL in `e`, which is computed afterwards.
    assert_eq!(
        load(&mut s, "(a, @x) SET g = e + 1"),
        "1,101,0,NULL;2,102,0,NULL"
    );
    assert_eq!(
        load(&mut s, "(a, @x) SET g = DEFAULT"),
        "1,101,0,7;2,102,0,7"
    );
    assert_eq!(
        load(&mut s, "(a, @x) SET e = DEFAULT"),
        "1,101,0,7;2,102,0,7"
    );
    assert_eq!(load(&mut s, "(@x, @y)"), "NULL,NULL,0,7;NULL,NULL,0,7");
    assert_eq!(load(&mut s, "(@x, @y) SET a = 5"), "5,105,0,7;5,105,0,7");
    run(
        &mut s,
        "CREATE TRIGGER tt BEFORE INSERT ON t FOR EACH ROW SET NEW.g = NEW.e",
    );
    assert_eq!(load(&mut s, "(a, @x)"), "1,101,0,101;2,102,0,102");
    assert_eq!(
        load(&mut s, "(@x, @y) SET a = @x"),
        "1,101,0,101;2,102,0,102"
    );
}

#[test]
fn defaults_survive_a_restart() {
    let dir = TempDir::new("def_reopen");
    {
        let catalog = shared(&dir);
        let mut s = session(&catalog);
        run(
            &mut s,
            "CREATE TABLE a (v INT DEFAULT 3, d INT DEFAULT (v + 1), e VARCHAR(9) DEFAULT ('it''s'))",
        );
    }
    let catalog = shared(&dir);
    let mut s = session(&catalog);
    run(&mut s, "INSERT INTO a (v) VALUES (9)");
    assert_eq!(rows(&mut s, "SELECT * FROM a"), "9,10,it's");
}
