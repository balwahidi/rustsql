//! The index that a foreign key gets, the key that it needs in the other table, and what may happen
//! to the columns and indexes that foreign keys use. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

const PARENT: &str = "CREATE TABLE par (id INT PRIMARY KEY, k INT, u INT, a INT, b INT, UNIQUE KEY \
                      (u), KEY (k), UNIQUE KEY ab (a, b))";

fn message(code: u16, text: &str) -> (u16, String) {
    (code, text.to_owned())
}

/// The indexes of `table`, without its foreign keys.
fn indexes(s: &mut Session, table: &str) -> String {
    let keys = keys(s, table).into_iter();
    let indexes: Vec<String> = keys.filter(|k| !k.starts_with("CONSTRAINT")).collect();
    indexes.join(", ").replace('`', "")
}

#[test]
fn a_foreign_key_gets_an_index_of_its_own() {
    on_each_backend("fk_index", |s| {
        run(s, PARENT);
        for (columns, expected) in [
            ("p INT, FOREIGN KEY (p) REFERENCES par (id)", "KEY p (p)"),
            (
                "p INT, q INT, CONSTRAINT x FOREIGN KEY y (p) REFERENCES par (id), FOREIGN KEY z \
                 (q) REFERENCES par (id)",
                "KEY x (p), KEY z (q)",
            ),
            // Its own name is taken.
            (
                "id INT, p INT, KEY `p` (id), FOREIGN KEY (p) REFERENCES par (id)",
                "KEY p (id), KEY p_2 (p)",
            ),
            (
                "id INT, p INT, CONSTRAINT id FOREIGN KEY (p) REFERENCES par (id), KEY (id)",
                "KEY id (p), KEY id_2 (id)",
            ),
            // Another key starts with its columns.
            (
                "p INT, KEY kk (p), FOREIGN KEY (p) REFERENCES par (id)",
                "KEY kk (p)",
            ),
            (
                "p INT, FOREIGN KEY (p) REFERENCES par (id), UNIQUE KEY zz (p), KEY c (p)",
                "UNIQUE KEY zz (p), KEY c (p)",
            ),
            (
                "id INT, p INT, PRIMARY KEY (p, id), FOREIGN KEY (p) REFERENCES par (id)",
                "PRIMARY KEY (p,id)",
            ),
            (
                "p INT, KEY d (p) INVISIBLE, FOREIGN KEY (p) REFERENCES par (id)",
                "KEY d (p) /*!80000 INVISIBLE */",
            ),
            (
                "p INT, KEY d (p DESC), FOREIGN KEY (p) REFERENCES par (id)",
                "KEY d (p DESC), KEY p (p)",
            ),
            (
                "p INT, q INT, KEY kk (p, q), FOREIGN KEY (q, p) REFERENCES par (a, b)",
                "KEY kk (p,q), KEY q (q,p)",
            ),
            // One index for two foreign keys.
            (
                "p INT, q INT, FOREIGN KEY (p) REFERENCES par (id), FOREIGN KEY (p, q) REFERENCES \
                 par (a, b)",
                "KEY p (p,q)",
            ),
        ] {
            run(s, &format!("CREATE TABLE f ({columns})"));
            assert_eq!(indexes(s, "f"), expected, "{columns}");
            run(s, "DROP TABLE f");
        }
        let sql = "CREATE TABLE f (p INT, id INT, FOREIGN KEY (p) REFERENCES par (id), KEY p (id))";
        assert_eq!(error(s, sql), message(1061, "Duplicate key name 'p'"));
    });
}

#[test]
fn a_new_key_replaces_the_index_of_a_foreign_key() {
    on_each_backend("fk_index_replaced", |s| {
        run(s, PARENT);
        let create = "CREATE TABLE f (p INT, q INT, FOREIGN KEY (p) REFERENCES par (id))";
        for (change, expected) in [
            ("ALTER TABLE f ADD KEY mine (p, q)", "KEY mine (p,q)"),
            ("ALTER TABLE f ADD KEY p (p)", "KEY p (p)"),
            ("CREATE INDEX nn ON f (p)", "KEY nn (p)"),
            ("ALTER TABLE f ADD PRIMARY KEY (p)", "PRIMARY KEY (p)"),
            ("CREATE INDEX nn ON f (q, p)", "KEY p (p), KEY nn (q,p)"),
            ("ALTER TABLE f DROP KEY p, ADD KEY x (p)", "KEY x (p)"),
        ] {
            run(s, create);
            run(s, change);
            assert_eq!(indexes(s, "f"), expected, "{change}");
            run(s, "DROP TABLE f");
        }
        // Also without the foreign key, but not when it was given a name.
        run(s, create);
        run(s, "CREATE TABLE l LIKE f");
        assert_eq!(keys(s, "l"), ["KEY `p` (`p`)"]);
        run(s, "ALTER TABLE l ADD KEY other (p)");
        assert_eq!(indexes(s, "l"), "KEY other (p)");
        run(s, "ALTER TABLE f DROP FOREIGN KEY f_ibfk_1");
        assert_eq!(keys(s, "f"), ["KEY `p` (`p`)"]);
        run(s, "ALTER TABLE f RENAME INDEX p TO named");
        run(s, "ALTER TABLE f ADD KEY other (p)");
        assert_eq!(indexes(s, "f"), "KEY named (p), KEY other (p)");
        run(
            s,
            "ALTER TABLE f ADD CONSTRAINT back FOREIGN KEY (p) REFERENCES par (u)",
        );
        assert_eq!(indexes(s, "f"), "KEY named (p), KEY other (p)");
    });
}

#[test]
fn an_index_that_a_foreign_key_needs_stays() {
    on_each_backend("fk_index_needed", |s| {
        run(s, PARENT);
        run(
            s,
            "CREATE TABLE f (p INT, q INT, FOREIGN KEY (p) REFERENCES par (u))",
        );
        let needed = |name: &str| {
            let text = format!("Cannot drop index '{name}': needed in a foreign key constraint");
            (1553, text)
        };
        assert_eq!(error(s, "DROP INDEX p ON f"), needed("p"));
        run(s, "SET foreign_key_checks = 0");
        assert_eq!(error(s, "ALTER TABLE f DROP KEY p"), needed("p"));
        assert_eq!(error(s, "ALTER TABLE par DROP KEY u"), needed("u"));
        let sql = "ALTER TABLE par DROP KEY u, ADD KEY (u)";
        assert_eq!(error(s, sql), needed("u"));
        run(s, "SET foreign_key_checks = 1");
        run(s, "ALTER TABLE par DROP KEY u, ADD UNIQUE KEY v (u)");
        run(s, "ALTER TABLE f ADD PRIMARY KEY (p, q)");
        let sql = "ALTER TABLE f DROP PRIMARY KEY";
        assert_eq!(error(s, sql), needed("PRIMARY"));
        run(
            s,
            "ALTER TABLE f DROP PRIMARY KEY, DROP FOREIGN KEY f_ibfk_1",
        );
        run(s, "ALTER TABLE par DROP KEY v");
        assert_eq!(indexes(s, "f"), "");
    });
}

#[test]
fn a_foreign_key_needs_a_unique_parent_key() {
    on_each_backend("fk_parent_key", |s| {
        run(s, PARENT);
        run(s, "CREATE TABLE pre (a VARCHAR(9), PRIMARY KEY (a(3)))");
        let no_key = |key: &str, parent: &str| {
            let text = format!(
                "Failed to add the foreign key constraint. Missing unique key for constraint \
                 '{key}' in the referenced table '{parent}'"
            );
            (6125, text)
        };
        for (columns, referenced) in [
            ("p", "par (k)"),
            ("p", "par (a)"),
            ("p", "par (b)"),
            ("p, q", "par (b, a)"),
            ("p, q", "par (id, a)"),
        ] {
            let sql = format!(
                "CREATE TABLE f (p INT, q INT, FOREIGN KEY ({columns}) REFERENCES {referenced})"
            );
            assert_eq!(error(s, &sql), no_key("f_ibfk_1", "par"), "{sql}");
        }
        let sql = "CREATE TABLE f (a VARCHAR(9), FOREIGN KEY (a) REFERENCES pre (a))";
        assert_eq!(error(s, sql), no_key("f_ibfk_1", "pre"));
        let sql = "CREATE TABLE f (id INT, p INT, FOREIGN KEY (p) REFERENCES f (id))";
        assert_eq!(error(s, sql), no_key("f_ibfk_1", "f"));

        // The table can come later, and has to have the key then.
        run(s, "SET foreign_key_checks = 0");
        run(
            s,
            "CREATE TABLE f (p INT, CONSTRAINT ff FOREIGN KEY (p) REFERENCES late (x))",
        );
        let sql = "CREATE TABLE late (x INT, KEY (x))";
        assert_eq!(error(s, sql), no_key("ff", "late"));
        let sql = "CREATE TABLE late (y INT PRIMARY KEY)";
        let missing = "Failed to add the foreign key constraint. Missing column 'x' for \
                       constraint 'ff' in the referenced table 'late'";
        assert_eq!(error(s, sql), message(3734, missing));
        let sql = "CREATE TABLE late (x BIGINT PRIMARY KEY)";
        let types = "Referencing column 'p' and referenced column 'x' in foreign key constraint \
                     'ff' are incompatible.";
        assert_eq!(error(s, sql), message(3780, types));
        run(s, "CREATE TABLE other (x INT)");
        for sql in [
            "RENAME TABLE other TO late",
            "ALTER TABLE other RENAME late",
        ] {
            assert_eq!(error(s, sql), no_key("ff", "late"));
        }
        run(s, "CREATE TABLE late (x INT PRIMARY KEY)");
        run(s, "SET foreign_key_checks = 1");

        // A variable allows any key.
        run(s, "SET restrict_fk_on_non_standard_key = 0");
        assert_eq!(
            warnings(s),
            "Warning,4166,'restrict_fk_on_non_standard_key' is deprecated and will be removed in \
             a future release. Foreign key referring to non-unique or partial keys is unsafe and \
             may break replication."
        );
        run(
            s,
            "CREATE TABLE g (p INT, FOREIGN KEY (p) REFERENCES par (k))",
        );
        assert_eq!(
            warnings(s),
            "Warning,6124,Foreign key 'g_ibfk_1' refers to non-unique key or partial key. This is \
             deprecated and will be removed in a future release."
        );
        run(s, "INSERT INTO par VALUES (1, 5, 1, 1, 1), (2, 5, 2, 2, 2)");
        run(s, "INSERT INTO g VALUES (5)");
        assert_eq!(error(s, "INSERT INTO g VALUES (6)").0, 1452);
        let sql = "CREATE TABLE h (p INT, FOREIGN KEY (p) REFERENCES par (b))";
        let missing = "Failed to add the foreign key constraint. Missing index for constraint \
                       'h_ibfk_1' in the referenced table 'par'";
        assert_eq!(error(s, sql), message(1822, missing));
        run(s, "SET restrict_fk_on_non_standard_key = DEFAULT");
        assert_eq!(
            warnings(s),
            "Warning,1681,'restrict_fk_on_non_standard_key' is deprecated and will be removed in \
             a future release."
        );
    });
}

#[test]
fn the_references_of_a_column_do_nothing() {
    on_each_backend("fk_inline", |s| {
        run(s, PARENT);
        run(
            s,
            "CREATE TABLE f (p INT REFERENCES par (id), q INT NOT NULL REFERENCES nosuch, r INT \
             REFERENCES other.x (a, b) MATCH FULL ON DELETE SET DEFAULT ON UPDATE CASCADE)",
        );
        run(
            s,
            "ALTER TABLE f ADD COLUMN t INT REFERENCES par (id) ON DELETE CASCADE",
        );
        assert_eq!(keys(s, "f"), Vec::<String>::new());
        run(s, "INSERT INTO f VALUES (77, 77, 77, 77)");
        run(s, "DROP TABLE par");
        // It is the last thing about a column.
        for column in [
            "p INT REFERENCES par (id) NOT NULL",
            "p INT REFERENCES par (id) REFERENCES par (id)",
            "p INT REFERENCES par (id) ON DELETE CASCADE ON DELETE CASCADE",
        ] {
            let sql = format!("CREATE TABLE g ({column})");
            assert_eq!(error(s, &sql).0, 1064, "{sql}");
        }
        // Only a new column can have them.
        for change in ["MODIFY p", "CHANGE p pp"] {
            let sql = format!("ALTER TABLE f {change} INT REFERENCES par (id)");
            assert_eq!(error(s, &sql).0, 1064, "{sql}");
        }
    });
}

#[test]
fn definitions_of_foreign_keys_have_the_errors_of_mysql() {
    on_each_backend("fk_errors", |s| {
        run(s, PARENT);
        let count = |name: &str| {
            let text = format!(
                "Incorrect foreign key definition for '{name}': Key reference and table reference \
                 don't match"
            );
            (1239, text)
        };
        let unnamed = count("foreign key without name");
        let sql = "CREATE TABLE f (p INT, FOREIGN KEY ix (p) REFERENCES par)";
        assert_eq!(error(s, sql), unnamed);
        let sql = "CREATE TABLE f (p INT, CONSTRAINT c FOREIGN KEY (p) REFERENCES par (a, b))";
        assert_eq!(error(s, sql), count("c"));
        run(s, "CREATE TABLE f (p INT, q INT AS (p) VIRTUAL, t TEXT)");
        let sql = "ALTER TABLE f ADD FOREIGN KEY (p) REFERENCES par";
        assert_eq!(error(s, sql), unnamed);
        let sql = "ALTER TABLE f ADD FOREIGN KEY (zz) REFERENCES par (id)";
        let unknown = "Key column 'zz' doesn't exist in table";
        assert_eq!(error(s, sql), message(1072, unknown));
        let sql = "ALTER TABLE f ADD FOREIGN KEY (q) REFERENCES par (id)";
        let virtual_column = "Foreign key 'f_ibfk_1' uses virtual column 'q' which is not \
                              supported.";
        assert_eq!(error(s, sql), message(3733, virtual_column));
        let sql = "ALTER TABLE f ADD FOREIGN KEY (t) REFERENCES par (id)";
        assert_eq!(error(s, sql).0, 1170);
        let sql = "ALTER TABLE f ADD FOREIGN KEY (p) REFERENCES par (id) ON DELETE CASCADE ON \
                   DELETE CASCADE";
        assert_eq!(error(s, sql).0, 1064);

        // `SET DEFAULT` is kept, and refuses as `NO ACTION` does.
        run(
            s,
            "ALTER TABLE f ADD FOREIGN KEY (p) REFERENCES par (id) ON DELETE SET DEFAULT ON \
             UPDATE SET DEFAULT",
        );
        assert_eq!(
            keys(s, "f")[1],
            "CONSTRAINT `f_ibfk_1` FOREIGN KEY (`p`) REFERENCES `par` (`id`) ON DELETE SET \
             DEFAULT ON UPDATE SET DEFAULT"
        );
        assert_eq!(
            rows(
                s,
                "SELECT UPDATE_RULE, DELETE_RULE FROM \
                 INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS"
            ),
            "SET DEFAULT,SET DEFAULT"
        );
        run(s, "INSERT INTO par (id) VALUES (1)");
        run(s, "INSERT INTO f (p) VALUES (1)");
        assert_eq!(error(s, "DELETE FROM par").0, 1451);
        assert_eq!(error(s, "UPDATE par SET id = 2").0, 1451);
        run(s, "DELETE FROM f");
        run(s, "DELETE FROM par");
    });
}

#[test]
fn the_types_of_a_foreign_key_can_differ_in_length() {
    on_each_backend("fk_types", |s| {
        run(
            s,
            "CREATE TABLE p (b BINARY(2) UNIQUE, d DECIMAL(5,2) UNIQUE, e ENUM('a','b','c') \
             UNIQUE, st SET('a','b') UNIQUE, i INT UNIQUE, dt DATE UNIQUE, la VARCHAR(9) CHARACTER \
             SET latin1 UNIQUE)",
        );
        run(
            s,
            "INSERT INTO p VALUES ('ab', 1.5, 'b', 'a,b', 1, NULL, NULL)",
        );
        for (column, parent, good, bad) in [
            ("VARBINARY(4)", "b", "'ab'", "'a'"),
            // The zeros are a part of the value.
            ("BINARY(2)", "b", "'ab'", "'ac'"),
            ("DECIMAL(6,2)", "d", "1.5", "1234.5"),
            ("ENUM('a','b','c')", "e", "'b'", "'a'"),
            // The number of the member counts, and not its name.
            ("ENUM('x','y')", "e", "'y'", "'x'"),
            ("SET('a','b')", "st", "'a,b'", "'a'"),
            ("SET('q','r')", "st", "'q,r'", "'r'"),
        ] {
            run(
                s,
                &format!(
                    "CREATE TABLE c (x {column}, FOREIGN KEY (x) REFERENCES p ({parent}) ON UPDATE \
                     CASCADE)"
                ),
            );
            run(s, &format!("INSERT INTO c VALUES ({good})"));
            let insert = format!("INSERT INTO c VALUES ({bad})");
            assert_eq!(error(s, &insert).0, 1452, "{column}: {bad}");
            assert_eq!(error(s, "DELETE FROM p").0, 1451, "{column}");
            run(s, "DROP TABLE c");
        }
        run(
            s,
            "CREATE TABLE c (x BINARY(4), FOREIGN KEY (x) REFERENCES p (b))",
        );
        assert_eq!(error(s, "INSERT INTO c VALUES ('ab')").0, 1452);
        run(s, "DROP TABLE c");

        // An update of the parent moves the number.
        run(
            s,
            "CREATE TABLE c (x ENUM('x','y','z'), FOREIGN KEY (x) REFERENCES p (e) ON UPDATE \
             CASCADE)",
        );
        run(s, "INSERT INTO c VALUES ('y')");
        run(s, "UPDATE p SET e = 'c'");
        assert_eq!(rows(s, "SELECT x, x + 0 FROM c"), "z,3");
        run(s, "DROP TABLE c");

        for (column, parent) in [
            ("CHAR(2)", "b"),
            ("BIGINT", "i"),
            ("INT UNSIGNED", "i"),
            ("INT", "dt"),
            ("VARCHAR(9)", "la"),
        ] {
            let sql =
                format!("CREATE TABLE c (x {column}, FOREIGN KEY (x) REFERENCES p ({parent}))");
            let text = format!(
                "Referencing column 'x' and referenced column '{parent}' in foreign key constraint \
                 'c_ibfk_1' are incompatible."
            );
            assert_eq!(error(s, &sql), (3780, text), "{column}");
        }
    });
}

#[test]
fn columns_of_foreign_keys_keep_their_values() {
    on_each_backend("fk_columns", |s| {
        let db = rows(s, "SELECT DATABASE()");
        run(
            s,
            "CREATE TABLE p (a VARCHAR(10) PRIMARY KEY, e INT UNIQUE)",
        );
        run(
            s,
            "CREATE TABLE c (x VARCHAR(10), e INT, CONSTRAINT fc FOREIGN KEY (x) REFERENCES p \
             (a), CONSTRAINT fe FOREIGN KEY (e) REFERENCES p (e))",
        );
        let of_child = message(
            1832,
            "Cannot change column 'x': used in a foreign key constraint 'fc'",
        );
        let of_parent = message(
            1833,
            &format!(
                "Cannot change column 'a': used in a foreign key constraint 'fc' of table '{db}.c'"
            ),
        );
        let types = message(
            3780,
            "Referencing column 'e' and referenced column 'e' in foreign key constraint 'fe' are \
             incompatible.",
        );
        for (sql, expected) in [
            ("ALTER TABLE p MODIFY a VARCHAR(5)", &of_parent),
            ("ALTER TABLE p MODIFY a CHAR(10)", &of_parent),
            ("ALTER TABLE c MODIFY x VARCHAR(3)", &of_child),
            ("ALTER TABLE c MODIFY x VARCHAR(300)", &of_child),
            ("ALTER TABLE p MODIFY e BIGINT", &types),
            ("ALTER TABLE c MODIFY e BIGINT", &types),
        ] {
            assert_eq!(&error(s, sql), expected, "{sql}");
        }
        assert_eq!(error(s, "ALTER TABLE c MODIFY x TEXT").0, 1170);
        // MySQL does not have to copy the table for these.
        run(s, "ALTER TABLE p MODIFY a VARCHAR(20)");
        run(s, "ALTER TABLE c MODIFY x VARCHAR(30) NOT NULL");
        run(s, "ALTER TABLE p CHANGE a renamed VARCHAR(20)");
        assert_eq!(
            keys(s, "c")[2],
            "CONSTRAINT `fc` FOREIGN KEY (`x`) REFERENCES `p` (`renamed`)"
        );
        let sql = "ALTER TABLE p CHANGE renamed a CHAR(10)";
        let renamed = "ALGORITHM=COPY is not supported. Reason: Columns participating in a \
                       foreign key are renamed. Try ALGORITHM=INPLACE.";
        assert_eq!(error(s, sql), message(1846, renamed));
        run(s, "SET foreign_key_checks = 0");
        run(s, "ALTER TABLE p MODIFY renamed CHAR(5)");
        assert_eq!(error(s, "ALTER TABLE p MODIFY e BIGINT"), types);
        run(s, "SET foreign_key_checks = 1");

        assert_eq!(
            error(s, "ALTER TABLE c DROP COLUMN x"),
            message(
                1828,
                "Cannot drop column 'x': needed in a foreign key constraint 'fc'"
            )
        );
        assert_eq!(
            error(s, "ALTER TABLE p DROP COLUMN e"),
            message(
                1829,
                "Cannot drop column 'e': needed in a foreign key constraint 'fe' of table 'c'"
            )
        );

        // Both ends of a foreign key at once.
        run(
            s,
            "CREATE TABLE s (a INT PRIMARY KEY, b INT, CONSTRAINT fs FOREIGN KEY (b) REFERENCES s \
             (a))",
        );
        run(s, "INSERT INTO s VALUES (1, NULL), (2, 1)");
        let both = "ALTER TABLE s MODIFY a BIGINT, MODIFY b BIGINT";
        let text = format!(
            "Cannot change column 'a': used in a foreign key constraint 'fs' of table '{db}.s'"
        );
        assert_eq!(error(s, both), (1833, text));
        run(s, "SET foreign_key_checks = 0");
        run(s, both);
        run(s, "SET foreign_key_checks = 1");
        assert_eq!(error(s, "INSERT INTO s VALUES (3, 9)").0, 1452);
        run(s, "INSERT INTO s VALUES (3, 2)");
    });
}

#[test]
fn the_table_that_an_expression_names_does_not_matter() {
    on_each_backend("fk_qualifiers", |s| {
        run(
            s,
            "CREATE TABLE q (id INT, p INT CHECK (q.p > 0), g INT AS (q.id + 1), CHECK \
             (nosuch.q1.id < 10), CHECK (other.id <> 3))",
        );
        run(s, "ALTER TABLE q ADD CHECK (x.y.p < 100)");
        run(s, "INSERT INTO q (id, p) VALUES (1, 1)");
        assert_eq!(error(s, "INSERT INTO q (id, p) VALUES (1, 0)").0, 3819);
        assert_eq!(error(s, "INSERT INTO q (id, p) VALUES (3, 1)").0, 3819);
        assert_eq!(error(s, "INSERT INTO q (id, p) VALUES (1, 100)").0, 3819);
        for key in keys(s, "q") {
            assert!(!key.contains('.'), "{key}");
        }
        run(s, "ALTER TABLE q RENAME r");
        assert_eq!(error(s, "INSERT INTO r (id, p) VALUES (1, 0)").0, 3819);
        let unknown = "Check constraint 'w_chk_1' refers to non-existing column 'zz'.";
        assert_eq!(
            error(s, "CREATE TABLE w (a INT, CHECK (w.zz > 0))"),
            message(3820, unknown)
        );
    });
}

#[test]
fn the_kind_of_an_index_survives_a_restart() {
    let dir = TempDir::new("fk_index_restart");
    {
        let s = &mut session(&shared(&dir));
        run(s, "CREATE TABLE par (id INT PRIMARY KEY)");
        for table in ["f", "g"] {
            run(
                s,
                &format!(
                    "CREATE TABLE {table} (p INT, q INT, FOREIGN KEY (p) REFERENCES par (id) ON \
                     DELETE SET DEFAULT)"
                ),
            );
        }
        run(s, "ALTER TABLE g RENAME INDEX p TO mine");
    }
    let s = &mut session(&shared(&dir));
    for table in ["f", "g"] {
        run(s, &format!("ALTER TABLE {table} ADD KEY more (p, q)"));
        assert!(
            keys(s, table)[1..]
                .iter()
                .any(|k| k.ends_with("ON DELETE SET DEFAULT"))
        );
    }
    assert_eq!(indexes(s, "f"), "KEY more (p,q)");
    assert_eq!(indexes(s, "g"), "KEY mine (p), KEY more (p,q)");
}
