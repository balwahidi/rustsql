//! `INVISIBLE` indexes. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

fn message(code: u16, text: &str) -> (u16, String) {
    (code, text.to_owned())
}

/// The index that a query uses, from `EXPLAIN`.
fn used(s: &mut Session, sql: &str) -> String {
    let plan = rows(s, &format!("EXPLAIN {sql}"));
    plan.split(',').nth(6).unwrap().to_owned()
}

#[test]
fn queries_do_not_use_an_invisible_index() {
    on_each_backend("invisible_index", |s| {
        run(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT, u INT, d TEXT, KEY ka (a), KEY kb \
             (b) COMMENT 'x' INVISIBLE, UNIQUE KEY uu (u) INVISIBLE, FULLTEXT KEY ft (d))",
        );
        run(
            s,
            "INSERT INTO t VALUES (1, 1, 1, 1, 'red'), (2, 2, 2, 2, 'green'), (3, 3, 3, 3, 'red')",
        );
        assert_eq!(
            keys(s, "t"),
            [
                "PRIMARY KEY (`id`)",
                "UNIQUE KEY `uu` (`u`) /*!80000 INVISIBLE */",
                "KEY `ka` (`a`)",
                "KEY `kb` (`b`) COMMENT 'x' /*!80000 INVISIBLE */",
                "FULLTEXT KEY `ft` (`d`)"
            ]
        );
        assert_eq!(
            rows(
                s,
                "SELECT INDEX_NAME, IS_VISIBLE FROM INFORMATION_SCHEMA.STATISTICS WHERE \
                 TABLE_NAME = 't' AND IS_VISIBLE = 'NO'"
            ),
            "uu,NO;kb,NO"
        );
        assert_eq!(used(s, "SELECT * FROM t WHERE a = 1"), "ka");
        assert_eq!(used(s, "SELECT * FROM t WHERE b = 1"), "NULL");
        assert_eq!(used(s, "SELECT * FROM t WHERE u = 1"), "NULL");
        assert_eq!(rows(s, "SELECT id FROM t WHERE b = 2"), "2");
        assert_eq!(rows(s, "SELECT id FROM t WHERE u = 2"), "2");
        assert_eq!(rows(s, "SELECT MIN(b), MAX(u) FROM t"), "1,3");
        // It is still kept, and unique.
        let duplicate = message(1062, "Duplicate entry '1' for key 't.uu'");
        assert_eq!(error(s, "INSERT INTO t VALUES (7, 7, 7, 1, '')"), duplicate);

        let no_key = message(1176, "Key 'kb' doesn't exist in table 't'");
        for hint in ["USE", "FORCE", "IGNORE"] {
            let sql = format!("SELECT * FROM t {hint} INDEX (kb) WHERE b = 1");
            assert_eq!(error(s, &sql), no_key, "{sql}");
        }
        run(s, "SET optimizer_switch = 'use_invisible_indexes=on'");
        assert_eq!(used(s, "SELECT * FROM t WHERE b = 1"), "kb");
        assert_eq!(
            used(s, "SELECT * FROM t FORCE INDEX (kb) WHERE b = 1"),
            "kb"
        );
        run(s, "SET optimizer_switch = 'use_invisible_indexes=off'");
        assert_eq!(used(s, "SELECT * FROM t WHERE b = 1"), "NULL");

        run(
            s,
            "ALTER TABLE t ALTER INDEX kb VISIBLE, ALTER INDEX ka INVISIBLE",
        );
        assert_eq!(used(s, "SELECT * FROM t WHERE a = 1"), "NULL");
        assert_eq!(used(s, "SELECT * FROM t WHERE b = 1"), "kb");
        run(s, "INSERT INTO t VALUES (4, 4, 4, 4, 'blue')");
        run(s, "ALTER TABLE t ALTER INDEX ka VISIBLE");
        assert_eq!(
            rows(s, "SELECT id FROM t FORCE INDEX (ka) WHERE a = 4"),
            "4"
        );

        let search = "SELECT id FROM t WHERE MATCH (d) AGAINST ('red')";
        assert_eq!(rows(s, search), "1;3");
        run(s, "ALTER TABLE t ALTER INDEX ft INVISIBLE");
        let no_fulltext = "Can't find FULLTEXT index matching the column list";
        assert_eq!(error(s, search), message(1191, no_fulltext));
        run(s, "ALTER TABLE t ALTER INDEX ft VISIBLE");
        assert_eq!(rows(s, search), "1;3");
    });
}

#[test]
fn alter_index_and_the_other_ways_to_hide_one() {
    on_each_backend("alter_index", |s| {
        run(s, "CREATE TABLE t (id INT PRIMARY KEY, a INT, KEY ka (a))");
        run(s, "INSERT INTO t VALUES (1, 1), (2, 2)");
        let no_key = |name: &str| (1176, format!("Key '{name}' doesn't exist in table 't'"));
        assert_eq!(
            error(s, "ALTER TABLE t ALTER INDEX zz INVISIBLE"),
            no_key("zz")
        );
        for others in ["DROP KEY ka", "RENAME INDEX ka TO kx"] {
            let sql = format!("ALTER TABLE t {others}, ALTER INDEX ka INVISIBLE");
            assert_eq!(error(s, &sql), no_key("ka"), "{sql}");
        }
        let sql = "ALTER TABLE t ADD KEY nn (a, id), ALTER INDEX nn INVISIBLE";
        assert_eq!(error(s, sql), no_key("nn"));
        assert_eq!(
            affected(
                s,
                "ALTER TABLE t ALTER INDEX ka VISIBLE, ALTER INDEX KA INVISIBLE"
            ),
            0
        );
        let hidden = "KEY `ka` (`a`) /*!80000 INVISIBLE */";
        assert_eq!(keys(s, "t")[1], hidden);
        run(s, "CREATE INDEX kb ON t (a, id) INVISIBLE");
        run(s, "CREATE TABLE l LIKE t");
        assert_eq!(keys(s, "l")[1..], keys(s, "t")[1..]);
        assert_eq!(keys(s, "l").len(), 3);
        // It is an attribute of the index: a new one with the name does not have it.
        run(s, "ALTER TABLE t RENAME INDEX ka TO kc");
        assert_eq!(keys(s, "t")[1], hidden.replace("ka", "kc"));
        run(s, "ALTER TABLE t DROP KEY kc");
        run(s, "ALTER TABLE t ADD KEY kc (a)");
        assert!(keys(s, "t").contains(&"KEY `kc` (`a`)".to_owned()));

        let instant = "ALGORITHM=INSTANT is not supported for this operation. Try \
                       ALGORITHM=COPY/INPLACE.";
        assert_eq!(
            error(s, "ALTER TABLE t ALTER INDEX kb VISIBLE, ALGORITHM=INSTANT"),
            message(1845, instant)
        );
        run(s, "ALTER TABLE t ALTER INDEX kb VISIBLE, ALGORITHM=INPLACE");
        assert_eq!(
            affected(s, "ALTER TABLE t ALTER INDEX kb INVISIBLE, ALGORITHM=COPY"),
            2
        );
        for sql in [
            "ALTER TABLE t ALTER INDEX PRIMARY INVISIBLE",
            "ALTER TABLE t ALTER KEY kb VISIBLE",
        ] {
            assert_eq!(error(s, sql).0, 1064, "{sql}");
        }
        run(s, "CREATE TEMPORARY TABLE tt (a INT, KEY k (a) INVISIBLE)");
        assert_eq!(keys(s, "tt"), ["KEY `k` (`a`) /*!80000 INVISIBLE */"]);
        run(s, "ALTER TABLE tt ALTER INDEX k VISIBLE");
        assert_eq!(keys(s, "tt"), ["KEY `k` (`a`)"]);
    });
}

#[test]
fn the_primary_key_is_visible() {
    on_each_backend("invisible_primary", |s| {
        let refused = message(3522, "A primary key index cannot be invisible");
        for columns in [
            "a INT, PRIMARY KEY (a) INVISIBLE",
            // The first unique key without `NULL` is as good as one.
            "a INT NOT NULL, UNIQUE KEY (a) INVISIBLE",
            "a INT NOT NULL, b INT NOT NULL, UNIQUE KEY ub (b) INVISIBLE, UNIQUE KEY ua (a)",
            "a VARCHAR(9) NOT NULL, UNIQUE KEY (a(3)) INVISIBLE",
        ] {
            let sql = format!("CREATE TABLE t ({columns})");
            assert_eq!(error(s, &sql), refused, "{sql}");
        }
        run(
            s,
            "CREATE TABLE t (a INT NOT NULL, b INT NOT NULL, c INT, UNIQUE KEY ua (a), UNIQUE KEY \
             ub (b) INVISIBLE, UNIQUE KEY uc (c) INVISIBLE)",
        );
        let hide = "ALTER TABLE t ALTER INDEX ua INVISIBLE";
        assert_eq!(error(s, hide), refused);
        assert_eq!(error(s, "ALTER TABLE t DROP KEY ua"), refused);
        run(s, "ALTER TABLE t ADD PRIMARY KEY (a)");
        run(s, hide);
        let sql = "ALTER TABLE t ALTER INDEX `PRIMARY` INVISIBLE";
        assert_eq!(error(s, sql), refused);
        assert_eq!(error(s, "ALTER TABLE t DROP PRIMARY KEY"), refused);
        run(s, "CREATE TABLE u (a INT, UNIQUE KEY ua (a) INVISIBLE)");
        assert_eq!(error(s, "ALTER TABLE u MODIFY a INT NOT NULL"), refused);
        run(
            s,
            "ALTER TABLE u MODIFY a INT NOT NULL, ALTER INDEX ua VISIBLE",
        );
    });
}
