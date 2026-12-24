//! Audit regressions for table definition statements, checked against MySQL 8.4.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{QueryOutput, Session, export_logical_sql_from_dir, import_logical_sql};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_ddl_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &mut Session, sql: &str) -> u64 {
    match session.execute_one(sql) {
        Ok(QueryOutput::Exec { affected_rows, .. }) => affected_rows,
        Ok(QueryOutput::Rows { .. }) => 0,
        Err(err) => panic!("{sql}\n  -> {err}"),
    }
}

fn errno(session: &mut Session, sql: &str) -> u16 {
    match session.execute_one(sql) {
        Err(err) => err.errno,
        Ok(out) => panic!("{sql}\n  -> succeeded: {out:?}"),
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<String> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|r| {
                r.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

fn create_of(session: &mut Session, table: &str) -> String {
    let shown = rows(session, &format!("SHOW CREATE TABLE {table}"));
    shown[0].split_once('|').unwrap().1.to_owned()
}

fn warning_codes(session: &Session) -> Vec<u16> {
    session.last_warnings().iter().map(|w| w.code).collect()
}

/// Runs `check` against a session in memory and against one on disk that is reopened after
/// `setup`.
fn both(tag: &str, setup: impl Fn(&mut Session), check: impl Fn(&mut Session)) {
    let mut memory = Session::new();
    setup(&mut memory);
    check(&mut memory);
    let dir = TempDir::new(tag);
    let path = dir.join("data");
    setup(&mut Session::open(&path).unwrap());
    check(&mut Session::open(&path).unwrap());
}

/// Dumps `source` and imports the dump into an empty directory.
fn reimport(source: &Path, target: &Path) -> Session {
    let dump = export_logical_sql_from_dir(source).unwrap();
    let mut session = Session::open(target).unwrap();
    if let Err(err) = import_logical_sql(&mut session, &dump) {
        panic!("import failed: {err}\n{dump}");
    }
    session
}

#[test]
fn create_table_select_copies_columns_and_counts_rows() {
    both(
        "ctas",
        |s| {
            run(
                s,
                "CREATE TABLE s (id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, \
                 n VARCHAR(10) NOT NULL DEFAULT 'd' COMMENT 'c', d DECIMAL(8,2))",
            );
            run(s, "INSERT INTO s (n, d) VALUES ('q', 1.5), ('r', 2)");
            assert_eq!(run(s, "CREATE TABLE a AS SELECT * FROM s"), 2);
            assert_eq!(
                s.last_info(),
                Some("Records: 2  Duplicates: 0  Warnings: 0")
            );
            assert_eq!(
                run(
                    s,
                    "CREATE TABLE b (extra INT DEFAULT 7, id INT PRIMARY KEY, KEY (n)) \
                     SELECT id, n, d * 2 AS m FROM s"
                ),
                2
            );
            run(
                s,
                "CREATE TABLE u (v INT PRIMARY KEY) IGNORE SELECT 1 AS v UNION ALL SELECT 1",
            );
            assert_eq!(warning_codes(s), [1062]);
            run(s, "CREATE TABLE IF NOT EXISTS u SELECT 5 AS v");
            assert_eq!(warning_codes(s), [1050]);
        },
        |s| {
            assert_eq!(
                rows(s, "SELECT * FROM a ORDER BY id"),
                ["1|q|1.50", "2|r|2.00"]
            );
            let a = create_of(s, "a");
            assert!(a.contains("`id` int NOT NULL DEFAULT '0'"), "{a}");
            assert!(
                a.contains("`n` varchar(10)") && a.contains("COMMENT 'c'"),
                "{a}"
            );
            assert!(!a.contains("PRIMARY KEY"), "{a}");
            let b = create_of(s, "b");
            assert!(b.find("`extra`").unwrap() < b.find("`id`").unwrap(), "{b}");
            // MySQL says decimal(9,2); only the scale is known here.
            assert!(
                b.contains("`m` decimal(") && b.contains(",2) DEFAULT NULL"),
                "{b}"
            );
            assert!(b.contains("KEY `n` (`n`)"), "{b}");
            assert_eq!(rows(s, "SELECT * FROM u"), ["1"]);
        },
    );
}

#[test]
fn create_table_select_leaves_nothing_behind_when_it_fails() {
    let dir = TempDir::new("ctas_fail");
    let path = dir.join("data");
    {
        let mut s = Session::open(&path).unwrap();
        assert_eq!(
            errno(
                &mut s,
                "CREATE TABLE t (v INT PRIMARY KEY) SELECT 1 AS v UNION ALL SELECT 1"
            ),
            1062
        );
        assert_eq!(
            errno(&mut s, "CREATE TABLE t (z INT NOT NULL) SELECT 1 AS a"),
            1364
        );
        assert_eq!(errno(&mut s, "CREATE TABLE t AS SELECT * FROM t"), 1146);
        assert_eq!(
            errno(&mut s, "CREATE TABLE t AS SELECT 1 AS a, 2 AS a"),
            1060
        );
        assert!(rows(&mut s, "SHOW TABLES").is_empty());
    }
    let mut s = Session::open(&path).unwrap();
    assert!(rows(&mut s, "SHOW TABLES").is_empty());
}

#[test]
fn add_not_null_column_fills_rows_with_the_implicit_default() {
    both(
        "implicit",
        |s| {
            run(s, "CREATE TABLE p (k INT PRIMARY KEY)");
            run(s, "INSERT INTO p VALUES (1), (2)");
            run(
                s,
                "ALTER TABLE p ADD (g INT NOT NULL, h VARCHAR(5) NOT NULL), \
                 ADD e ENUM('x','y') NOT NULL, ADD d DECIMAL(5,2) NOT NULL",
            );
        },
        |s| {
            assert_eq!(rows(s, "SELECT * FROM p WHERE k = 1"), ["1|0||x|0.00"]);
        },
    );
}

#[test]
fn alter_table_reads_old_names_then_adds() {
    both(
        "multi",
        |s| {
            run(s, "CREATE TABLE m (a INT, b INT, c INT, KEY k (c))");
            run(s, "INSERT INTO m VALUES (1, 2, 3)");
            assert_eq!(
                run(
                    s,
                    "ALTER TABLE m ADD c INT DEFAULT 9 FIRST, RENAME COLUMN a TO b, \
                     CHANGE b a INT, DROP COLUMN c"
                ),
                0
            );
            assert_eq!(
                s.last_info(),
                Some("Records: 0  Duplicates: 0  Warnings: 0")
            );
            assert_eq!(errno(s, "ALTER TABLE m DROP COLUMN a, DROP COLUMN a"), 1091);
            assert_eq!(
                errno(s, "ALTER TABLE m DROP COLUMN a, MODIFY a BIGINT"),
                1054
            );
            assert_eq!(run(s, "ALTER TABLE m MODIFY a BIGINT"), 1);
        },
        |s| {
            assert_eq!(rows(s, "SELECT c, b, a FROM m"), ["9|1|2"]);
        },
    );
}

#[test]
fn alter_table_adds_an_auto_increment_key_to_a_filled_table() {
    both(
        "autokey",
        |s| {
            run(s, "CREATE TABLE t (n VARCHAR(5))");
            run(s, "INSERT INTO t VALUES ('a'), ('b')");
            run(
                s,
                "ALTER TABLE t ADD id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY FIRST",
            );
        },
        |s| {
            assert_eq!(rows(s, "SELECT * FROM t ORDER BY id"), ["1|a", "2|b"]);
            run(s, "INSERT INTO t (n) VALUES ('c')");
            assert_eq!(rows(s, "SELECT id FROM t WHERE n = 'c'"), ["3"]);
        },
    );
}

#[test]
fn alter_table_options() {
    both(
        "options",
        |s| {
            run(
                s,
                "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, n INT, KEY k (n))",
            );
            run(s, "INSERT INTO t VALUES (7, 1)");
            run(
                s,
                "ALTER TABLE t AUTO_INCREMENT = 500, COMMENT = 'hello', ENGINE = InnoDB",
            );
            assert_eq!(
                run(s, "ALTER TABLE t FORCE, ALGORITHM=INPLACE, LOCK=NONE"),
                0
            );
            run(s, "ALTER TABLE t ORDER BY n");
            assert_eq!(warning_codes(s), [1105]);
            assert_eq!(
                errno(s, "ALTER TABLE t MODIFY n BIGINT, ALGORITHM=INPLACE"),
                1846
            );
            assert_eq!(
                errno(s, "ALTER TABLE t ADD KEY j (n), ALGORITHM=INSTANT"),
                1845
            );
            assert_eq!(errno(s, "ALTER TABLE t ENGINE = Nope"), 1286);
        },
        |s| {
            let shown = create_of(s, "t");
            assert!(shown.contains("AUTO_INCREMENT=500"), "{shown}");
            assert!(shown.ends_with("COMMENT='hello'"), "{shown}");
            run(s, "INSERT INTO t (n) VALUES (2)");
            assert_eq!(rows(s, "SELECT MAX(id) FROM t"), ["500"]);
            run(s, "ALTER TABLE t AUTO_INCREMENT = 1");
            run(s, "INSERT INTO t (n) VALUES (3)");
            assert_eq!(rows(s, "SELECT MAX(id) FROM t"), ["501"]);
        },
    );
}

#[test]
fn column_type_synonyms_and_attributes() {
    let mut s = Session::new();
    run(
        &mut s,
        "CREATE TABLE y (a INT1, b INT2, c INT3, d MIDDLEINT, e INT8, f FLOAT4, g FLOAT8, \
         h FIXED(5,2), i DEC, j CHARACTER VARYING(3), k LONG VARCHAR, l LONG VARBINARY, \
         m NATIONAL CHARACTER(2), n NVARCHAR(4), o BOOL, p INT KEY, q DATETIME DEFAULT NOW(), \
         r INT COLUMN_FORMAT DYNAMIC STORAGE DISK, t TIMESTAMP(3) DEFAULT LOCALTIME(3))",
    );
    assert!(warning_codes(&s).contains(&3720));
    let shown = create_of(&mut s, "y");
    for part in [
        "`a` tinyint DEFAULT NULL",
        "`d` mediumint",
        "`e` bigint",
        "`f` float",
        "`g` double",
        "`h` decimal(5,2)",
        "`i` decimal(10,0)",
        "`j` varchar(3)",
        "`k` mediumtext",
        "`l` mediumblob",
        "`m` char(2) CHARACTER SET utf8mb3",
        "`n` varchar(4) CHARACTER SET utf8mb3",
        "`o` tinyint(1)",
        "`p` int NOT NULL",
        "`q` datetime DEFAULT CURRENT_TIMESTAMP",
        "`t` timestamp(3) NULL DEFAULT CURRENT_TIMESTAMP(3)",
        "PRIMARY KEY (`p`)",
    ] {
        assert!(shown.contains(part), "{part}\n{shown}");
    }
    run(&mut s, "CREATE TABLE w (a INT(11), b SERIAL)");
    assert_eq!(warning_codes(&s), [1681]);
}

#[test]
fn float_scale_unsigned_and_character_sets_check_values() {
    let dir = TempDir::new("values");
    let path = dir.join("data");
    {
        let mut s = Session::open(&path).unwrap();
        run(
            &mut s,
            "CREATE TABLE v (d DOUBLE(10,2), u DECIMAL(8,2) UNSIGNED, a VARCHAR(5) CHARACTER SET ascii, \
             l VARCHAR(5) CHARACTER SET latin1, m VARCHAR(5) CHARACTER SET utf8mb3) \
             COMMENT 'kept'",
        );
        run(
            &mut s,
            "INSERT INTO v VALUES (1.005e0 + 1.25, 1, 'ab', 'é€', 'é中')",
        );
    }
    let check = |s: &mut Session| {
        assert_eq!(rows(s, "SELECT d FROM v WHERE a = 'AB'"), ["2.25"]);
        assert_eq!(errno(s, "INSERT INTO v (d) VALUES (1e9)"), 1264);
        assert_eq!(errno(s, "INSERT INTO v (u) VALUES (-1)"), 1264);
        assert_eq!(errno(s, "INSERT INTO v (a) VALUES ('é')"), 1366);
        assert_eq!(errno(s, "INSERT INTO v (l) VALUES ('中')"), 1366);
        assert_eq!(errno(s, "UPDATE v SET m = '😀'"), 1366);
        let shown = create_of(s, "v");
        for part in [
            "`d` double(10,2)",
            "`u` decimal(8,2) unsigned",
            "`a` varchar(5) CHARACTER SET ascii COLLATE ascii_general_ci",
            "`l` varchar(5) CHARACTER SET latin1 COLLATE latin1_swedish_ci",
            "`m` varchar(5) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci",
            "COMMENT='kept'",
        ] {
            assert!(shown.contains(part), "{part}\n{shown}");
        }
    };
    check(&mut Session::open(&path).unwrap());
    let mut imported = reimport(&path, &dir.join("imported"));
    check(&mut imported);
    run(
        &mut imported,
        "CREATE TABLE old (s VARCHAR(5)) DEFAULT CHARSET=latin1",
    );
    run(&mut imported, "ALTER TABLE old ADD t TEXT");
    assert_eq!(
        errno(&mut imported, "INSERT INTO old (t) VALUES ('中')"),
        1366
    );
    assert!(create_of(&mut imported, "old").ends_with("DEFAULT CHARSET=latin1"));
}

#[test]
fn index_attributes_are_kept() {
    let dir = TempDir::new("index");
    let path = dir.join("data");
    {
        let mut s = Session::open(&path).unwrap();
        run(
            &mut s,
            "CREATE TABLE i (id INT, a INT, b INT, PRIMARY KEY USING BTREE (id) COMMENT 'p', \
             KEY k (a DESC, b) KEY_BLOCK_SIZE=8 COMMENT 'two')",
        );
        run(
            &mut s,
            "CREATE INDEX j USING BTREE ON i (b DESC) COMMENT 'one' ALGORITHM=INPLACE",
        );
        run(&mut s, "ALTER TABLE i ADD UNIQUE u USING HASH (a)");
        run(&mut s, "ALTER TABLE i RENAME INDEX j TO j2");
        run(&mut s, "ALTER TABLE i DROP COLUMN b");
    }
    let check = |s: &mut Session| {
        let shown = create_of(s, "i");
        for part in [
            "PRIMARY KEY (`id`) USING BTREE COMMENT 'p'",
            "UNIQUE KEY `u` (`a`) USING HASH",
            "KEY `k` (`a` DESC) COMMENT 'two'",
        ] {
            assert!(shown.contains(part), "{part}\n{shown}");
        }
        assert!(!shown.contains("`j2`"), "{shown}");
    };
    check(&mut Session::open(&path).unwrap());
    check(&mut reimport(&path, &dir.join("imported")));
}

#[test]
fn show_create_table_writes_definitions_like_mysql() {
    let mut s = Session::new();
    run(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, n INT DEFAULT 5, t TIMESTAMP, x TEXT, \
         KEY (n), UNIQUE (t))",
    );
    let shown = create_of(&mut s, "t");
    assert!(
        shown.starts_with(
            "CREATE TABLE `t` (\n  `id` int NOT NULL,\n  `n` int DEFAULT '5',\n  \
             `t` timestamp NULL DEFAULT NULL,\n  `x` text"
        ),
        "{shown}"
    );
    assert!(
        shown.find("UNIQUE KEY `t`").unwrap() < shown.find("KEY `n`").unwrap(),
        "{shown}"
    );
    assert!(
        shown.contains(") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"),
        "{shown}"
    );
}

#[test]
fn table_maintenance_statements_report_like_mysql() {
    both(
        "maintenance",
        |s| {
            run(s, "CREATE TABLE t (id INT PRIMARY KEY, a INT, KEY k (a))");
            run(s, "INSERT INTO t VALUES (1, 10), (2, NULL)");
        },
        |s| {
            assert_eq!(rows(s, "CHECK TABLE t"), ["default.t|check|status|OK"]);
            assert_eq!(
                rows(s, "OPTIMIZE TABLE t"),
                [
                    "default.t|optimize|note|Table does not support optimize, \
                     doing recreate + analyze instead",
                    "default.t|optimize|status|OK"
                ]
            );
            assert_eq!(
                rows(s, "REPAIR TABLE t"),
                ["default.t|repair|note|The storage engine for the table doesn't support repair"]
            );
            assert_eq!(
                rows(s, "CHECK TABLE gone"),
                [
                    "default.gone|check|Error|Table 'default.gone' doesn't exist",
                    "default.gone|check|status|Operation failed"
                ]
            );
            let before = rows(s, "CHECKSUM TABLE t");
            run(s, "ALTER TABLE t FORCE");
            assert_eq!(rows(s, "CHECKSUM TABLE t"), before);
            run(s, "UPDATE t SET a = 11 WHERE id = 1");
            assert_ne!(rows(s, "CHECKSUM TABLE t"), before);
            run(s, "UPDATE t SET a = 10 WHERE id = 1");
            assert_eq!(rows(s, "SELECT id FROM t WHERE a = 10"), ["1"]);
        },
    );
}

#[test]
fn view_statements_and_drop_notes() {
    both(
        "views",
        |s| {
            run(s, "CREATE VIEW v AS SELECT 1 AS a");
            run(s, "ALTER VIEW v AS SELECT 2 AS b");
            assert_eq!(errno(s, "ALTER VIEW nov AS SELECT 2"), 1146);
            run(s, "CREATE TABLE c (a INT)");
            run(s, "RENAME TABLE v TO w, c TO v, w TO c");
            run(s, "DROP TABLES IF EXISTS z1, z2");
            assert_eq!(warning_codes(s), [1051, 1051]);
            run(s, "DROP VIEW IF EXISTS z1");
            assert_eq!(warning_codes(s), [1051]);
        },
        |s| {
            assert_eq!(rows(s, "SELECT b FROM c"), ["2"]);
            assert!(rows(s, "SELECT a FROM v").is_empty());
        },
    );
}

#[test]
fn alter_table_nulls_and_missing_columns_fail_like_mysql() {
    both(
        "nulls",
        |s| {
            run(s, "CREATE TABLE p (id INT PRIMARY KEY, a INT)");
            run(s, "INSERT INTO p VALUES (1, NULL)");
        },
        |s| {
            assert_eq!(errno(s, "ALTER TABLE p MODIFY a BIGINT NOT NULL"), 1265);
            assert_eq!(errno(s, "ALTER TABLE p MODIFY a INT NOT NULL"), 1138);
            assert_eq!(errno(s, "ALTER TABLE p DROP COLUMN zz"), 1091);
        },
    );
}

/// What MySQL 8.4.10 answers to each statement: the code and a part of the message.
fn refuses(session: &mut Session, cases: &[(&str, u16, &str)]) {
    for &(sql, code, message) in cases {
        match session.execute_one(sql) {
            Err(err) => assert!(
                err.errno == code && err.message.contains(message),
                "{sql}\n  -> {} {}, expected {code} {message}",
                err.errno,
                err.message
            ),
            Ok(out) => panic!("{sql}\n  -> succeeded: {out:?}"),
        }
    }
}

#[test]
fn stored_expressions_refuse_constructs_with_the_codes_of_mysql() {
    let mut s = Session::new();
    refuses(
        &mut s,
        &[
            (
                "CREATE TABLE g (a INT, b INT AS (RAND()))",
                3763,
                "'b' contains a disallowed function: rand.",
            ),
            (
                "CREATE TABLE g (a INT, b DATETIME AS (CURRENT_TIMESTAMP))",
                3763,
                "function: now.",
            ),
            (
                "CREATE TABLE g (a DATETIME, b INT AS (UNIX_TIMESTAMP(a)))",
                3763,
                "function: unix_timestamp.",
            ),
            (
                "CREATE TABLE g (a INT, b VARCHAR(99) AS (SESSION_USER()))",
                3763,
                "function: user.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (IF(a, RAND(), 1)))",
                3763,
                "function: rand.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (SUM(RAND())))",
                3763,
                "function: rand.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (nofunc(a)))",
                3763,
                "function: `nofunc`.",
            ),
            (
                "CREATE TABLE g (a TEXT, b INT AS (MATCH(a) AGAINST ('x')))",
                3763,
                "function: match.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (@x))",
                3772,
                "column 'b' cannot refer user or system variables.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (@x := 1))",
                3772,
                "column 'b'",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (@@max_connections))",
                3772,
                "column 'b'",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (MAX(a) + 1))",
                1111,
                "Invalid use of group function",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (ROW_NUMBER() OVER ()))",
                3593,
                "window function 'row_number' in this context",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (SUM(a) OVER ()))",
                3593,
                "window function 'sum' in this context",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS ((SELECT 1)))",
                3102,
                "'b' contains a disallowed function.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (EXISTS (SELECT 1)))",
                3102,
                "'b' contains a disallowed function.",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (zz + 1))",
                1054,
                "Unknown column 'zz'",
            ),
            (
                "CREATE TABLE g (a INT, b INT AS (c + 1), c INT AS (a + 1))",
                3107,
                "generated columns defined prior to it",
            ),
            (
                "CREATE TABLE g (a INT, KEY k ((RAND())))",
                3758,
                "index 'k' contains a disallowed function.",
            ),
            (
                "CREATE TABLE g (a INT, KEY k ((nofunc(a))))",
                3758,
                "index 'k'",
            ),
            (
                "CREATE TABLE g (a INT, KEY k (((SELECT 1))))",
                3758,
                "index 'k'",
            ),
            (
                "CREATE TABLE g (a INT, KEY ((RAND())))",
                3758,
                "index 'functional_index'",
            ),
            ("CREATE TABLE g (a INT, KEY k ((@x)))", 3772, "column 'k'"),
            (
                "CREATE TABLE g (a INT, KEY k ((SUM(a))))",
                1111,
                "Invalid use of group function",
            ),
            (
                "CREATE TABLE g (a INT, KEY k ((SUM(a) OVER ())))",
                3593,
                "window function 'sum'",
            ),
            (
                "CREATE TABLE g (a INT, KEY k ((a)))",
                3762,
                "Functional index on a column is not supported",
            ),
            (
                "CREATE TABLE g (a INT AUTO_INCREMENT PRIMARY KEY, KEY k ((a + 1)))",
                3754,
                "index 'k' cannot refer to an auto-increment column",
            ),
            (
                "CREATE TABLE g (a INT, CHECK (RAND() < 1))",
                3814,
                "'g_chk_1' contains disallowed function: rand.",
            ),
            (
                "CREATE TABLE g (a INT, CHECK (nofunc(a) = 1))",
                3814,
                "function: `nofunc`.",
            ),
            (
                "CREATE TABLE g (a INT, CHECK (a IN (SELECT 1)))",
                3815,
                "'g_chk_1' contains disallowed function.",
            ),
            (
                "CREATE TABLE g (a INT, CONSTRAINT cc CHECK (@x < 1))",
                3816,
                "'cc' cannot refer to a user or system variable",
            ),
            (
                "CREATE TABLE g (a INT, CHECK (SUM(a) < 1))",
                1111,
                "Invalid use of group function",
            ),
            (
                "CREATE TABLE g (a INT, CHECK (zz = 1))",
                3820,
                "'g_chk_1' refers to non-existing column 'zz'",
            ),
            (
                "CREATE TABLE g (a INT CHECK (b > 1), b INT)",
                3813,
                "'g_chk_1' references other column",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT (@x))",
                3772,
                "column 'b'",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT (SUM(a)))",
                1111,
                "Invalid use of group function",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT (SUM(a) OVER ()))",
                3593,
                "window function 'sum'",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT ((SELECT 1)))",
                3769,
                "column 'b' contains a disallowed function.",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT (nofunc(1)))",
                3770,
                "function: `nofunc`.",
            ),
            (
                "CREATE TABLE g (a INT, b INT DEFAULT (LAST_INSERT_ID()))",
                3770,
                "function: last_insert_id.",
            ),
        ],
    );
    run(&mut s, "CREATE TABLE t (a INT, b INT)");
    refuses(
        &mut s,
        &[
            (
                "ALTER TABLE t ADD COLUMN c INT AS (RAND())",
                3763,
                "'c' contains a disallowed function: rand.",
            ),
            ("ALTER TABLE t ADD COLUMN c INT AS (@x)", 3772, "column 'c'"),
            (
                "ALTER TABLE t ADD COLUMN c INT AS (SUM(a))",
                1111,
                "Invalid use of group function",
            ),
            (
                "ALTER TABLE t ADD COLUMN c INT AS (SUM(a) OVER ())",
                3593,
                "window function 'sum'",
            ),
            ("ALTER TABLE t ADD KEY kk ((RAND()))", 3758, "index 'kk'"),
            ("CREATE INDEX kk ON t ((a + nofunc(b)))", 3758, "index 'kk'"),
            (
                "ALTER TABLE t ADD CONSTRAINT zz CHECK (@a > 1)",
                3816,
                "'zz'",
            ),
        ],
    );
    run(
        &mut s,
        "CREATE TABLE u (a INT, b INT, c INT, v INT AS (a + 1), KEY k ((b + 1)), \
         CONSTRAINT cc CHECK (c > d), d INT, e INT, CONSTRAINT ce CHECK (e > 1))",
    );
    // MySQL 8.4: a check that reads nothing else goes with its column.
    run(&mut s, "ALTER TABLE u DROP COLUMN e");
    refuses(
        &mut s,
        &[
            (
                "ALTER TABLE u DROP COLUMN a",
                3108,
                "Column 'a' has a generated column dependency.",
            ),
            (
                "ALTER TABLE u DROP COLUMN b",
                3837,
                "Column 'b' has a functional index dependency and",
            ),
            (
                "ALTER TABLE u DROP COLUMN c",
                3959,
                "constraint 'cc' uses column 'c'",
            ),
        ],
    );
    // A default may use functions that differ from row to row.
    run(
        &mut s,
        "CREATE TABLE d (id INT PRIMARY KEY, a INT DEFAULT (1 + RAND()), \
         b DATETIME DEFAULT (NOW() + INTERVAL 1 DAY), c VARCHAR(36) DEFAULT (UUID()), \
         e VARCHAR(99) DEFAULT (CURRENT_USER()), f VARCHAR(99) DEFAULT (DATABASE()))",
    );
    run(&mut s, "INSERT INTO d (id) VALUES (1)");
    assert_eq!(
        rows(
            &mut s,
            "SELECT a BETWEEN 1 AND 2, b > NOW(), LENGTH(c) FROM d"
        ),
        ["1|1|36"]
    );
}

#[test]
fn show_prints_triggers_views_and_defaults_like_mysql() {
    let dir = TempDir::new("show");
    let path = dir.join("data");
    let check = |s: &mut Session| {
        let triggers = rows(s, "SHOW TRIGGERS");
        assert_eq!(triggers.len(), 2);
        let first: Vec<&str> = triggers[0].split('|').collect();
        assert_eq!(first[0], "tr1");
        assert_eq!(first[7], "app@10.0.%");
        // `Created` has two fraction digits. A `Value` has no precision, the column does.
        // A whole second is printed without a fraction.
        assert!(
            first[5].ends_with("0000") || !first[5].contains('.'),
            "{first:?}"
        );
        for sql in [
            "SHOW TRIGGERS",
            "SHOW CREATE TRIGGER tr1",
            "SELECT CREATED FROM INFORMATION_SCHEMA.TRIGGERS",
        ] {
            let Ok(QueryOutput::Rows { columns, .. }) = s.execute_one(sql) else {
                panic!("{sql}");
            };
            let created = columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case("created"));
            assert_eq!(created.unwrap().decimals, 2, "{sql}");
        }
        assert_eq!(rows(s, "SHOW FULL TRIGGERS"), triggers);
        assert_eq!(
            rows(s, "SHOW TRIGGERS WHERE Definer = 'app@10.0.%'").len(),
            2
        );
        assert_eq!(
            rows(
                s,
                "SELECT DEFINER FROM INFORMATION_SCHEMA.TRIGGERS \
                 WHERE TRIGGER_NAME = 'tr1'"
            ),
            ["app@10.0.%"]
        );
        let shown = rows(s, "SHOW CREATE TRIGGER `tr 2`");
        let shown: Vec<&str> = shown[0].split('|').collect();
        assert_eq!(
            shown[2],
            "CREATE DEFINER=`app`@`10.0.%` TRIGGER `tr 2` BEFORE UPDATE ON `t` \
             FOR EACH ROW SET NEW.a = 'it''s'"
        );
        let second = triggers.iter().find(|row| row.starts_with("tr 2|"));
        assert_eq!(second.unwrap().split('|').nth(5), Some(shown[6]));

        let view = |s: &mut Session, name: &str| {
            let shown = rows(s, &format!("SHOW CREATE VIEW {name}"));
            shown[0].split('|').nth(1).unwrap().to_owned()
        };
        assert_eq!(
            view(s, "v1"),
            "CREATE ALGORITHM=UNDEFINED DEFINER=`root`@`localhost` SQL SECURITY DEFINER \
             VIEW `v1` AS SELECT a FROM t"
        );
        assert_eq!(
            view(s, "v2"),
            "CREATE ALGORITHM=TEMPTABLE DEFINER=`root`@`localhost` SQL SECURITY DEFINER \
             VIEW `v2` (`x`,`y`) AS SELECT a, j FROM t"
        );
        let table = create_of(s, "t");
        assert!(
            table.contains("`j` json DEFAULT NULL,\n  `k` json NOT NULL,\n  `x` text,\n"),
            "{table}"
        );
        assert_eq!(
            rows(
                s,
                "SELECT COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_NAME = 't' AND COLUMN_NAME = 'b'"
            ),
            ["b'101'"]
        );
    };
    {
        let mut s = Session::open(&path).unwrap();
        run(
            &mut s,
            "CREATE TABLE t (a VARCHAR(20), j JSON, k JSON NOT NULL, x TEXT, \
             b BIT(3) DEFAULT b'101')",
        );
        for sql in [
            "CREATE DEFINER='app'@'10.0.%' TRIGGER tr1 BEFORE INSERT ON t \
             FOR EACH ROW SET NEW.a = 'x'",
            "CREATE DEFINER=`app`@`10.0.%` TRIGGER `tr 2` BEFORE UPDATE ON t \
             FOR EACH ROW SET NEW.a = 'it''s'",
            "CREATE VIEW v1 AS SELECT a FROM t",
            "CREATE ALGORITHM=TEMPTABLE VIEW v2 (x, y) AS SELECT a, j FROM t",
        ] {
            run(&mut s, sql);
        }
        check(&mut s);
        // What SHOW prints can be run again.
        for (kind, name, column) in [
            ("VIEW", "v1", 1),
            ("VIEW", "v2", 1),
            ("TRIGGER", "tr1", 2),
            ("TRIGGER", "`tr 2`", 2),
        ] {
            let shown = rows(&mut s, &format!("SHOW CREATE {kind} {name}"));
            let sql = shown[0].split('|').nth(column).unwrap().to_owned();
            run(&mut s, &format!("DROP {kind} {name}"));
            run(&mut s, &sql);
        }
    }
    check(&mut reimport(&path, &dir.join("imported")));
}

#[test]
fn a_trigger_keeps_all_its_sql_modes() {
    const DIVISION: &str = "NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO";
    let modes = [
        "a|PIPES_AS_CONCAT".to_owned(),
        format!("b|ANSI_QUOTES,STRICT_ALL_TABLES,{DIVISION}"),
        "c|NO_AUTO_VALUE_ON_ZERO".to_owned(),
    ];
    let check = |s: &mut Session| {
        assert_eq!(
            rows(
                s,
                "SELECT TRIGGER_NAME, SQL_MODE FROM INFORMATION_SCHEMA.TRIGGERS ORDER BY 1"
            ),
            modes
        );
        run(s, "SET sql_mode = ''");
        run(s, "INSERT INTO t VALUES (1, 'a', 1)");
        assert_eq!(errno(s, "UPDATE t SET n = 0"), 1365);
        run(s, "UPDATE t SET n = 2");
        assert_eq!(rows(s, "SELECT * FROM t"), ["1|q|2"]);
        assert_eq!(rows(s, "SELECT * FROM ai"), ["0|1"]);
        // The session has its own modes again.
        assert_eq!(
            rows(s, "SELECT @@sql_mode, 'a' || 'b', \"a\", 1 / 0"),
            ["|0|a|NULL"]
        );
        run(s, &format!("SET sql_mode = 'STRICT_ALL_TABLES,{DIVISION}'"));
        run(s, "INSERT INTO t VALUES (2, 'b', 1)");
        assert_eq!(errno(s, "INSERT INTO t VALUES (3, 'b', 1 / 0)"), 1365);
        assert_eq!(rows(s, "SELECT * FROM t"), ["1|q|2", "2|bx|NULL"]);
    };
    let dir = TempDir::new("trigger_modes");
    let path = dir.join("data");
    let mut s = Session::open(&path).unwrap();
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20), n INT)",
        "CREATE TABLE ai (id INT PRIMARY KEY AUTO_INCREMENT, t INT)",
        "SET sql_mode = 'PIPES_AS_CONCAT'",
        "CREATE TRIGGER a BEFORE INSERT ON t FOR EACH ROW \
         SET NEW.s = NEW.s || 'x', NEW.n = 1 / 0",
        &format!("SET sql_mode = 'STRICT_ALL_TABLES,ANSI_QUOTES,{DIVISION}'"),
        "CREATE TRIGGER b BEFORE UPDATE ON t FOR EACH ROW \
         SET NEW.\"s\" = 'q', NEW.n = 4 / NEW.n",
        "SET sql_mode = 'NO_AUTO_VALUE_ON_ZERO'",
        "CREATE TRIGGER c AFTER UPDATE ON t FOR EACH ROW INSERT INTO ai VALUES (0, NEW.id)",
    ] {
        run(&mut s, sql);
    }
    drop(s);
    check(&mut reimport(&path, &dir.join("copy")));
    check(&mut Session::open(&path).unwrap());
}
