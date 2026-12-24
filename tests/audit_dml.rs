//! Statement forms of `INSERT`, `REPLACE`, `UPDATE`, `DELETE`, `SELECT` and `PREPARE` that
//! MySQL 8.4 accepts. The expected values were read from MySQL 8.4.9 with `CLIENT_FOUND_ROWS`.

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        found_rows: true,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn new_session() -> Session {
    let sc = SharedCatalog::default();
    let mut s = session(&sc);
    run(&mut s, "CREATE DATABASE IF NOT EXISTS app");
    s
}

/// Rows as `a,b;c,d`, a change as `affected/insert id/info`, an error as `E<errno>`.
fn run(s: &mut Session, sql: &str) -> String {
    match s.execute_one(sql) {
        Err(e) => format!("E{}", e.errno),
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join(";"),
        Ok(QueryOutput::Exec { affected_rows, .. }) => format!(
            "{affected_rows}/{}/{}",
            s.last_ok_insert_id(),
            s.last_info().unwrap_or("")
        ),
    }
}

fn warnings(s: &Session) -> Vec<u16> {
    s.last_warnings().iter().map(|w| w.code).collect()
}

#[track_caller]
fn check(s: &mut Session, script: &[(&str, &str)]) {
    for (sql, expected) in script {
        assert_eq!(run(s, sql), *expected, "{sql}");
    }
}

#[test]
fn insert_forms_and_modifiers() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
                "0/0/",
            ),
            ("INSERT LOW_PRIORITY t (a) VALUE (1)", "1/1/"),
            ("INSERT HIGH_PRIORITY INTO t (a) VALUES ROW(2)", "1/2/"),
            ("INSERT DELAYED t (a) VALUES (3)", "1/3/"),
        ],
    );
    assert_eq!(warnings(&s), [3005]);
    check(
        &mut s,
        &[
            ("INSERT INTO t () VALUES ()", "1/4/"),
            ("REPLACE t SET id=4, a=40", "2/4/"),
            (
                "INSERT INTO t VALUES (1,5) AS v(x,y) ON DUPLICATE KEY UPDATE a=y+v.x",
                "2/1/",
            ),
            (
                "INSERT INTO t VALUES (1,5) AS v(x) ON DUPLICATE KEY UPDATE a=1",
                "E1353",
            ),
            (
                "INSERT INTO t VALUES (1,5) AS v(a,id) ON DUPLICATE KEY UPDATE a=a",
                "E1052",
            ),
            ("SELECT a FROM t WHERE id=1", "6"),
            ("INSERT INTO t PARTITION (p0) VALUES (9,9)", "E1747"),
        ],
    );
}

#[test]
fn upsert_reads_the_columns_of_the_selected_tables() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            ("CREATE TABLE t (id INT PRIMARY KEY, a INT)", "0/0/"),
            ("CREATE TABLE s (id INT PRIMARY KEY, a INT, b INT)", "0/0/"),
            (
                "INSERT INTO t VALUES (1,10),(2,20)",
                "2/0/Records: 2  Duplicates: 0  Warnings: 0",
            ),
            (
                "INSERT INTO s VALUES (1,100,5),(2,200,6),(3,300,7)",
                "3/0/Records: 3  Duplicates: 0  Warnings: 0",
            ),
            (
                "INSERT INTO t (id,a) SELECT id, a FROM s ON DUPLICATE KEY UPDATE a=a+1",
                "E1052",
            ),
            (
                "INSERT INTO t (id,a) SELECT id, a FROM s ON DUPLICATE KEY UPDATE a=b",
                "5/0/Records: 3  Duplicates: 2  Warnings: 0",
            ),
            ("SELECT * FROM t ORDER BY id", "1,5;2,6;3,300"),
            (
                "INSERT INTO t (id,a) SELECT x.id, x.a FROM s x ON DUPLICATE KEY UPDATE a=x.b + VALUES(a)",
                "6/0/Records: 3  Duplicates: 3  Warnings: 1",
            ),
            ("SELECT * FROM t ORDER BY id", "1,105;2,206;3,307"),
        ],
    );
}

#[test]
fn ignore_turns_bad_values_and_broken_keys_into_warnings() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            ("CREATE TABLE p (id INT PRIMARY KEY)", "0/0/"),
            (
                "CREATE TABLE c (id INT PRIMARY KEY, pid INT, v TINYINT, s VARCHAR(3), n INT NOT NULL, e ENUM('a','b'), FOREIGN KEY (pid) REFERENCES p (id))",
                "0/0/",
            ),
            (
                "INSERT INTO p VALUES (1),(2)",
                "2/0/Records: 2  Duplicates: 0  Warnings: 0",
            ),
            (
                "INSERT IGNORE c (id,pid,v,s,e) VALUES (1,1,999,'abcdef','zz')",
                "1/0/",
            ),
        ],
    );
    assert_eq!(warnings(&s), [1364, 1264, 1265, 1265]);
    check(
        &mut s,
        &[
            ("SELECT v,s,n,e FROM c", "127,abc,0,"),
            (
                "INSERT IGNORE INTO c (id,pid,n) VALUES (2,2,1),(3,9,1),(1,1,1)",
                "1/0/Records: 3  Duplicates: 2  Warnings: 2",
            ),
            ("INSERT IGNORE INTO c (id,pid,n) VALUES (4,2,'12x')", "1/0/"),
            (
                "UPDATE IGNORE c SET id=id+1",
                "3/0/Rows matched: 3  Changed: 2  Warnings: 1",
            ),
            ("SELECT id,n FROM c ORDER BY id", "1,0;3,1;5,12"),
            (
                "UPDATE IGNORE c SET pid=9 WHERE id=1",
                "1/0/Rows matched: 1  Changed: 0  Warnings: 1",
            ),
            ("DELETE IGNORE QUICK FROM p WHERE id>0", "0/0/"),
        ],
    );
    assert_eq!(warnings(&s), [1451, 1451]);
    check(
        &mut s,
        &[
            ("SELECT COUNT(*) FROM p", "2"),
            ("DELETE LOW_PRIORITY FROM p WHERE id=1", "E1451"),
        ],
    );
}

#[test]
fn ignored_update_is_undone_row_by_row_in_a_transaction() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            ("CREATE TABLE t (id INT PRIMARY KEY, u INT UNIQUE)", "0/0/"),
            (
                "INSERT INTO t VALUES (1,1),(2,2),(3,30)",
                "3/0/Records: 3  Duplicates: 0  Warnings: 0",
            ),
            ("BEGIN", "0/0/"),
            (
                "UPDATE IGNORE t SET u=u+1",
                "3/0/Rows matched: 3  Changed: 2  Warnings: 1",
            ),
            ("SELECT * FROM t ORDER BY id", "1,1;2,3;3,31"),
            ("ROLLBACK", "0/0/"),
            ("SELECT * FROM t ORDER BY id", "1,1;2,2;3,30"),
        ],
    );
}

#[test]
fn update_and_delete_rules() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            ("CREATE TABLE t (id INT PRIMARY KEY, a INT)", "0/0/"),
            (
                "INSERT INTO t VALUES (1,1),(2,2),(3,3)",
                "3/0/Records: 3  Duplicates: 0  Warnings: 0",
            ),
            ("UPDATE t SET a=(SELECT MAX(a) FROM t)", "E1093"),
            ("DELETE FROM t WHERE id IN (SELECT id FROM t)", "E1093"),
            ("INSERT INTO t VALUES (4,(SELECT MAX(a) FROM t))", "E1093"),
            ("UPDATE t SET a=COUNT(*)", "E1111"),
            ("DELETE FROM t AS x WHERE x.id=1", "1/0/"),
            (
                "WITH c AS (SELECT 2 AS id) UPDATE t SET a=20 WHERE id IN (SELECT id FROM c)",
                "1/0/Rows matched: 1  Changed: 1  Warnings: 0",
            ),
            (
                "WITH c AS (SELECT 3 AS id) DELETE t FROM t JOIN c ON t.id=c.id",
                "1/0/",
            ),
            ("SELECT * FROM t", "2,20"),
        ],
    );
}

#[test]
fn select_forms() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE t (id INT PRIMARY KEY, a INT, KEY ka (a))",
                "0/0/",
            ),
            (
                "INSERT INTO t VALUES (1,1),(2,1),(3,2)",
                "3/0/Records: 3  Duplicates: 0  Warnings: 0",
            ),
            (
                "SELECT STRAIGHT_JOIN HIGH_PRIORITY SQL_SMALL_RESULT SQL_BIG_RESULT SQL_BUFFER_RESULT DISTINCTROW a FROM t ORDER BY a",
                "1;2",
            ),
            (
                "SELECT x.id FROM t x STRAIGHT_JOIN t y ON x.id=y.id WHERE x.id=3",
                "3",
            ),
            (
                "SELECT SQL_CALC_FOUND_ROWS id FROM t ORDER BY id LIMIT 1,1",
                "2",
            ),
            ("SELECT FOUND_ROWS()", "3"),
            ("SELECT id FROM t FORCE INDEX (nope)", "E1176"),
            (
                "SELECT id FROM t USE KEY (ka) FORCE INDEX (PRIMARY)",
                "E1221",
            ),
            (
                "SELECT id FROM t IGNORE INDEX FOR ORDER BY (PRIMARY) USE INDEX () WHERE id=2",
                "2",
            ),
            ("SELECT id FROM t x WHERE id=1 FOR UPDATE OF t", "E3568"),
            (
                "SELECT id FROM t WHERE id=1 FOR SHARE OF t SKIP LOCKED",
                "1",
            ),
            ("SELECT * FROM dual", "E1096"),
            ("SELECT /*+ BKA(t) */ id FROM t WHERE id=1", "1"),
        ],
    );
    assert_eq!(warnings(&s), []);
    check(
        &mut s,
        &[("SELECT /*+ NOSUCH(t) */ id FROM t WHERE id=1", "1")],
    );
    assert_eq!(warnings(&s), [1064]);
}

#[test]
fn index_hints_reach_the_planner() {
    let mut s = new_session();
    run(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, a INT, KEY ka (a))",
    );
    run(&mut s, "INSERT INTO t VALUES (1,1),(2,2)");
    let key = |s: &mut Session, hint: &str| {
        let plan = run(s, &format!("EXPLAIN SELECT * FROM t {hint} WHERE a=1"));
        plan.split(',').nth(6).unwrap().to_owned()
    };
    assert_eq!(key(&mut s, ""), "ka");
    assert_eq!(key(&mut s, "IGNORE INDEX (ka)"), "NULL");
    assert_eq!(key(&mut s, "USE INDEX (PRIMARY)"), "NULL");
}

#[test]
fn prepare_execute_deallocate_do_and_call() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
                "0/0/",
            ),
            (
                "PREPARE i FROM 'INSERT INTO t (a) VALUES (?)'",
                "0/0/Statement prepared",
            ),
            ("SET @a=7", "0/0/"),
            ("EXECUTE i USING @a", "1/1/"),
            ("EXECUTE i", "E1210"),
            ("SET @q='SELECT a FROM t WHERE id=?', @id=1", "0/0/"),
            ("PREPARE q FROM @q", "0/0/Statement prepared"),
            ("EXECUTE q USING @id", "7"),
            ("DEALLOCATE PREPARE q", "0/0/"),
            ("EXECUTE q USING @id", "E1243"),
            ("DROP PREPARE i", "0/0/"),
            ("DROP PREPARE i", "E1243"),
            ("PREPARE x FROM 'BEGIN'", "E1295"),
            ("PREPARE x FROM 'PREPARE y FROM ''SELECT 1'''", "E1295"),
            ("DO 1+1, SLEEP(0)", "0/0/"),
            ("DO (SELECT a FROM t WHERE id=1)", "0/0/"),
            ("DO nope", "E1054"),
            ("CALL nope()", "E1305"),
            ("DROP PROCEDURE nope", "E1305"),
            ("DROP FUNCTION IF EXISTS nope", "0/0/"),
            ("HANDLER t OPEN", "E1235"),
            ("CREATE PROCEDURE p() SELECT 1", "E1235"),
        ],
    );
}

#[test]
fn explain_of_data_changes_and_columns() {
    let mut s = new_session();
    run(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, a INT)");
    run(&mut s, "INSERT INTO t VALUES (1,1),(2,2)");
    for (sql, kind) in [
        ("EXPLAIN INSERT INTO t VALUES (9,9)", "INSERT"),
        ("EXPLAIN REPLACE INTO t SELECT * FROM t", "REPLACE"),
        ("EXPLAIN UPDATE t SET a=0 WHERE id=1", "UPDATE"),
        ("EXPLAIN DELETE FROM t WHERE id=1", "DELETE"),
    ] {
        let plan = run(&mut s, sql);
        let first: Vec<&str> = plan.split(';').next().unwrap().split(',').collect();
        assert_eq!(
            (first.len(), first[1], first[2]),
            (12, kind, "t"),
            "{sql}: {plan}"
        );
    }
    // Nothing was changed by explaining.
    check(
        &mut s,
        &[
            ("SELECT * FROM t ORDER BY id", "1,1;2,2"),
            ("EXPLAIN t a", "a,int,YES,,NULL,"),
            ("DESCRIBE t 'i%'", "id,int,NO,PRI,NULL,"),
            ("EXPLAIN FOR CONNECTION 1", "E1235"),
        ],
    );
}

#[test]
fn explain_of_insert_select_and_of_formats() {
    let mut s = new_session();
    run(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, a INT)");
    let plan = run(&mut s, "EXPLAIN INSERT INTO t (a) SELECT a + 100 FROM t");
    assert_eq!(plan.split(';').count(), 2, "{plan}");
    for sql in [
        "EXPLAIN FORMAT=TREE DELETE FROM t WHERE id=1",
        "EXPLAIN ANALYZE UPDATE t SET a=0",
    ] {
        assert_eq!(
            run(&mut s, sql),
            "-> <not executable by iterator executor>\n",
            "{sql}"
        );
    }
    assert!(run(&mut s, "EXPLAIN FORMAT=TRADITIONAL DELETE FROM t").contains("DELETE"));
    assert_eq!(run(&mut s, "EXPLAIN nodb.t"), "E1049");
}

#[test]
fn upsert_from_a_select_can_be_prepared() {
    let mut s = new_session();
    run(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, a INT)");
    run(&mut s, "CREATE TABLE p (id INT PRIMARY KEY)");
    let sql = "INSERT INTO t (id,a) SELECT id, ? FROM p ON DUPLICATE KEY UPDATE a=p.id";
    assert_eq!(
        s.prepare_statement(sql).map(|(n, _)| n).ok(),
        Some(1),
        "{sql}"
    );
}

#[test]
fn load_data_ignore_clips_bad_values() {
    let root = std::env::temp_dir().join(format!("rustsql_dml_load_{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("t.tsv"), "1\t999\tabcdef\n1\t2\tx\n3\tzz\ty\n").unwrap();
    let server =
        rustsql::server::ServerConfig::new(0, "app", "pass", "app_db").with_secure_file_priv(&root);
    let config =
        rustsql::runtime_config::RuntimeConfig::from_server_config(&server, None, None).unwrap();
    let mut s = new_session().with_runtime_config(config);
    run(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, v TINYINT, s VARCHAR(3))",
    );
    run(&mut s, "LOAD DATA INFILE 't.tsv' IGNORE INTO TABLE t");
    let warnings = run(&mut s, "SHOW WARNINGS");
    let rows = run(&mut s, "SELECT * FROM t ORDER BY id");
    // A value from `SET`, which fails in strict mode without `IGNORE`.
    std::fs::write(root.join("u.tsv"), "1\t5\n2\t6x\n3\t300\n").unwrap();
    run(
        &mut s,
        "CREATE TABLE u (id INT PRIMARY KEY, v TINYINT, g INT AS (v + 1) STORED)",
    );
    let load = |mode: &str| {
        format!("LOAD DATA INFILE 'u.tsv' {mode} INTO TABLE u (id, @a) SET v = CAST(@a AS SIGNED)")
    };
    let failed = [load(""), load("REPLACE")].map(|sql| run(&mut s, &sql));
    run(&mut s, &load("IGNORE"));
    let ignored = messages(&s);
    let assigned = run(&mut s, "SELECT * FROM u ORDER BY id");
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(failed, ["E1292", "E1292"]);
    assert_eq!(
        ignored,
        [
            "1292 Truncated incorrect INTEGER value: '6x'",
            "1264 Out of range value for column 'v' at row 3"
        ]
    );
    assert_eq!(assigned, "1,5,6;2,6,7;3,127,128");
    assert_eq!(rows, "1,127,abc;3,0,y");
    for code in ["1264", "1265", "1062", "1366"] {
        assert!(warnings.contains(code), "{code}: {warnings}");
    }
}

/// The messages of the last statement's warnings, as `code message`.
fn messages(s: &Session) -> Vec<String> {
    s.last_warnings()
        .iter()
        .map(|w| format!("{} {}", w.code, w.message))
        .collect()
}

#[test]
fn values_read_the_columns_set_earlier_in_the_row() {
    // The results are those of MySQL 8.4.10, with and without a trigger on the table.
    for trigger in [false, true] {
        let mut s = new_session();
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, a INT DEFAULT 5, b INT, \
                     c VARCHAR(20) DEFAULT 'dd', d INT NOT NULL DEFAULT 7, e INT NOT NULL)",
                    "0/0/",
                ),
                ("CREATE TABLE lg (x VARCHAR(100))", "0/0/"),
            ],
        );
        if trigger {
            let sql = "CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW INSERT INTO lg VALUES \
                       (CONCAT_WS('/', NEW.id, NEW.a, NEW.b, NEW.c, NEW.d, NEW.e))";
            check(&mut s, &[(sql, "0/0/")]);
        }
        check(
            &mut s,
            &[
                ("INSERT INTO t SET a = 1, b = a + 1, e = 3", "1/1/"),
                ("INSERT INTO t SET b = a + 1, a = 1, e = 3", "1/2/"),
                (
                    "INSERT INTO t (b, e) VALUES (a * 2, b + 1), (d, a), (e, d)",
                    "3/3/Records: 3  Duplicates: 0  Warnings: 0",
                ),
                (
                    "INSERT INTO t (a, c, e) VALUES (1, CONCAT(c, 'x'), 1)",
                    "1/6/",
                ),
                ("INSERT INTO t (a, b, e) VALUES (NULL, a, 1)", "1/7/"),
                ("INSERT INTO t (a, b, e) VALUES (id, id + 1, 1)", "1/8/"),
                ("INSERT INTO t (id, a, e) VALUES (50, id, 1)", "1/50/"),
                ("INSERT INTO t (id, a, e) VALUES (NULL, id, 1)", "1/51/"),
                (
                    "INSERT INTO t (a, b, e) VALUES (DEFAULT, DEFAULT(a) + 1, 1)",
                    "1/52/",
                ),
                ("INSERT INTO t (a, b, e) VALUES (2.6, t.a + 1, 1)", "1/53/"),
                ("INSERT INTO t (a, b, e) VALUES (1, zz, 1)", "E1054"),
                (
                    "REPLACE INTO t SET id = 1, a = 19, b = a + 1, e = 1",
                    "2/1/",
                ),
                (
                    "INSERT INTO t (id, a, b, e) VALUES (1, 77, a + 1, 1) \
                     ON DUPLICATE KEY UPDATE a = VALUES(b), b = a + 1",
                    "2/1/",
                ),
                (
                    "INSERT IGNORE INTO t (id, a, b, e) VALUES (1, 77, a + 1, 1), \
                     (100, 78, a + 1, a)",
                    "1/100/Records: 2  Duplicates: 1  Warnings: 1",
                ),
                (
                    "INSERT INTO t (a, b, e) VALUES ((SELECT 4), a + 1, 1)",
                    "1/101/",
                ),
                (
                    "SELECT * FROM t ORDER BY id",
                    "1,78,79,dd,7,1;2,1,6,dd,7,3;3,5,10,dd,7,11;4,5,7,dd,7,5;5,5,0,dd,7,7;\
                     6,1,NULL,ddx,7,1;7,NULL,NULL,dd,7,1;8,0,1,dd,7,1;50,50,NULL,dd,7,1;\
                     51,0,NULL,dd,7,1;52,5,6,dd,7,1;53,3,4,dd,7,1;100,78,79,dd,7,78;\
                     101,4,5,dd,7,1",
                ),
            ],
        );
        if trigger {
            check(
                &mut s,
                &[(
                    "SELECT * FROM lg",
                    "0/1/2/dd/7/3;0/1/6/dd/7/3;0/5/10/dd/7/11;0/5/7/dd/7/5;0/5/0/dd/7/7;\
                     0/1/ddx/7/1;0/dd/7/1;0/0/1/dd/7/1;50/50/dd/7/1;0/0/dd/7/1;0/5/6/dd/7/1;\
                     0/3/4/dd/7/1;1/19/20/dd/7/1;1/77/78/dd/7/1;1/77/78/dd/7/1;100/78/79/dd/7/78;\
                     0/4/5/dd/7/1",
                )],
            );
        }
    }
}

#[test]
fn a_trigger_changes_neither_defaults_nor_ignored_errors() {
    for trigger in [false, true] {
        let mut s = new_session();
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE d (id INT AUTO_INCREMENT PRIMARY KEY, n INT NOT NULL, \
                     s VARCHAR(10) NOT NULL, en ENUM('x','y') NOT NULL, ex INT DEFAULT (1+2), \
                     bt BIT(4) NOT NULL, t VARCHAR(40), u VARCHAR(40))",
                    "0/0/",
                ),
                ("CREATE TABLE lg (x VARCHAR(100))", "0/0/"),
            ],
        );
        if trigger {
            for time in ["BEFORE", "AFTER"] {
                let sql = format!(
                    "CREATE TRIGGER {time}_i {time} INSERT ON d FOR EACH ROW INSERT INTO lg VALUES \
                     (CONCAT_WS('/', IFNULL(NEW.n, '~'), IFNULL(NEW.s, '~'), IFNULL(NEW.en, '~'), \
                     IFNULL(NEW.ex, '~'), IFNULL(NEW.bt + 0, '~'), NEW.t))"
                );
                check(&mut s, &[(&sql, "0/0/")]);
            }
        }
        check(
            &mut s,
            &[
                ("INSERT INTO d (n, s, bt) VALUES (1, 'a', 1)", "1/1/"),
                ("INSERT INTO d (n, s) VALUES (1, 'a')", "E1364"),
                ("INSERT INTO d (n, s, bt) VALUES (1, NULL, 1)", "E1048"),
                (
                    "INSERT IGNORE INTO d (n, s, bt, en, t, u) \
                     VALUES ('4x', 'abcdefghijklmn', 99, 'q', n, s)",
                    "1/2/",
                ),
            ],
        );
        assert_eq!(
            messages(&s),
            [
                "1265 Data truncated for column 'n' at row 1",
                "1265 Data truncated for column 's' at row 1",
                "1406 Data too long for column 'bt' at row 1",
                "1265 Data truncated for column 'en' at row 1",
            ]
        );
        check(
            &mut s,
            &[("INSERT IGNORE INTO d (n, s) VALUES (1, NULL)", "1/3/")],
        );
        let mut found = messages(&s);
        found.sort();
        assert_eq!(
            found,
            [
                "1048 Column 's' cannot be null",
                "1364 Field 'bt' doesn't have a default value",
            ]
        );
        check(
            &mut s,
            &[
                ("SET SESSION sql_mode = ''", "0/0/"),
                (
                    "INSERT INTO d (n, s, bt, t) VALUES ('3x', 'a', 1, n)",
                    "1/4/",
                ),
            ],
        );
        assert_eq!(
            messages(&s),
            ["1265 Data truncated for column 'n' at row 1"]
        );
        check(
            &mut s,
            &[
                ("INSERT INTO d (n, s, bt) VALUES (1, NULL, 1)", "E1048"),
                (
                    "INSERT INTO d (n, s, bt) VALUES (1, NULL, 1), (2, NULL, 1)",
                    "2/5/Records: 2  Duplicates: 0  Warnings: 1",
                ),
                (
                    "INSERT INTO d (n, s, bt) SELECT 9, NULL, 1",
                    "1/7/Records: 1  Duplicates: 0  Warnings: 1",
                ),
                (
                    "SELECT id, n, s, en, ex, bt + 0, t, u FROM d ORDER BY id",
                    "1,1,a,x,3,1,NULL,NULL;2,4,abcdefghij,,3,15,4,abcdefghij;3,1,,x,3,0,NULL,NULL;\
                     4,3,a,x,3,1,3,NULL;5,1,,x,3,1,NULL,NULL;6,2,,x,3,1,NULL,NULL;\
                     7,9,,x,3,1,NULL,NULL",
                ),
            ],
        );
        if trigger {
            check(
                &mut s,
                &[(
                    "SELECT * FROM lg",
                    "1/a/~/3/1;1/a/x/3/1;4/abcdefghij//3/15/4;4/abcdefghij//3/15/4;\
                     1/~/~/3/~;1//x/3/0;3/a/~/3/1/3;3/a/x/3/1/3;1/~/~/3/1;1//x/3/1;\
                     2/~/~/3/1;2//x/3/1;9/~/~/3/1;9//x/3/1",
                )],
            );
        }
    }
}

#[test]
fn unknown_members_and_years_are_stored_as_the_empty_value() {
    // The results are those of MySQL 8.4.10.
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE e1 (id INT PRIMARY KEY, e ENUM('a','b'), s SET('x','y'), b BIT(4), \
                 y YEAR)",
                "0/0/",
            ),
            (
                "CREATE TABLE e2 (id INT PRIMARY KEY, e ENUM('b','c'))",
                "0/0/",
            ),
            ("INSERT INTO e1 (id, e) VALUES (1, 'q')", "E1265"),
            ("INSERT INTO e1 (id, s) VALUES (1, 'x,q')", "E1265"),
            ("INSERT INTO e1 (id, y) VALUES (1, 1800)", "E1264"),
        ],
    );
    for (mode, id, bit) in [
        ("IGNORE ", 1, "1406 Data too long for column 'b' at row 1"),
        ("", 2, "1264 Out of range value for column 'b' at row 1"),
    ] {
        let insert = format!("INSERT {mode}INTO e1 VALUES ({id}, 'q', 'x,q,y', 99, 1800)");
        check(&mut s, &[(&insert, "1/0/")]);
        assert_eq!(
            messages(&s),
            [
                "1265 Data truncated for column 'e' at row 1",
                "1265 Data truncated for column 's' at row 1",
                bit,
                "1264 Out of range value for column 'y' at row 1",
            ]
        );
        check(&mut s, &[("SET SESSION sql_mode = ''", "0/0/")]);
    }
    check(
        &mut s,
        &[
            ("INSERT INTO e1 VALUES (3, 7, 6, -1, 0)", "1/0/"),
            ("INSERT INTO e1 VALUES (4, 1.5, 2.5, 1.5, 2001.4)", "1/0/"),
            ("SET SESSION sql_mode = DEFAULT", "0/0/"),
            // Only the column's own value moves without an error.
            (
                "INSERT INTO e2 SELECT id, e FROM e1 WHERE id = 1",
                "1/0/Records: 1  Duplicates: 0  Warnings: 0",
            ),
            (
                "INSERT INTO e2 SELECT id, CONCAT(e) FROM e1 WHERE id = 2",
                "E1265",
            ),
            (
                "UPDATE e1 SET e = e, id = id + 20",
                "4/0/Rows matched: 4  Changed: 4  Warnings: 0",
            ),
            (
                "SELECT id, e, e + 0, s, s + 0, b + 0, y FROM e1",
                "21,,0,x,y,3,15,0000;22,,0,x,y,3,15,0000;23,,0,y,2,15,0000;24,a,1,y,2,2,2001",
            ),
            ("SELECT id, e, e + 0 FROM e2", "1,,0"),
        ],
    );
}

#[test]
fn an_upsert_with_a_trigger_reports_the_row_it_updated() {
    // The results are those of MySQL 8.4.10, which reports them the same without the trigger.
    for trigger in [false, true] {
        let mut s = new_session();
        check(
            &mut s,
            &[
                (
                    "CREATE TABLE a (id INT AUTO_INCREMENT PRIMARY KEY, u INT UNIQUE, n INT)",
                    "0/0/",
                ),
                ("CREATE TABLE lg (x INT)", "0/0/"),
            ],
        );
        if trigger {
            let sql = "CREATE TRIGGER t1 BEFORE INSERT ON a FOR EACH ROW \
                       INSERT INTO lg VALUES (NEW.u)";
            check(&mut s, &[(sql, "0/0/")]);
        }
        check(
            &mut s,
            &[
                (
                    "INSERT INTO a (u, n) VALUES (1, 1), (2, 2), (3, 3)",
                    "3/1/Records: 3  Duplicates: 0  Warnings: 0",
                ),
                (
                    "INSERT INTO a (u, n) VALUES (2, 2) ON DUPLICATE KEY UPDATE n = 7",
                    "2/2/",
                ),
                (
                    "INSERT INTO a (u, n) VALUES (2, 2) ON DUPLICATE KEY UPDATE n = VALUES(n)",
                    "2/2/",
                ),
            ],
        );
        assert!(messages(&s)[0].starts_with("1287 "), "{:?}", messages(&s));
        check(
            &mut s,
            &[
                (
                    "INSERT INTO a (u, n) VALUES (1, 5), (3, 2) ON DUPLICATE KEY UPDATE n = 11",
                    "4/3/Records: 2  Duplicates: 2  Warnings: 0",
                ),
                ("INSERT INTO a (u) VALUES (1), (9)", "E1062"),
            ],
        );
    }
}

#[test]
fn a_before_trigger_sees_null_and_may_replace_it() {
    // The results are those of MySQL 8.4.10.
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE d (id INT PRIMARY KEY, n INT NOT NULL, s VARCHAR(3) NOT NULL, x INT)",
                "0/0/",
            ),
            ("CREATE TABLE d2 (id INT PRIMARY KEY, k INT)", "0/0/"),
            ("CREATE TABLE lg (w VARCHAR(80))", "0/0/"),
            ("INSERT INTO d VALUES (1, 1, 'a', 1)", "1/0/"),
            ("INSERT INTO d VALUES (2, 2, 'b', 2)", "1/0/"),
            ("INSERT INTO d2 VALUES (1, 1)", "1/0/"),
            ("INSERT INTO d2 VALUES (2, 2)", "1/0/"),
            (
                "CREATE TRIGGER bu BEFORE UPDATE ON d FOR EACH ROW BEGIN \
                 INSERT INTO lg VALUES (CONCAT_WS('/', IFNULL(NEW.n, '~'), NEW.s, NEW.x)); \
                 IF NEW.n IS NULL AND NEW.x = 77 THEN SET NEW.n = 5; END IF; \
                 IF NEW.x = 78 THEN SET NEW.n = NULL; END IF; \
                 IF NEW.x = 79 THEN SET NEW.n = NULL, NEW.n = 6; END IF; END",
                "0/0/",
            ),
            ("UPDATE d SET n = NULL WHERE id = 1", "E1048"),
            (
                "UPDATE d SET n = NULL, x = 77 WHERE id = 1",
                "1/0/Rows matched: 1  Changed: 1  Warnings: 0",
            ),
            ("UPDATE d SET x = 78 WHERE id = 1", "E1048"),
            (
                "UPDATE d SET x = 79 WHERE id = 1",
                "1/0/Rows matched: 1  Changed: 1  Warnings: 0",
            ),
            (
                "UPDATE d JOIN d2 ON d.id = d2.id SET d.n = NULL, x = 77",
                "2/0/Rows matched: 2  Changed: 2  Warnings: 0",
            ),
            (
                "UPDATE IGNORE d JOIN d2 ON d.id = d2.id SET d.n = '8x', d.s = 'uvwxyz', x = 1",
                "2/0/Rows matched: 2  Changed: 2  Warnings: 4",
            ),
        ],
    );
    assert_eq!(
        messages(&s),
        [
            "1265 Data truncated for column 'n' at row 1",
            "1265 Data truncated for column 's' at row 1",
            "1265 Data truncated for column 'n' at row 2",
            "1265 Data truncated for column 's' at row 2",
        ]
    );
    check(
        &mut s,
        &[
            (
                "UPDATE d JOIN d2 ON d.id = d2.id SET d.n = NULL, x = 1",
                "E1048",
            ),
            ("SELECT * FROM d", "1,8,uvw,1;2,8,uvw,1"),
            (
                "SELECT * FROM lg",
                "~/a/77;5/a/79;~/a/77;~/b/77;8/uvw/1;8/uvw/1",
            ),
            ("SET SESSION sql_mode = ''", "0/0/"),
            (
                "UPDATE d SET n = NULL, x = 3 WHERE id = 1",
                "1/0/Rows matched: 1  Changed: 1  Warnings: 1",
            ),
            (
                "UPDATE d JOIN d2 ON d.id = d2.id SET d.n = NULL, x = 4",
                "2/0/Rows matched: 2  Changed: 2  Warnings: 2",
            ),
            (
                "INSERT INTO d VALUES (1, 1, 'a', 1) ON DUPLICATE KEY UPDATE n = NULL",
                "E1048",
            ),
            ("SELECT * FROM d", "1,0,uvw,4;2,0,uvw,4"),
            ("DROP TRIGGER bu", "0/0/"),
            (
                "UPDATE d JOIN d2 ON d.id = d2.id SET d.n = NULL, x = 5",
                "2/0/Rows matched: 2  Changed: 2  Warnings: 2",
            ),
            (
                "UPDATE d SET n = NULL, x = 6",
                "2/0/Rows matched: 2  Changed: 2  Warnings: 2",
            ),
        ],
    );
}

#[test]
fn a_joined_update_computes_generated_columns_from_the_new_timestamp() {
    let mut s = new_session();
    check(
        &mut s,
        &[
            (
                "CREATE TABLE m1 (id INT PRIMARY KEY, x INT, \
                 u TIMESTAMP NULL ON UPDATE CURRENT_TIMESTAMP, \
                 g DATETIME AS (u) STORED, KEY (g))",
                "0/0/",
            ),
            ("CREATE TABLE m2 (id INT PRIMARY KEY)", "0/0/"),
            ("INSERT INTO m1 (id, x) VALUES (1, 1)", "1/0/"),
            ("INSERT INTO m2 VALUES (1)", "1/0/"),
            (
                "UPDATE m1 JOIN m2 ON m1.id = m2.id SET m1.x = 2",
                "1/0/Rows matched: 1  Changed: 1  Warnings: 0",
            ),
            ("SELECT x, u IS NULL, g = u FROM m1", "2,0,1"),
            ("SELECT id FROM m1 WHERE g IS NULL", ""),
        ],
    );
}

#[test]
fn a_trigger_has_the_mode_it_was_created_with() {
    let mut s = new_session();
    let trigger = "CREATE TRIGGER a BEFORE INSERT ON t FOR EACH ROW \
                   INSERT INTO l VALUES (NEW.id, CAST(NEW.s AS SIGNED))";
    let with_ignore = "CREATE TRIGGER a BEFORE INSERT ON t FOR EACH ROW \
                       INSERT IGNORE INTO l VALUES (NEW.id, NEW.s)";
    let cases = [
        (
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(10), n TINYINT)",
            "0/0/",
        ),
        (
            "CREATE TABLE l (id INT PRIMARY KEY, n TINYINT NOT NULL)",
            "0/0/",
        ),
        // The `IGNORE` of the outer statement is for its own values only.
        (trigger, "0/0/"),
        ("INSERT IGNORE INTO t VALUES (1, '5x', 3)", "E1292"),
        ("INSERT IGNORE INTO t VALUES (2, '500', 3)", "E1264"),
        ("INSERT IGNORE INTO t VALUES (3, NULL, 3)", "E1048"),
        ("INSERT IGNORE INTO t VALUES (4, '5', 300)", "1/0/"),
        ("SET sql_mode = ''", "0/0/"),
        ("INSERT INTO t VALUES (5, '5x', 3)", "E1292"),
        ("INSERT INTO t VALUES (6, '6', 300)", "1/0/"),
        ("DROP TRIGGER a", "0/0/"),
        (trigger, "0/0/"),
        ("SET sql_mode = 'STRICT_TRANS_TABLES'", "0/0/"),
        ("INSERT INTO t VALUES (7, '700x', 3)", "1/0/"),
        ("INSERT INTO t VALUES (8, '8', 300)", "E1264"),
        (
            "INSERT INTO t VALUES (8, '8', CAST('3x' AS SIGNED))",
            "E1292",
        ),
        ("DROP TRIGGER a", "0/0/"),
        (with_ignore, "0/0/"),
        ("INSERT INTO t VALUES (9, '900', 300)", "E1264"),
        (
            "INSERT INTO t VALUES (9, '900', CAST('3x' AS SIGNED))",
            "E1292",
        ),
        (
            "INSERT INTO t VALUES (9, '900', 9), (10, '10', 10)",
            "E1264",
        ),
        ("SELECT * FROM t", "4,5,127;6,6,127;7,700x,3"),
        ("SELECT * FROM l", "4,5;6,6;7,127"),
    ];
    check(&mut s, &cases);
}
