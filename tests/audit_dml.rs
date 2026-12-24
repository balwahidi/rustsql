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
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(rows, "1,127,abc;3,0,y");
    for code in ["1264", "1265", "1062", "1366"] {
        assert!(warnings.contains(code), "{code}: {warnings}");
    }
}
