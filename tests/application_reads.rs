#![forbid(unsafe_code)]

use rustsql::{QueryOutput, Session, Value};

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let QueryOutput::Rows { rows, .. } = session.execute_one(sql).unwrap() else {
        panic!("Expected rows for {sql}");
    };
    rows
}

#[test]
fn statement_timeout_is_local_to_one_read() {
    let mut session = Session::new();
    session
        .execute_one("CREATE TABLE probe (id INT PRIMARY KEY)")
        .unwrap();
    session.execute_one("INSERT INTO probe VALUES (1)").unwrap();
    session
        .execute_one("SET SESSION max_execution_time=7000")
        .unwrap();
    let timeout = session
        .execute_one("SET STATEMENT max_statement_time=0.020 FOR SELECT id + SLEEP(1) FROM probe")
        .unwrap_err();
    assert_eq!(timeout.errno, 1969);
    assert_eq!(
        rows(&mut session, "SELECT @@SESSION.max_execution_time"),
        vec![vec![Value::BigInt(7000)]]
    );
    assert!(
        session
            .execute_one("SET STATEMENT max_statement_time=1 FOR DELETE FROM probe")
            .is_err()
    );
    assert_eq!(
        rows(
            &mut session,
            "SET STATEMENT max_statement_time=1.000 FOR SELECT id FROM probe"
        ),
        vec![vec![Value::Int(1)]]
    );
}

#[test]
fn left_join_preserves_only_complete_pairs() {
    let mut session = Session::new();
    for sql in [
        "CREATE TABLE categories (id INT PRIMARY KEY)",
        "CREATE TABLE routes (category_id INT, printer_id INT)",
        "CREATE TABLE printers (id INT PRIMARY KEY, role VARCHAR(20))",
        "INSERT INTO categories VALUES (1),(2),(3)",
        "INSERT INTO routes VALUES (1,10),(1,11),(1,12),(2,10),(2,99)",
        "INSERT INTO printers VALUES (10,'receipt'),(11,'kitchen'),(12,'kitchen')",
    ] {
        session.execute_one(sql).unwrap();
    }
    let source = "FROM categories c LEFT JOIN (routes r JOIN printers p ON p.id=r.printer_id AND p.role='kitchen') ON r.category_id=c.id";
    use Value::{Int, Null};
    assert_eq!(
        rows(
            &mut session,
            &format!("SELECT c.id,r.category_id,p.id {source} ORDER BY c.id,p.id")
        ),
        vec![
            vec![Int(1), Int(1), Int(11)],
            vec![Int(1), Int(1), Int(12)],
            vec![Int(2), Null, Null],
            vec![Int(3), Null, Null]
        ]
    );
    assert_eq!(
        rows(
            &mut session,
            &format!("SELECT c.id {source} WHERE r.category_id IS NULL ORDER BY c.id")
        ),
        vec![vec![Int(2)], vec![Int(3)]]
    );
    assert_eq!(
        rows(&mut session, &format!("SELECT COUNT(*) {source}")),
        vec![vec![Value::BigInt(4)]]
    );
}

#[test]
fn timed_reads_bound_table_and_row_lock_waits() {
    use rustsql::{SessionConfig, SharedCatalog};
    use std::time::{Duration, Instant};
    let catalog = SharedCatalog::new();
    let mut writer = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
    let mut reader = Session::with_shared_catalog(SessionConfig::default(), catalog);
    writer
        .execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
        .unwrap();
    writer.execute_one("INSERT INTO t VALUES (1)").unwrap();
    reader
        .execute_one("SET innodb_lock_wait_timeout = 3")
        .unwrap();
    let mut blocked = |query: &str| {
        let start = Instant::now();
        let error = reader
            .execute_one(&format!(
                "SET STATEMENT max_statement_time=0.05 FOR {query}"
            ))
            .unwrap_err();
        assert_eq!(error.errno, 1969, "{error:?}");
        assert_eq!(rows(&mut reader, "SHOW ERRORS")[0][1], Value::Int(1969));
        assert!(start.elapsed() < Duration::from_secs(2));
    };
    writer.execute_one("LOCK TABLES t WRITE").unwrap();
    blocked("SELECT id FROM t");
    writer.execute_one("UNLOCK TABLES").unwrap();
    writer.execute_one("BEGIN").unwrap();
    writer
        .execute_one("SELECT id FROM t WHERE id=1 FOR UPDATE")
        .unwrap();
    blocked("SELECT id FROM t WHERE id=1 FOR UPDATE");
    writer.execute_one("ROLLBACK").unwrap();
    assert_eq!(
        rows(&mut reader, "SELECT id FROM t"),
        vec![vec![Value::Int(1)]]
    );
}

#[test]
fn inner_pair_has_its_own_column_scope() {
    let mut session = Session::new();
    for sql in [
        "CREATE TABLE a (id INT PRIMARY KEY)",
        "CREATE TABLE b (aid INT, cid INT)",
        "CREATE TABLE c (id INT PRIMARY KEY)",
        "INSERT INTO a VALUES (1)",
        "INSERT INTO b VALUES (1,2)",
        "INSERT INTO c VALUES (2)",
    ] {
        session.execute_one(sql).unwrap();
    }
    for source in [
        "b JOIN c",
        "(SELECT aid,cid FROM b) b JOIN c",
        "b JOIN (SELECT id FROM c) c",
    ] {
        let sql = format!("SELECT c.id FROM a LEFT JOIN ({source} ON id=b.cid) ON b.aid=a.id");
        assert_eq!(rows(&mut session, &sql), vec![vec![Value::Int(2)]]);
    }
    assert_eq!(
        session
            .execute_one("SELECT c.id FROM a LEFT JOIN (b JOIN c ON c.id=a.id) ON b.aid=a.id")
            .unwrap_err()
            .errno,
        1054
    );
    assert_eq!(
        rows(
            &mut session,
            "SELECT d.id FROM a LEFT JOIN ((SELECT id FROM c)) d ON TRUE"
        ),
        vec![vec![Value::Int(2)]]
    );
}
