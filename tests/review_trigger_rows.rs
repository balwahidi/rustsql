//! What a row and a trigger see of the statement that they belong to. The expected values are those
//! of MySQL 8.4.10.

use rustsql::auth::AccountStore;
use rustsql::server::CONNECTION_THREAD_STACK_BYTES;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

fn session() -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, SharedCatalog::new());
    run(
        &mut session,
        &[
            "CREATE TABLE src (id INT PRIMARY KEY, v INT)",
            "INSERT INTO src VALUES (1, 10), (2, 20), (3, 30)",
            "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, a INT)",
            "CREATE TRIGGER count_rows AFTER INSERT ON t FOR EACH ROW SET @c = @c + 1",
            "SET @c = 10",
        ],
    );
    session
}

fn run(session: &mut Session, statements: &[&str]) {
    for sql in statements {
        session
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("{sql}: {other:?}"),
    }
}

fn numbers(session: &mut Session, sql: &str) -> Vec<i64> {
    let number = |value: &Value| value.to_string().parse().unwrap();
    rows(session, sql)
        .iter()
        .map(|row| number(&row[0]))
        .collect()
}

/// Runs `insert` with `@c = 10` and gives what it has stored in `t.a`.
fn stored(session: &mut Session, insert: &str) -> Vec<i64> {
    run(session, &["DELETE FROM t", "SET @c = 10", insert]);
    numbers(session, "SELECT a FROM t ORDER BY id")
}

#[test]
fn a_row_is_computed_after_the_triggers_of_the_rows_before() {
    let mut s = session();
    for (insert, expected) in [
        ("VALUES (@c), (@c), (@c)", [10, 11, 12]),
        (
            "VALUES ((SELECT @c)), ((SELECT MAX(v) + @c FROM src)), (@c)",
            [10, 41, 12],
        ),
        ("SELECT @c FROM src", [10, 11, 12]),
        ("SELECT @c + v FROM src", [20, 31, 42]),
        ("SELECT @c + v AS x FROM src ORDER BY x DESC", [40, 31, 22]),
        ("SELECT IF(v > 10, @c, 0) FROM src", [0, 11, 12]),
        (
            "SELECT (SELECT v + @c FROM src i WHERE i.id = src.id) FROM src",
            [20, 31, 42],
        ),
        (
            "SELECT (SELECT MAX(v) + @c FROM src) FROM src",
            [40, 41, 42],
        ),
        ("SELECT @c + COUNT(*) FROM src GROUP BY id", [11, 12, 13]),
        ("SELECT @c := @c + v FROM src", [20, 41, 72]),
        // The rows of these are complete in a temporary table before the first is stored.
        ("SELECT DISTINCT @c + v FROM src", [20, 30, 40]),
        ("SELECT @c + v AS x FROM src GROUP BY x", [20, 30, 40]),
        (
            "SELECT @c UNION ALL SELECT @c UNION ALL SELECT @c",
            [10, 10, 10],
        ),
    ] {
        assert_eq!(
            stored(&mut s, &format!("INSERT INTO t (a) {insert}")),
            expected,
            "{insert}"
        );
    }
    assert_eq!(
        stored(&mut s, "INSERT INTO t SELECT NULL, x.v + @c FROM src x"),
        [20, 31, 42]
    );
    let star = "INSERT INTO t SELECT x.*, @c FROM (SELECT id + 100 FROM src) x";
    assert_eq!(stored(&mut s, star), [10, 11, 12]);
    let star = "INSERT INTO t SELECT @c * 1000, x.* FROM (SELECT v FROM src) x";
    run(&mut s, &["DELETE FROM t", "SET @c = 10", star]);
    assert_eq!(
        numbers(&mut s, "SELECT id FROM t ORDER BY id"),
        [10_000, 11_000, 12_000]
    );
}

/// Gives what `INSERT INTO t (id, a) SELECT <select>` has stored in the rows after the first 20 as
/// `id-20=a`. Every new row adds 100 to `@w`.
fn follows(session: &mut Session, select: &str) -> Result<String, rustsql::SqlError> {
    run(
        session,
        &[
            "DROP TRIGGER IF EXISTS tr",
            "DELETE FROM t",
            "INSERT INTO t VALUES (1, 1), (2, 2), (4, 4)",
            "CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW SET @w = IFNULL(@w, 0) + 100",
            "SET @w = NULL",
        ],
    );
    session.execute_one(&format!("INSERT INTO t (id, a) SELECT {select}"))?;
    let stored = rows(
        session,
        "SELECT CONCAT(id - 20, '=', IFNULL(a, 'NULL')) FROM t WHERE id > 20 ORDER BY id",
    );
    Ok(stored
        .iter()
        .map(|row| row[0].to_string())
        .collect::<Vec<_>>()
        .join(" "))
}

fn session_with_queried_tables() -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, SharedCatalog::new());
    run(
        &mut session,
        &[
            "SET sql_mode = 'STRICT_TRANS_TABLES'",
            "CREATE TABLE q (id INT PRIMARY KEY, a INT, k INT, KEY (k))",
            "INSERT INTO q VALUES (1, 1, 1), (2, 4, 1), (4, 3, 2), (5, 2, 3)",
            "CREATE TABLE r (id INT PRIMARY KEY, a INT)",
            "INSERT INTO r VALUES (1, 2), (2, 1), (4, 5), (5, 0)",
            "CREATE VIEW vq AS SELECT * FROM q",
            "CREATE TABLE t (id INT PRIMARY KEY, a VARCHAR(60))",
            "CREATE VIEW vt AS SELECT * FROM t",
        ],
    );
    session
}

/// A subquery that assigns a user variable, or reads one that the query assigns, runs again for each
/// row, in turn with the other parts of the value and with the triggers.
#[test]
fn a_subquery_that_assigns_runs_for_each_row() {
    let mut s = session_with_queried_tables();
    for (select, expected) in [
        (
            "q.id + 20, (SELECT COUNT(*) FROM r WHERE (@w := r.id)) + IFNULL(@w, 0) FROM q",
            "1=9 2=9 4=9 5=9",
        ),
        (
            "q.id + 20, IFNULL(@w, 0) + (SELECT COUNT(*) FROM r WHERE (@w := r.id)) FROM q",
            "1=4 2=109 4=109 5=109",
        ),
        (
            "q.id + 20, (SELECT COUNT(*) FROM (SELECT @w := r.id FROM r) d) + IFNULL(@w, 0) FROM q",
            "1=9 2=109 4=209 5=309",
        ),
        (
            "q.id + 20, CONCAT(@w := q.id, ':', (SELECT COUNT(*) FROM r WHERE r.id < @w)) FROM q",
            "1=1:0 2=2:1 4=4:2 5=5:3",
        ),
        (
            "q.id + 20, CONCAT((SELECT COUNT(*) FROM r WHERE r.id < IFNULL(@w, 3)), ':', @w := q.id) FROM q",
            "1=2:1 2=4:2 4=4:4 5=4:5",
        ),
    ] {
        let stored = follows(&mut s, select).unwrap_or_else(|e| panic!("{select}: {e}"));
        assert_eq!(stored, expected, "{select}");
    }
}

/// MySQL has the values that depend on the rows of a query in a temporary table before the first
/// trigger runs, if the rows go through one.
#[test]
fn a_value_in_a_temporary_table_does_not_follow_the_triggers() {
    let mut s = session_with_queried_tables();
    for (select, expected) in [
        // One row after the other.
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q",
            "1=0:1 2=100:2 4=200:4 5=300:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q ORDER BY q.a LIMIT 3",
            "1=0:1 4=200:4 5=100:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q JOIN r ON r.id = q.id",
            "1=0:1 2=100:2 4=200:4 5=300:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM vq q ORDER BY q.a DESC",
            "1=300:1 2=0:2 4=100:4 5=200:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM (SELECT DISTINCT id FROM q) q",
            "1=0:1 2=100:2 4=200:4 5=300:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q GROUP BY q.id ORDER BY q.a",
            "1=0:1 2=300:2 4=200:4 5=100:5",
        ),
        (
            "MIN(q.id) + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.k), ':', MAX(q.a)) FROM q GROUP BY q.k",
            "1=0:1:4 4=100:2:3 5=200:3:2",
        ),
        (
            "MIN(q.id) + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.k), ':', MAX(q.a)) FROM vq q GROUP BY q.k, q.id",
            "1=0:1:1 2=100:1:4 4=200:2:3 5=300:3:2",
        ),
        (
            "q.id + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.id), ':', ROW_NUMBER() OVER (ORDER BY q.id)) FROM q",
            "1=0:1:1 2=100:2:2 4=200:4:3 5=300:5:4",
        ),
        // The table that is written is read.
        (
            "t.id + 20, CONCAT(IFNULL(@w, 0), ':', t.id) FROM t",
            "1=0:1 2=0:2 4=0:4",
        ),
        (
            "v.id + 20, CONCAT(IFNULL(@w, 0), ':', v.id) FROM vt v",
            "1=0:1 2=0:2 4=0:4",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q WHERE q.id NOT IN (SELECT id + 7 FROM t)",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q ORDER BY q.id + (SELECT MAX(id) FROM t)",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "d.id + 20, CONCAT(IFNULL(@w, 0), ':', d.id) FROM (SELECT MAX(id) AS id FROM t GROUP BY id) d",
            "1=0:1 2=0:2 4=0:4",
        ),
        (
            "q.id + 20, CONCAT(q.id, ':', (SELECT COUNT(*) FROM t), ':', IFNULL(@w, 0)) FROM q",
            "1=1:3:0 2=2:3:0 4=4:3:0 5=5:3:0",
        ),
        // Other temporary tables.
        (
            "SQL_BUFFER_RESULT q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "DISTINCT q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q JOIN r ON r.id = q.id ORDER BY r.a",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q WHERE q.id IN (SELECT a FROM r) ORDER BY q.a",
            "1=0:1 2=0:2 5=0:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q ORDER BY RAND(1)",
            "1=0:1 2=0:2 4=0:4 5=0:5",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', q.id) FROM q GROUP BY q.k + 0",
            "1=0:1 4=0:4 5=0:5",
        ),
        (
            "MIN(q.id) + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.k), ':', MAX(q.a)) FROM q GROUP BY q.a",
            "1=0:1:1 2=0:1:4 4=0:2:3 5=0:3:2",
        ),
        (
            "MIN(q.id) + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.k), ':', MAX(q.a)) FROM q GROUP BY q.id, q.k",
            "1=0:1:1 2=0:1:4 4=0:2:3 5=0:3:2",
        ),
        (
            "MIN(q.id) + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.k), ':', MAX(q.a)) FROM q GROUP BY q.k ORDER BY MAX(q.a)",
            "1=0:1:4 4=0:2:3 5=0:3:2",
        ),
        (
            "q.id + 20, CONCAT(CONCAT(IFNULL(@w, 0), ':', q.id), ':', SUM(q.a) OVER ()) FROM q",
            "1=0:1:10 2=0:2:10 4=0:4:10 5=0:5:10",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', RANK() OVER (ORDER BY q.a)) FROM q ORDER BY q.id",
            "1=0:1 2=0:4 4=0:3 5=0:2",
        ),
        // These hold aggregates and windows, too.
        (
            "DISTINCT MIN(q.id) + 20, CONCAT(IFNULL(@w, 0), ':', COUNT(*)) FROM q GROUP BY q.k + 0",
            "1=0:2 4=0:1 5=0:1",
        ),
        (
            "DISTINCT q.id + 20, CONCAT(IFNULL(@w, 0), ':', ROW_NUMBER() OVER ()) FROM q",
            "1=0:1 2=0:2 4=0:3 5=0:4",
        ),
        (
            "SQL_BUFFER_RESULT q.id + 20, CONCAT(IFNULL(@w, 0), ':', COUNT(*) OVER ()) FROM q",
            "1=0:4 2=0:4 4=0:4 5=0:4",
        ),
        (
            "t.id + 20, CONCAT(IFNULL(@w, 0), ':', RANK() OVER (ORDER BY t.id)) FROM t",
            "1=0:1 2=0:2 4=0:3",
        ),
        (
            "MIN(q.id) + 20, CONCAT(IFNULL(@w, 0), ':', COUNT(*) OVER ()) FROM q GROUP BY q.k ORDER BY MIN(q.a)",
            "1=0:3 4=0:3 5=0:3",
        ),
        // What does not depend on the row is not in them.
        ("t.id + 20, IFNULL(@w, 0) FROM t", "1=0 2=100 4=200"),
        (
            "SQL_BUFFER_RESULT q.id + 20, @w FROM q",
            "1=NULL 2=100 4=200 5=300",
        ),
        (
            "DISTINCT q.id + 20, IFNULL(@w, 0) + (SELECT MAX(id) FROM r) FROM q",
            "1=5 2=105 4=205 5=305",
        ),
        (
            "q.id + 20, (SELECT IFNULL(@w, 0)) FROM q GROUP BY q.k + 0",
            "1=0 4=100 5=200",
        ),
        (
            "MIN(q.id) + 20, CONCAT(IFNULL(@w, 0), ':', MAX(q.a)) FROM q GROUP BY q.k + 0",
            "1=0:4 4=100:3 5=200:2",
        ),
        (
            "SQL_BUFFER_RESULT q.id + 20, ROW_COUNT() * 0 + IFNULL(@w, 0) FROM q",
            "1=0 2=100 4=200 5=300",
        ),
        // But this counts as if it did.
        (
            "SQL_BUFFER_RESULT q.id + 20, IFNULL(@w, 0) + LENGTH(UUID()) FROM q",
            "1=36 2=36 4=36 5=36",
        ),
        (
            "SQL_BUFFER_RESULT q.id + 20, (SELECT MAX(id) + IFNULL(@w, 0) FROM r) FROM q",
            "1=5 2=5 4=5 5=5",
        ),
        (
            "SQL_BUFFER_RESULT q.id + 20 + 0 * (@w := IFNULL(@w, 0) + 1), @w FROM q",
            "1=1 2=2 4=3 5=4",
        ),
        // Outside its select list a subquery reads a variable once.
        (
            "q.id + 20, (SELECT COUNT(*) FROM r WHERE r.id <= q.id + IFNULL(@w, 0)) FROM q",
            "1=1 2=2 4=3 5=4",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, 0), ':', EXISTS (SELECT 1 FROM r WHERE r.id = q.id AND @w IS NULL)) FROM q",
            "1=0:1 2=100:1 4=200:1 5=300:1",
        ),
        (
            "q.id + 20, (SELECT MAX(x) FROM (SELECT id + IFNULL(@w, 0) AS x FROM r) d) FROM q",
            "1=5 2=5 4=5 5=5",
        ),
        (
            "q.id + 20, (SELECT MAX(r.id) + IFNULL(@w, 0) FROM r WHERE r.id <= q.id) FROM q",
            "1=1 2=102 4=204 5=305",
        ),
        (
            "q.id + 20, (SELECT MAX(id) FROM r HAVING MAX(id) > IFNULL(@w, 0)) FROM q",
            "1=5 2=NULL 4=NULL 5=NULL",
        ),
    ] {
        let stored = follows(&mut s, select).unwrap_or_else(|e| panic!("{select}: {e}"));
        assert_eq!(stored, expected, "{select}");
    }
}

/// A query has the names and positions of its own select list, whatever its values need.
#[test]
fn a_late_value_adds_no_names_to_its_query() {
    let mut s = session_with_queried_tables();
    let named = "q.id + 20 a, IFNULL(@w, 0) + q.a FROM q ORDER BY a DESC";
    assert_eq!(follows(&mut s, named).unwrap(), "1=301 2=204 4=103 5=2");
    run(
        &mut s,
        &[
            "CREATE TABLE wide (id INT PRIMARY KEY, a INT, b INT)",
            "CREATE TRIGGER tw AFTER INSERT ON wide FOR EACH ROW SET @w = IFNULL(@w, 0) + 100",
            "SET @w = NULL",
            "INSERT INTO wide SELECT x.*, IFNULL(@w, 0) + x.id, x.* FROM (SELECT id FROM q) x",
        ],
    );
    assert_eq!(numbers(&mut s, "SELECT a FROM wide"), [1, 102, 204, 305]);
    let having = "q.id + 20, IFNULL(@w, 0) + q.a FROM q HAVING `IFNULL(@w, 0) + q.a` > 1";
    assert_eq!(follows(&mut s, having).unwrap(), "2=4 4=3 5=2");
    for (select, errno, message) in [
        (
            "q.id + 20, IFNULL(@w, 0) + q.a FROM q HAVING q.a > 1",
            1054,
            "Unknown column 'q.a' in 'having clause'",
        ),
        (
            "q.id + 20, IFNULL(@w, 0) + q.a FROM q HAVING a > 1",
            1054,
            "Unknown column 'a' in 'having clause'",
        ),
        (
            "q.id + 20, IFNULL(@w, 0) + q.a FROM q ORDER BY 3",
            1054,
            "Unknown column '3' in 'order clause'",
        ),
        (
            "q.id + 20, IFNULL(@w, 0) + q.a FROM q GROUP BY 3",
            1054,
            "Unknown column '3' in 'group statement'",
        ),
        (
            "d.*, IFNULL(@w, 0) + d.id FROM (SELECT id + 20 AS id FROM q) d ORDER BY 3",
            1054,
            "Unknown column '3' in 'order clause'",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w), q.a) FROM q WHERE q.id > 9",
            1582,
            "Incorrect parameter count in the call to native function 'IFNULL'",
        ),
        (
            "q.id + 20, CONCAT(IFNULL(@w, (SELECT nix FROM r)), q.a) FROM q WHERE q.id > 9",
            1054,
            "Unknown column 'nix' in 'field list'",
        ),
    ] {
        let err = follows(&mut s, select).unwrap_err();
        assert_eq!((err.errno, &*err.message), (errno, message), "{select}");
        assert_eq!(rows(&mut s, "SELECT @w"), [[Value::Null]], "{select}");
    }
}

/// What a late value reads of the row has the type of the column.
#[test]
fn a_late_value_reads_typed_columns() {
    let mut s = session_with_queried_tables();
    run(
        &mut s,
        &[
            "CREATE TABLE x (id INT PRIMARY KEY, z INT(6) ZEROFILL, e ENUM('x', 'b', 'c'),
             tm TIME(3), d DATE, b BIT(9), f FLOAT, n DECIMAL(9, 3))",
            "INSERT INTO x VALUES
             (21, 42, 'b', '10:11:12.5', '2020-02-03', b'101000001', 0.1, 2.5),
             (22, 7, 'c', '-1:00:00', '1999-12-31', b'10', 0.3, -0.125)",
        ],
    );
    for (select, expected) in [
        (
            "id, CONCAT_WS('/', @w, z, e, e + 0, tm, tm + 0, d) FROM x",
            "1=000042/b/2/10:11:12.500/101112.500/2020-02-03 \
             2=100/000007/c/3/-01:00:00.000/-10000.000/1999-12-31",
        ),
        (
            "id, CONCAT_WS('/', @w, HEX(b), b + 0, f, f + 0, n) FROM x",
            "1=141/321/0.1/0.10000000149011612/2.500 2=100/2/2/0.3/0.30000001192092896/-0.125",
        ),
        ("id, IF(@w IS NULL, z, z) FROM x", "1=42 2=7"),
        (
            "id, (SELECT CONCAT_WS('/', @w, z, e, e + 0, tm, d, f)) FROM x",
            "1=000042/b/2/10:11:12.500/2020-02-03/0.1 2=100/000007/c/3/-01:00:00.000/1999-12-31/0.3",
        ),
        (
            "id, (SELECT CONCAT_WS('/', @w, x.z, y.tm) FROM x AS y WHERE y.e = x.e) FROM x",
            "1=000042/10:11:12.500 2=100/000007/-01:00:00.000",
        ),
    ] {
        let stored = follows(&mut s, select).unwrap_or_else(|e| panic!("{select}: {e}"));
        assert_eq!(stored, expected, "{select}");
    }
    run(
        &mut s,
        &[
            "CREATE TABLE years (y YEAR)",
            "CREATE TRIGGER ty AFTER INSERT ON years FOR EACH ROW SET @w = 1",
        ],
    );
    let err = s.execute_one("INSERT INTO years SELECT IF(@w IS NULL, d, d) FROM x");
    assert_eq!(err.unwrap_err().errno, 1265);
}

/// Mistakes that do not depend on the values are found before a trigger runs, others only when
/// their row is reached.
#[test]
fn a_row_with_an_error_comes_after_the_triggers_of_the_rows_before() {
    let mut s = session();
    for (insert, errno, left) in [
        ("INSERT INTO t (a) VALUES (1), (nix)", 1054, 10),
        (
            "INSERT INTO t (a) VALUES (1), ((SELECT nix + @c FROM src))",
            1054,
            10,
        ),
        ("INSERT INTO t (a) VALUES (1), (1, 2)", 1136, 10),
        (
            "INSERT INTO t (a) SELECT @c, 1 FROM src WHERE id > 10",
            1136,
            10,
        ),
        ("INSERT INTO t (a) VALUES (1), ('x')", 1366, 11),
        (
            "INSERT INTO t (a) VALUES (@c), ((SELECT v + @c FROM src))",
            1242,
            11,
        ),
        (
            "INSERT INTO t (a) SELECT IF(id = 3, 'x', @c) FROM src",
            1366,
            12,
        ),
        (
            "INSERT INTO t VALUES (7, 1), (7, @c := @c + 100), (8, @c := 0)",
            1062,
            111,
        ),
    ] {
        run(&mut s, &["DELETE FROM t", "SET @c = 10"]);
        let err = s.execute_one(insert).unwrap_err();
        assert_eq!(err.errno, errno, "{insert}");
        assert_eq!(numbers(&mut s, "SELECT @c"), [left], "{insert}");
        assert!(rows(&mut s, "SELECT * FROM t").is_empty(), "{insert}");
    }
}

/// The new row gets an id that no row has, so the row with id 0 is not in its way.
#[test]
fn a_row_without_an_id_replaces_nothing() {
    let mut s = session();
    run(
        &mut s,
        &[
            "CREATE TABLE u (id INT AUTO_INCREMENT, a INT, UNIQUE KEY (id))",
            "CREATE TRIGGER gone AFTER DELETE ON u FOR EACH ROW SET @gone = OLD.id",
            "CREATE TRIGGER new_row BEFORE INSERT ON u FOR EACH ROW SET @new = NEW.id",
            "CREATE TRIGGER changed BEFORE UPDATE ON u FOR EACH ROW SET @changed = OLD.id",
            "SET sql_mode = CONCAT(@@sql_mode, ',NO_AUTO_VALUE_ON_ZERO')",
            "INSERT INTO u VALUES (0, 5)",
            "SET sql_mode = DEFAULT",
            "REPLACE INTO u (a) VALUES (6)",
            "REPLACE INTO u VALUES (0, 7), (NULL, 8)",
            "INSERT INTO u (a) VALUES (9) ON DUPLICATE KEY UPDATE a = 100",
            "INSERT INTO u VALUES (0, 10) ON DUPLICATE KEY UPDATE a = 100",
        ],
    );
    assert_eq!(
        numbers(&mut s, "SELECT a FROM u ORDER BY id"),
        [5, 6, 7, 8, 9, 10]
    );
    assert_eq!(
        rows(&mut s, "SELECT @gone, @changed"),
        [[Value::Null, Value::Null]]
    );
}

/// Every row and every trigger of a statement has the same time.
#[test]
fn now_is_one_time_for_a_statement_and_its_triggers() {
    let mut s = session();
    run(
        &mut s,
        &[
            "CREATE TABLE q (id INT PRIMARY KEY, at DATETIME(6), s INT)",
            "CREATE TABLE log (id INT PRIMARY KEY, at DATETIME(6))",
            "CREATE TRIGGER qi AFTER INSERT ON q FOR EACH ROW INSERT INTO log VALUES (NEW.id, NOW(6))",
            "CREATE TRIGGER qi2 AFTER INSERT ON q FOR EACH ROW SET @s = SLEEP(0.01)",
            "CREATE TRIGGER qu BEFORE UPDATE ON q FOR EACH ROW SET NEW.at = NOW(6), NEW.s = SLEEP(0.01)",
            "CREATE TRIGGER qd AFTER DELETE ON q FOR EACH ROW UPDATE log SET at = NOW(6) WHERE id = OLD.id AND SLEEP(0.01) = 0",
            "INSERT INTO q (id, at) VALUES (1, NOW(6)), (2, NOW(6)), (3, NOW(6))",
        ],
    );
    let times = "SELECT COUNT(DISTINCT at) FROM (SELECT at FROM q UNION ALL SELECT at FROM log) x";
    assert_eq!(numbers(&mut s, times), [1]);
    run(&mut s, &["UPDATE q SET at = NULL"]);
    assert_eq!(numbers(&mut s, "SELECT COUNT(DISTINCT at) FROM q"), [1]);
    assert_eq!(
        numbers(&mut s, times),
        [2],
        "a later statement has a later time"
    );
    run(&mut s, &["DELETE FROM q"]);
    assert_eq!(numbers(&mut s, "SELECT COUNT(DISTINCT at) FROM log"), [1]);
}

/// A trigger runs with the rights of its definer, but `USER()` is still the client.
#[test]
fn user_is_the_client_and_current_user_the_definer() {
    let accounts = AccountStore::new_in_memory("root", "Root#1234").unwrap();
    let catalog = SharedCatalog::new();
    let session = |user: &str, host: &str| {
        let config = SessionConfig {
            current_user: Some(user.to_owned()),
            current_host: host.to_owned(),
            database: Some("app".to_owned()),
            ..SessionConfig::default()
        };
        Session::with_shared_catalog(config, catalog.clone()).with_account_store(accounts.clone())
    };
    let mut root = session("root", "127.0.0.1");
    run(
        &mut root,
        &[
            "CREATE TABLE orders (id INT PRIMARY KEY)",
            "CREATE TABLE log (id INT, client VARCHAR(80), session VARCHAR(80), definer VARCHAR(80))",
            "CREATE TRIGGER second AFTER INSERT ON log FOR EACH ROW SET @client = USER()",
            "CREATE TRIGGER first AFTER INSERT ON orders FOR EACH ROW
             INSERT INTO log VALUES (NEW.id, USER(), SESSION_USER(), CURRENT_USER())",
            "CREATE USER 'app_u'@'%' IDENTIFIED BY 'App#12345'",
            "GRANT INSERT ON app.orders TO 'app_u'@'%'",
        ],
    );
    let mut client = session("app_u", "%");
    run(&mut client, &["INSERT INTO orders VALUES (1)"]);
    let text = |values: &[&str]| -> Vec<Value> {
        values
            .iter()
            .map(|v| Value::Text((*v).to_owned()))
            .collect()
    };
    assert_eq!(
        rows(&mut root, "SELECT client, session, definer FROM log"),
        [text(&["app_u@%", "app_u@%", "root@127.0.0.1"])]
    );
    assert_eq!(
        rows(&mut client, "SELECT @client, USER(), CURRENT_USER()"),
        [text(&["app_u@%", "app_u@%", "app_u@%"])]
    );
}

/// Runs `scenario` with the stack that a connection has.
fn on_connection_stack(scenario: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(scenario)
        .unwrap()
        .join()
        .unwrap();
}

/// As many triggers may fire each other as the stack takes, and one more is an error.
#[test]
fn a_long_chain_of_triggers_ends_before_the_stack_does() {
    const TABLES: usize = 170;
    on_connection_stack(|| {
        let mut s = session();
        run(&mut s, &["CREATE VIEW v AS SELECT MAX(id) AS id FROM src"]);
        for i in 0..TABLES {
            run(&mut s, &[&format!("CREATE TABLE c{i} (a INT, b INT)")]);
        }
        for i in 1..TABLES {
            // Something at every level that needs stack of its own.
            let sum = "1 + ".repeat(20);
            run(
                &mut s,
                &[&format!(
                    "CREATE TRIGGER t{i} BEFORE INSERT ON c{} FOR EACH ROW BEGIN IF NEW.a > 0 THEN \
                     INSERT INTO c{i} SELECT NEW.a + 1, {sum} (SELECT id FROM v) FROM src WHERE id = 1; \
                     END IF; END",
                    i - 1
                )],
            );
        }
        let first = TABLES - 100;
        run(&mut s, &[&format!("INSERT INTO c{first} VALUES (1, 1)")]);
        let last = format!("SELECT a FROM c{}", TABLES - 1);
        assert_eq!(numbers(&mut s, &last), [100]);

        let err = s.execute_one("INSERT INTO c0 VALUES (1, 1)").unwrap_err();
        assert_eq!(err.errno, 1436, "{err}");
        assert_eq!(numbers(&mut s, &last), [100], "nothing of it is left");
        run(
            &mut s,
            &["SELECT 1", &format!("INSERT INTO c{first} VALUES (1, 1)")],
        );
        assert_eq!(numbers(&mut s, &last), [100, 100]);
    });
}
