//! Rows that an index range finds are read in the order of the table, and come in the order of the
//! index.

use rustsql::{QueryOutput, Session, Value};

fn exec(s: &mut Session, sql: &str) {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows,
        other => panic!("{sql}: {other:?}"),
    }
}

#[test]
fn an_index_range_gives_its_rows_in_the_order_of_the_index() {
    for key in ["id INT PRIMARY KEY", "id INT", "id VARCHAR(12) PRIMARY KEY"] {
        let mut s = Session::new();
        exec(
            &mut s,
            &format!("CREATE TABLE t ({key}, p INT, q INT, pad VARCHAR(200), KEY (p))"),
        );
        // A step that is prime to the number of rows scatters the prices over the table.
        for part in 0..10 {
            let values: Vec<String> = (part * 400..(part + 1) * 400)
                .map(|i| {
                    format!(
                        "({i}, {}, {}, REPEAT('x', {}))",
                        i * 1777 % 4000,
                        i % 7,
                        i % 190
                    )
                })
                .collect();
            exec(
                &mut s,
                &format!("INSERT INTO t VALUES {}", values.join(",")),
            );
        }
        for (filter, limit) in [
            ("p BETWEEN 500 AND 3000", ""),
            ("p BETWEEN 500 AND 3000 AND q = 3", ""),
            ("p BETWEEN 500 AND 3000 AND q = 3", " LIMIT 5"),
            ("p BETWEEN 500 AND 3000 AND q = 3", " LIMIT 150"),
            ("p BETWEEN 500 AND 3000 AND q = 9", " LIMIT 5"),
            ("p BETWEEN 500 AND 3000", " LIMIT 100"),
            ("p BETWEEN 500 AND 3000", " LIMIT 0"),
        ] {
            let select = format!(
                "SELECT id, p, q, pad FROM t FORCE INDEX (p) WHERE {filter} ORDER BY p{limit}"
            );
            let found = rows(&mut s, &select);
            let plain = format!(
                "SELECT id, p, q, pad FROM t IGNORE INDEX (p) WHERE {filter} ORDER BY p{limit}"
            );
            assert_eq!(found, rows(&mut s, &plain), "{key}: {select}");
        }
    }
}

#[test]
fn a_union_keeps_rows_that_only_look_equal_in_one_operand() {
    let mut s = Session::new();
    exec(
        &mut s,
        "CREATE TABLE u (a INT, s VARCHAR(5) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec(
        &mut s,
        "INSERT INTO u VALUES (1, 'a'), (1, 'A'), (2, 'b'), (NULL, NULL), (NULL, 'a')",
    );
    for (sql, count) in [
        ("SELECT a FROM u UNION SELECT a + 1 FROM u", 4),
        (
            "SELECT a FROM u UNION ALL SELECT a FROM u UNION SELECT 1",
            3,
        ),
        (
            "SELECT a FROM u UNION SELECT 1 UNION ALL SELECT a FROM u",
            8,
        ),
        ("SELECT s FROM u UNION SELECT s FROM u", 3),
        ("SELECT s FROM u UNION SELECT 'A' COLLATE utf8mb4_bin", 4),
    ] {
        assert_eq!(rows(&mut s, sql).len(), count, "{sql}");
    }
}
