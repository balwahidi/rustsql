//! Audit: a join with a `LIMIT` reads no more than its first rows need, and gives the same rows as
//! reading everything.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rustsql_first_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn exec(s: &mut Session, sql: &str) {
    match s.execute_one(sql) {
        Ok(QueryOutput::Exec { .. }) => {}
        other => panic!("expected success for `{sql}`, got {other:?}"),
    }
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<String>> {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|v| match v {
                        Value::Null => "NULL".to_owned(),
                        other => other.to_string(),
                    })
                    .collect()
            })
            .collect(),
        other => panic!("expected rows for `{sql}`, got {other:?}"),
    }
}

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

const ORDERS: usize = 6000;

/// `users(id, email, grp, note)` with 300 rows, `items(id, cat, price)` with 200 rows of which 20
/// are in no order, and `orders(id, user_id, item_id, day, status, note)`. Some orders have no
/// user, `day` and `status` have ties and NULLs.
fn load(s: &mut Session) {
    for sql in [
        "CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(40) NOT NULL, grp INT, note VARCHAR(40), \
         UNIQUE KEY (email), KEY (grp))",
        "CREATE TABLE items (id INT PRIMARY KEY, cat INT, price INT)",
        "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT, item_id INT NOT NULL, day INT, \
         status VARCHAR(10), note VARCHAR(40), KEY k_user (user_id), KEY k_item (item_id), \
         KEY k_day (day, status))",
    ] {
        exec(s, sql);
    }
    let users: Vec<String> = (1..=300)
        .map(|i| format!("({i}, 'u{i:03}@x', {}, 'note {i}')", i % 7))
        .collect();
    exec(s, &format!("INSERT INTO users VALUES {}", users.join(",")));
    let items: Vec<String> = (1..=200)
        .map(|i| format!("({i}, {}, {})", i % 5, (i * 37) % 100))
        .collect();
    exec(s, &format!("INSERT INTO items VALUES {}", items.join(",")));
    let orders: Vec<String> = (1..=ORDERS).map(order).collect();
    for chunk in orders.chunks(1000) {
        exec(s, &format!("INSERT INTO orders VALUES {}", chunk.join(",")));
    }
}

fn order(i: usize) -> String {
    let user = match i % 11 {
        0 => "NULL".to_owned(),
        _ => ((i * 7919) % 300 + 1).to_string(),
    };
    let day = match i % 13 {
        0 => "NULL".to_owned(),
        _ => ((i * 31) % 90).to_string(),
    };
    let status = ["'new'", "'paid'", "NULL", "'sent'"][(i * 5) % 4];
    let item = (i * 104_729) % 180 + 1;
    format!("({i}, {user}, {item}, {day}, {status}, 'order {i}')")
}

/// Queries, and how many of the last select items are the sort key.
const QUERIES: &[(&str, usize)] = &[
    (
        "SELECT i.price, u.email, o.id FROM orders o JOIN items i ON i.id = o.item_id \
         JOIN users u ON u.id = o.user_id ORDER BY o.id DESC",
        1,
    ),
    (
        "SELECT i.price, o.id FROM orders o JOIN items i ON i.id = o.item_id \
         WHERE o.user_id = 17 ORDER BY o.id DESC",
        1,
    ),
    (
        "SELECT u.email, o.id, o.day FROM orders o JOIN users u ON u.id = o.user_id \
         ORDER BY o.day",
        1,
    ),
    (
        "SELECT o.id, i.cat, o.day, o.status FROM orders o JOIN items i ON i.id = o.item_id \
         WHERE o.day BETWEEN 10 AND 40 ORDER BY o.day DESC, o.status DESC",
        2,
    ),
    // The table that has the order is not the first one that is written.
    (
        "SELECT i.cat, u.email, o.id FROM items i JOIN orders o ON o.item_id = i.id \
         JOIN users u ON u.id = o.user_id ORDER BY o.id",
        1,
    ),
    (
        "SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY u.email",
        1,
    ),
    // More than one row for each row of the first table.
    (
        "SELECT o.id, u.id FROM users u JOIN orders o ON o.user_id = u.id ORDER BY u.id",
        1,
    ),
    // Outer joins and anti joins.
    (
        "SELECT u.email, o.id FROM orders o LEFT JOIN users u ON u.id = o.user_id ORDER BY o.id",
        1,
    ),
    (
        "SELECT u.email, o.id FROM orders o LEFT JOIN users u ON u.id = o.user_id AND u.grp = 3 \
         ORDER BY o.id DESC",
        1,
    ),
    (
        "SELECT i.price, i.id FROM items i LEFT JOIN orders o ON o.item_id = i.id \
         WHERE o.id IS NULL ORDER BY i.id",
        1,
    ),
    // Conditions that few or no rows of the first table or of another one meet.
    (
        "SELECT i.price, o.id FROM orders o JOIN items i ON i.id = o.item_id \
         WHERE i.price = 37 ORDER BY o.id",
        1,
    ),
    (
        "SELECT i.price, o.id FROM orders o JOIN items i ON i.id = o.item_id \
         WHERE o.note = 'order 5990' ORDER BY o.id",
        1,
    ),
    (
        "SELECT i.price, o.id FROM orders o JOIN items i ON i.id = o.item_id \
         WHERE o.note = 'none' AND i.price > 5 ORDER BY o.id DESC",
        1,
    ),
    (
        "SELECT u.note, o.id FROM orders o JOIN users u ON u.id = o.user_id \
         WHERE u.email = 'u018@x' ORDER BY o.id DESC",
        1,
    ),
    (
        "SELECT u.note, o.id FROM orders o JOIN users u ON u.id = o.user_id \
         WHERE u.grp = 2 ORDER BY o.id DESC",
        1,
    ),
    // Without an index for the join, and with a condition on both tables.
    (
        "SELECT i.id, o.id FROM orders o JOIN items i ON i.price = o.day AND i.cat < 3 \
         ORDER BY o.id",
        1,
    ),
    (
        "SELECT i.id, o.id FROM orders o JOIN items i ON i.id = o.item_id AND i.price > o.day \
         ORDER BY o.id DESC",
        1,
    ),
    // A subquery in the select list, and expressions.
    (
        "SELECT (SELECT COUNT(*) FROM items x WHERE x.cat = i.cat), UPPER(u.email), o.id \
         FROM orders o JOIN items i ON i.id = o.item_id JOIN users u ON u.id = o.user_id \
         ORDER BY o.id DESC",
        1,
    ),
    // No order at all.
    (
        "SELECT o.id, i.price FROM orders o JOIN items i ON i.id = o.item_id",
        0,
    ),
    (
        "SELECT i.id, o.id FROM items i LEFT JOIN orders o ON o.item_id = i.id WHERE i.price > 50",
        0,
    ),
];

/// The rows of a `LIMIT` are rows of the whole result, and those that the order puts first.
fn check(s: &mut Session, when: &str) {
    for &(sql, keys) in QUERIES {
        s.config_mut().force_full_scan = true;
        let all = rows(s, sql);
        s.config_mut().force_full_scan = false;
        let mut left: HashMap<&[String], usize> = HashMap::new();
        for row in &all {
            *left.entry(row).or_default() += 1;
        }
        for (offset, count) in [
            (0, 1),
            (0, 20),
            (7, 13),
            (50, 100),
            (5000, 300),
            (0, 100_000),
        ] {
            let limited = format!("{sql} LIMIT {offset}, {count}");
            let found = rows(s, &limited);
            let expected = all.iter().skip(offset).take(count);
            assert_eq!(found.len(), expected.clone().count(), "{when}: {limited}");
            let mut left = left.clone();
            for (row, expected) in found.iter().zip(expected) {
                let at = row.len() - keys;
                assert_eq!(row[at..], expected[at..], "{when}: {limited}");
                let more = left.get_mut(row.as_slice());
                match more {
                    Some(n) if *n > 0 => *n -= 1,
                    _ => panic!("{when}: {limited}: row {row:?} is not in the result"),
                }
            }
        }
    }
}

#[test]
fn the_first_rows_are_those_of_the_whole_result() {
    let mut s = Session::new();
    load(&mut s);
    check(&mut s, "in memory");

    let dir = TempDir::new("rows");
    let sc = SharedCatalog::open(&dir.0).unwrap();
    exec(
        &mut Session::with_shared_catalog(SessionConfig::default(), sc.clone()),
        "CREATE DATABASE app",
    );
    let mut s = session(&sc);
    load(&mut s);
    check(&mut s, "stored");
    let analyzed = "ANALYZE TABLE users, items, orders";
    assert_eq!(rows(&mut s, analyzed).len(), 3);
    check(&mut s, "analyzed");
}

#[test]
fn an_open_transaction_sees_its_own_view() {
    let dir = TempDir::new("view");
    let sc = SharedCatalog::open(&dir.0).unwrap();
    exec(
        &mut Session::with_shared_catalog(SessionConfig::default(), sc.clone()),
        "CREATE DATABASE app",
    );
    let mut reader = session(&sc);
    load(&mut reader);
    exec(&mut reader, "BEGIN");
    let before = rows(&mut reader, &format!("{} LIMIT 20", QUERIES[0].0));

    let mut writer = session(&sc);
    for sql in [
        "DELETE FROM orders WHERE id > 5990 OR id < 10",
        "UPDATE orders SET day = 1, user_id = 5 WHERE id BETWEEN 5900 AND 5950",
        "INSERT INTO orders VALUES (7001, 3, 4, 0, 'new', 'later')",
        "UPDATE items SET price = price + 1000 WHERE id < 100",
        "DELETE FROM users WHERE id > 250",
    ] {
        exec(&mut writer, sql);
    }
    assert_eq!(
        rows(&mut reader, &format!("{} LIMIT 20", QUERIES[0].0)),
        before
    );
    check(&mut reader, "older snapshot");
    check(&mut writer, "newest rows");

    // And its own changes on top.
    for sql in [
        "INSERT INTO orders VALUES (8001, 9, 9, 5, 'mine', 'mine'), (0, 10, 10, NULL, NULL, 'mine')",
        "DELETE FROM orders WHERE id BETWEEN 5500 AND 5600",
        "UPDATE orders SET day = 89, item_id = 11 WHERE id BETWEEN 5700 AND 5710",
        "UPDATE users SET email = CONCAT('a', id) WHERE id < 20",
    ] {
        exec(&mut reader, sql);
    }
    check(&mut reader, "own changes");
    exec(&mut reader, "ROLLBACK");
    check(&mut reader, "after the rollback");
}

/// Rows that `EXPLAIN ANALYZE` says were read from a table.
fn rows_read(s: &mut Session, sql: &str, table: &str) -> u64 {
    let tree = rows(s, &format!("EXPLAIN ANALYZE {sql}"))
        .remove(0)
        .remove(0);
    let line = tree
        .lines()
        .find(|l| l.contains(&format!(" on {table}")))
        .unwrap_or_else(|| panic!("no read of {table} in {tree}"));
    let actual = &line[line.find("actual time").expect("actual figures")..];
    let number = |name: &str| -> u64 {
        let at = actual.find(name).expect("a figure") + name.len();
        let digits: String = actual[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().expect("a number")
    };
    number("rows=") * number("loops=")
}

#[test]
fn only_the_rows_that_are_needed_are_read() {
    let dir = TempDir::new("reads");
    let sc = SharedCatalog::open(&dir.0).unwrap();
    exec(
        &mut Session::with_shared_catalog(SessionConfig::default(), sc.clone()),
        "CREATE DATABASE app",
    );
    let mut s = session(&sc);
    load(&mut s);
    for (sql, most) in [
        (QUERIES[0].0, 100),
        (QUERIES[1].0, 40),
        (QUERIES[2].0, 100),
        (QUERIES[4].0, 100),
        (QUERIES[18].0, 100),
    ] {
        let sql = format!("{sql} LIMIT 20");
        let read = rows_read(&mut s, &sql, "o");
        assert!(read <= most, "{sql}: {read} orders were read");
        let read = rows_read(&mut s, &sql, if sql.contains(" i ") { "i" } else { "u" });
        assert!(read <= most, "{sql}: {read} other rows were read");
    }
}

/// `type`, `key` and `Extra` of each `EXPLAIN` row.
fn explained(s: &mut Session, sql: &str) -> Vec<String> {
    rows(s, &format!("EXPLAIN {sql}"))
        .into_iter()
        .map(|row| {
            [&row[2], &row[4], &row[6], &row[11]]
                .map(String::as_str)
                .join(" ")
        })
        .collect()
}

#[test]
fn explain_shows_which_table_comes_first_and_how() {
    let mut s = Session::new();
    load(&mut s);
    let first = "o index PRIMARY Backward index scan";
    assert_eq!(
        explained(&mut s, &format!("{} LIMIT 20", QUERIES[0].0)),
        [first, "i eq_ref PRIMARY NULL", "u eq_ref PRIMARY NULL"]
    );
    // Without a limit everything is read and sorted.
    let all = explained(&mut s, QUERIES[0].0);
    assert!(all[0].contains("Using filesort"), "{all:?}");
    // One user by a unique key: that user's few orders are read and sorted.
    let few = explained(&mut s, &format!("{} LIMIT 20", QUERIES[13].0));
    assert!(few.iter().all(|row| !row.contains("index scan")), "{few:?}");
    // The table that has the order goes first, wherever it is written.
    let moved = explained(&mut s, &format!("{} LIMIT 20", QUERIES[4].0));
    assert!(moved[0].starts_with("o index PRIMARY"), "{moved:?}");
    assert!(
        moved[1..].iter().all(|row| row.contains("eq_ref PRIMARY")),
        "{moved:?}"
    );
}
