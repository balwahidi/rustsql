//! `ORDER BY` gives the order that the values have, whichever way the rows are sorted: in memory,
//! through a file, or only the first ones of them.

use std::cmp::Ordering;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_sort_{name}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn catalog(dir: &TempDir) -> SharedCatalog {
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    exec(&mut s, "CREATE DATABASE IF NOT EXISTS app");
    sc
}

fn session(sc: &SharedCatalog, sort_buffer_size: usize) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
        sort_buffer_size,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn exec(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{} {}: {sql}", e.errno, e.message))
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows
}

fn ids(s: &mut Session, sql: &str) -> Vec<i64> {
    rows(s, sql)
        .iter()
        .map(|row| row[0].to_string().parse().unwrap())
        .collect()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// A row as the test knows it.
struct Row {
    id: i64,
    n: Option<i64>,
    text: Option<String>,
    cents: Option<i64>,
    long: String,
}

/// What `utf8mb4_0900_ai_ci` makes of the letters used here.
fn folded(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'é' | 'É' => 'e',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

fn table(sc: &SharedCatalog, count: u64, long: usize) -> Vec<Row> {
    let mut s = session(sc, 262_144);
    exec(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, n INT, s VARCHAR(20) COLLATE utf8mb4_0900_ai_ci, \
         d DECIMAL(10,2), l VARCHAR(900) COLLATE utf8mb4_bin)",
    );
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let letters = ['a', 'A', 'b', 'e', 'é', 'É', 'E', 'z'];
    let table: Vec<Row> = (0..count)
        .map(|i| Row {
            // The order of arrival is not the order of the keys.
            id: ((i * 7919) % count) as i64,
            n: (rng.below(9) > 0).then(|| rng.below(40) as i64 - 20),
            text: (rng.below(9) > 0).then(|| {
                (0..rng.below(4))
                    .map(|_| letters[rng.below(8) as usize])
                    .collect()
            }),
            cents: (rng.below(9) > 0).then(|| rng.below(600) as i64 - 300),
            long: format!("{}{}", "x".repeat(long), rng.below(500)),
        })
        .collect();
    for chunk in table.chunks(500) {
        let values: Vec<String> = chunk
            .iter()
            .map(|r| {
                let n = r.n.map_or("NULL".to_owned(), |n| n.to_string());
                let text = r
                    .text
                    .as_ref()
                    .map_or("NULL".to_owned(), |t| format!("'{t}'"));
                let d = r.cents.map_or("NULL".to_owned(), |c| format!("{c} / 100"));
                format!("({}, {n}, {text}, {d}, '{}')", r.id, r.long)
            })
            .collect();
        exec(
            &mut s,
            &format!("INSERT INTO t VALUES {}", values.join(",")),
        );
    }
    let mut table = table;
    table.sort_by_key(|r| r.id);
    table
}

type Compare = fn(&Row, &Row) -> Ordering;

/// Terms of an `ORDER BY` with what they mean.
const ITEMS: [(&str, Compare); 8] = [
    ("n", |a, b| a.n.cmp(&b.n)),
    ("n DESC", |a, b| b.n.cmp(&a.n)),
    ("s", |a, b| {
        a.text
            .as_deref()
            .map(folded)
            .cmp(&b.text.as_deref().map(folded))
    }),
    ("s DESC", |a, b| {
        b.text
            .as_deref()
            .map(folded)
            .cmp(&a.text.as_deref().map(folded))
    }),
    ("d", |a, b| a.cents.cmp(&b.cents)),
    ("d DESC", |a, b| b.cents.cmp(&a.cents)),
    ("l", |a, b| a.long.cmp(&b.long)),
    // An expression, whose digits are not all shown.
    ("d / 7 DESC", |a, b| b.cents.cmp(&a.cents)),
];

#[test]
fn rows_come_in_the_order_of_their_values() {
    let dir = TempDir::new("order");
    let sc = catalog(&dir);
    let table = table(&sc, 2_500, 30);
    let limits = [
        ("", 0, usize::MAX),
        (" LIMIT 10", 0, 10),
        (" LIMIT 25 OFFSET 40", 40, 25),
        (" LIMIT 900 OFFSET 3", 3, 900),
        (" LIMIT 7 OFFSET 2495", 2495, 7),
        (" LIMIT 5 OFFSET 9000", 9000, 5),
    ];
    let mut rng = Rng(77);
    for sort_buffer_size in [32_768, 262_144, 64 << 20] {
        let mut s = session(&sc, sort_buffer_size);
        for first in 0..ITEMS.len() {
            for second in [None, Some(rng.below(ITEMS.len() as u64) as usize)] {
                let terms: Vec<_> = std::iter::once(first)
                    .chain(second)
                    .map(|i| ITEMS[i])
                    .collect();
                let order: Vec<&str> = terms.iter().map(|t| t.0).collect();
                let order = order.join(", ");
                for (filter, passes) in [
                    ("", (|_| true) as fn(&Row) -> bool),
                    (" WHERE n > -5", |r| r.n > Some(-5)),
                ] {
                    let mut expected: Vec<&Row> = table.iter().filter(|r| passes(r)).collect();
                    // Rows with equal values keep the order of the primary key.
                    expected.sort_by(|a, b| {
                        terms
                            .iter()
                            .fold(Ordering::Equal, |so_far, t| so_far.then_with(|| t.1(a, b)))
                    });
                    let expected: Vec<i64> = expected.iter().map(|r| r.id).collect();
                    for (limit, skip, take) in limits {
                        let wanted: Vec<i64> =
                            expected.iter().copied().skip(skip).take(take).collect();
                        // Columns only, an expression that can fail, and a derived table.
                        for query in [
                            format!("SELECT id, l FROM t{filter} ORDER BY {order}{limit}"),
                            format!("SELECT id, n + 1 FROM t{filter} ORDER BY {order}{limit}"),
                            format!(
                                "SELECT id FROM (SELECT id, n, s, d, l FROM t{filter}) x \
                                 ORDER BY {order}{limit}"
                            ),
                        ] {
                            assert_eq!(
                                ids(&mut s, &query),
                                wanted,
                                "{query} with a sort buffer of {sort_buffer_size}"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// More sorted runs than are merged at once.
#[test]
fn many_runs_are_merged_in_steps() {
    let dir = TempDir::new("runs");
    let sc = catalog(&dir);
    let mut table = table(&sc, 5_000, 800);
    table.sort_by(|a, b| b.long.cmp(&a.long).then(a.n.cmp(&b.n)));
    let expected: Vec<i64> = table.iter().map(|r| r.id).collect();
    let mut s = session(&sc, 32_768);
    let merges = |s: &mut Session| -> u64 {
        let status = rows(s, "SHOW SESSION STATUS LIKE 'Sort_merge_passes'");
        status[0][1].to_string().parse().unwrap()
    };
    let before = merges(&mut s);
    assert_eq!(ids(&mut s, "SELECT id FROM t ORDER BY l DESC, n"), expected);
    assert!(merges(&mut s) - before > 2, "not merged in steps");
    // Stopping early gives the beginning of the same order.
    assert_eq!(
        ids(&mut s, "SELECT id FROM t ORDER BY l DESC, n LIMIT 3000"),
        expected[..3000]
    );
}

/// `EXPLAIN ANALYZE` counts all rows that were read, although few of them leave the scan.
#[test]
fn a_limit_does_not_change_the_rows_that_are_counted() {
    let dir = TempDir::new("count");
    let sc = catalog(&dir);
    table(&sc, 2_500, 10);
    let mut s = session(&sc, 262_144);
    let plan = rows(
        &mut s,
        "EXPLAIN ANALYZE SELECT id FROM t ORDER BY n, id LIMIT 5",
    )[0][0]
        .to_string();
    assert!(plan.contains("Top-K"), "{plan}");
    assert!(plan.contains("rows=2500"), "{plan}");
}

/// Values of different kinds have no common binary form.
#[test]
fn mixed_kinds_are_still_sorted() {
    let dir = TempDir::new("mixed");
    let sc = catalog(&dir);
    let mut s = session(&sc, 262_144);
    exec(&mut s, "CREATE TABLE j (id INT PRIMARY KEY, v JSON)");
    exec(
        &mut s,
        "INSERT INTO j VALUES (1, '3'), (2, '\"b\"'), (3, NULL), (4, '1.5'), (5, '\"a\"'), (6, '2')",
    );
    assert_eq!(
        ids(&mut s, "SELECT id FROM j ORDER BY v"),
        [3, 4, 6, 1, 5, 2]
    );
    assert_eq!(
        ids(&mut s, "SELECT id FROM j ORDER BY v DESC LIMIT 2"),
        [2, 5]
    );
}

/// Window functions number the rows of each partition in the order of the values.
#[test]
fn windows_follow_the_order_of_their_values() {
    let dir = TempDir::new("windows");
    let sc = catalog(&dir);
    let table = table(&sc, 1_500, 5);
    let mut s = session(&sc, 32_768);
    let partitions: [(&str, Compare); 5] = [
        ("s", ITEMS[2].1),
        ("n", ITEMS[0].1),
        ("d, s", |a, b| {
            ITEMS[4].1(a, b).then_with(|| ITEMS[2].1(a, b))
        }),
        // Not a column.
        ("n + 0", ITEMS[0].1),
        ("LOWER(s)", ITEMS[2].1),
    ];
    for (partition, by_partition) in partitions {
        for (order, by_order) in ITEMS {
            let mut sorted: Vec<&Row> = table.iter().collect();
            sorted.sort_by(|a, b| by_partition(a, b).then_with(|| by_order(a, b)));
            let mut expected = vec![(0, 0, 0); table.len()];
            let (mut number, mut rank, mut dense) = (0, 0, 0);
            for (i, row) in sorted.iter().enumerate() {
                let before = i.checked_sub(1).map(|i| sorted[i]);
                if before.is_none_or(|b| by_partition(b, row).is_ne()) {
                    (number, rank, dense) = (1, 1, 1);
                } else {
                    number += 1;
                    if before.is_some_and(|b| by_order(b, row).is_ne()) {
                        rank = number;
                        dense += 1;
                    }
                }
                expected[row.id as usize] = (number, rank, dense);
            }
            let over = format!("OVER (PARTITION BY {partition} ORDER BY {order})");
            let sql = format!(
                "SELECT id, ROW_NUMBER() {over}, RANK() {over}, DENSE_RANK() {over} FROM t \
                 ORDER BY id"
            );
            let found: Vec<(i64, i64, i64)> = rows(&mut s, &sql)
                .iter()
                .map(|row| {
                    let n = |i: usize| row[i].to_string().parse().unwrap();
                    (n(1), n(2), n(3))
                })
                .collect();
            assert_eq!(found, expected, "{sql}");
        }
    }
}
