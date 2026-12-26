//! Correlated subqueries run through an index or a hash table, with the same results as running the
//! subquery from scratch for every outer row.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_subq_{}_{nanos}_{seq}",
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

fn session(sc: &SharedCatalog, force_full_scan: bool) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
        force_full_scan,
        ..SessionConfig::default()
    };
    Session::with_shared_catalog(config, sc.clone())
}

fn exec(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows
}

/// Outcome of a statement as text, to compare two servers.
fn outcome(s: &mut Session, sql: &str) -> String {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => format!("{rows:?}"),
        Ok(other) => format!("{other:?}"),
        Err(e) => format!("error {}", e.errno),
    }
}

/// Tables with NULL keys, unsigned, text and decimal keys, with and without indexes.
fn setup(s: &mut Session, outer: i64, inner: i64) {
    exec(
        s,
        "CREATE TABLE o (id INT PRIMARY KEY, k INT, u INT UNSIGNED, code VARCHAR(10), \
         amount DECIMAL(8,2), day DATE)",
    );
    exec(
        s,
        "CREATE TABLE i (id INT PRIMARY KEY, k BIGINT, u BIGINT UNSIGNED, code VARCHAR(20), \
         amount DECIMAL(10,3), v INT, day DATETIME, KEY kk (k), KEY ku (u, v))",
    );
    exec(
        s,
        "CREATE TABLE p (a INT, b INT, n INT, PRIMARY KEY (a, b))",
    );
    exec(s, "CREATE TABLE d (id INT PRIMARY KEY, title VARCHAR(20))");
    let null_or = |cond: bool, v: String| if cond { "NULL".to_owned() } else { v };
    let mut insert = |table: &str, rows: Vec<String>| {
        for chunk in rows.chunks(500) {
            exec(
                s,
                &format!("INSERT INTO {table} VALUES {}", chunk.join(",")),
            );
        }
    };
    insert(
        "o",
        (0..outer)
            .map(|n| {
                format!(
                    "({n},{},{},'{}{}',{}.50,'2026-01-{:02}')",
                    null_or(n % 13 == 0, (n % 60).to_string()),
                    n % 45,
                    if n % 2 == 0 { "c" } else { "C" },
                    n % 40,
                    n % 25,
                    n % 28 + 1
                )
            })
            .collect(),
    );
    insert(
        "i",
        (0..inner)
            .map(|n| {
                format!(
                    "({n},{},{},'c{}',{}.500,{},'2026-01-{:02} 00:00:0{}')",
                    null_or(n % 17 == 0, (n % 70).to_string()),
                    n % 50,
                    n % 37,
                    n % 30,
                    null_or(n % 11 == 0, (n % 9).to_string()),
                    n % 28 + 1,
                    n % 2
                )
            })
            .collect(),
    );
    insert(
        "p",
        (0..200)
            .map(|n| format!("({},{},{n})", n / 10, n % 10))
            .collect(),
    );
    insert("d", (0..50).map(|n| format!("({n},'t{n}')")).collect());
}

const QUERIES: &[&str] = &[
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k) ORDER BY id",
    "SELECT id FROM o WHERE NOT EXISTS (SELECT * FROM i WHERE i.k = o.k AND i.v > 5) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.code = o.code AND i.v = 3) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE o.k = i.k AND i.id <> o.id AND i.v < o.u) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT COUNT(*) FROM i WHERE i.k = o.k AND i.v = 77) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k LIMIT 1) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k LIMIT 0) ORDER BY id",
    "SELECT id, (SELECT COUNT(*) FROM i WHERE i.k = o.k) c FROM o ORDER BY id",
    "SELECT id, (SELECT SUM(i.v) FROM i WHERE i.u = o.u) c FROM o ORDER BY id",
    "SELECT id, (SELECT COALESCE(SUM(v), -1) FROM i WHERE i.k = o.k AND v > 6) c FROM o ORDER BY id",
    "SELECT id, (SELECT MAX(i.amount) FROM i WHERE i.amount = o.amount) c FROM o ORDER BY id",
    "SELECT id, (SELECT MIN(i.id) + o.id FROM i WHERE i.code = o.code) c FROM o ORDER BY id",
    "SELECT id, (SELECT title FROM d WHERE d.id = o.k) t FROM o ORDER BY id",
    "SELECT id, (SELECT v FROM i WHERE i.k = o.k) t FROM o ORDER BY id",
    "SELECT id, (SELECT i.id FROM i WHERE i.k = o.k ORDER BY i.v DESC, i.id LIMIT 1) t FROM o ORDER BY id",
    "SELECT id, (SELECT i.v AS id FROM i WHERE i.k = o.k ORDER BY id LIMIT 1) t FROM o ORDER BY id",
    "SELECT id, (SELECT n FROM p WHERE p.a = o.k AND p.b = o.u) t FROM o ORDER BY id",
    "SELECT id, (SELECT SUM(n) FROM p WHERE p.a = o.k) t FROM o ORDER BY id",
    "SELECT id FROM o WHERE k IN (SELECT i.v FROM i WHERE i.k = o.u) ORDER BY id",
    "SELECT id FROM o WHERE k NOT IN (SELECT i.v FROM i WHERE i.k = o.u AND i.v IS NOT NULL) ORDER BY id",
    "SELECT id FROM o WHERE k NOT IN (SELECT i.v FROM i WHERE i.code = o.code) ORDER BY id",
    "SELECT id FROM o WHERE k > ALL (SELECT i.v FROM i WHERE i.k = o.k) ORDER BY id",
    "SELECT id FROM o WHERE k = ANY (SELECT DISTINCT i.v FROM i WHERE i.k = o.k) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i JOIN d ON d.id = i.k WHERE i.u = o.u AND d.title > 't3') ORDER BY id",
    "SELECT id, (SELECT COUNT(d.id) FROM i LEFT JOIN d ON d.id = i.k WHERE i.k = o.k) c FROM o ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k AND EXISTS (SELECT 1 FROM p WHERE p.a = i.v AND p.b = o.u)) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.day = o.day AND i.k = o.k) ORDER BY id",
    "SELECT x.id FROM o x WHERE x.amount > (SELECT AVG(o.amount) FROM o WHERE o.k = x.k) ORDER BY x.id",
    "SELECT k, COUNT(*) FROM o GROUP BY k HAVING COUNT(*) > (SELECT COUNT(*) FROM i WHERE i.k = o.k AND i.v = 1) ORDER BY k",
    "SELECT id FROM o ORDER BY (SELECT COUNT(*) FROM i WHERE i.k = o.k), id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k AND i.nope = 1) ORDER BY id",
    "SELECT id, (SELECT v, k FROM i WHERE i.k = o.k) t FROM o ORDER BY id",
    "WITH c AS (SELECT k, v FROM i WHERE v > 4) SELECT id FROM o WHERE EXISTS (SELECT 1 FROM c WHERE c.k = o.k) ORDER BY id",
    "SELECT id FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k AND (i.v = 2 OR i.v = o.u)) ORDER BY id",
    "SELECT id, (SELECT GROUP_CONCAT(i.id ORDER BY i.id) FROM i WHERE i.k = o.k AND i.v = 4) g FROM o ORDER BY id",
    "UPDATE o SET amount = (SELECT COUNT(*) FROM i WHERE i.k = o.k) WHERE EXISTS (SELECT 1 FROM i WHERE i.u = o.u)",
    "DELETE FROM o WHERE NOT EXISTS (SELECT 1 FROM i WHERE i.k = o.k AND i.v = 8)",
];

/// Few outer rows: an index is used where there is one.
#[test]
fn index_lookups_give_the_same_result_as_running_the_subquery_from_scratch() {
    compare_with_running_from_scratch(40, 200);
}

/// Many outer rows: all subqueries switch to a hash table.
#[test]
fn hash_lookups_give_the_same_result_as_running_the_subquery_from_scratch() {
    compare_with_running_from_scratch(260, 200);
}

fn compare_with_running_from_scratch(outer: i64, inner: i64) {
    {
        let dir = TempDir::new();
        let persistent = SharedCatalog::open(&dir.0).unwrap();
        let in_memory = SharedCatalog::new();
        let reference = SharedCatalog::new();
        let mut sessions = [
            session(&persistent, false),
            session(&in_memory, false),
            session(&reference, true),
        ];
        for s in &mut sessions {
            setup(s, outer, inner);
        }
        let mut compare = |stage: &str| {
            for sql in QUERIES {
                let results: Vec<String> = sessions.iter_mut().map(|s| outcome(s, sql)).collect();
                for r in &results[..2] {
                    assert!(
                        *r == results[2],
                        "{stage}, {outer} outer rows: {sql}\n{}\n{}",
                        &r[..r.len().min(600)],
                        &results[2][..results[2].len().min(600)]
                    );
                }
            }
        };
        compare("committed data");
        // A transaction has to see its own changes.
        let own_changes = [
            "BEGIN",
            "UPDATE i SET k = k + 1, v = 3 WHERE id % 3 = 0",
            "DELETE FROM i WHERE id % 7 = 1",
            "INSERT INTO i VALUES (9000, 5, 6, 'c7', 4.5, 1, '2026-01-05'), (9001, NULL, 6, NULL, 4.5, 1, NULL)",
            "INSERT INTO o VALUES (9000, 5, 6, 'c7', 4.5, '2026-01-05'), (9001, NULL, 6, NULL, 4.5, NULL)",
        ];
        for s in &mut sessions {
            for sql in own_changes {
                exec(s, sql);
            }
        }
        let mut compare = |stage: &str| {
            for sql in QUERIES {
                let results: Vec<String> = sessions.iter_mut().map(|s| outcome(s, sql)).collect();
                assert!(
                    results.iter().all(|r| *r == results[2]),
                    "{stage}, {outer} outer rows: {sql}"
                );
            }
        };
        compare("own changes");
    }
}

#[test]
fn correlated_subqueries_do_not_scan_the_table_per_outer_row() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc, false);
    setup(&mut s, 1000, 1000);
    let mut full = session(&sc, true);
    for sql in [
        "SELECT COUNT(*) FROM o WHERE EXISTS (SELECT 1 FROM i WHERE i.k = o.k AND i.v = 50)",
        "SELECT COUNT(*) FROM o WHERE NOT EXISTS (SELECT 1 FROM i WHERE i.code = o.code AND i.v = 50)",
        "SELECT SUM((SELECT COUNT(*) FROM i WHERE i.amount = o.amount)) FROM o",
        "SELECT SUM((SELECT MAX(v) FROM i WHERE i.u = o.u)) FROM o",
    ] {
        exec(&mut s, sql);
        // Both do the same work outside the subquery, so the ratio of the times does not depend on
        // the machine. Of several runs the fastest is the one that was disturbed least.
        let time = |s: &mut Session| {
            let started = Instant::now();
            let found = rows(s, sql);
            (found, started.elapsed())
        };
        let (mut fast_time, mut slow_time) = (Duration::MAX, Duration::MAX);
        for run in 1..=10 {
            let (fast, took) = time(&mut s);
            fast_time = fast_time.min(took);
            let (slow, took) = time(&mut full);
            slow_time = slow_time.min(took);
            assert_eq!(fast, slow, "{sql}");
            if run > 1 && fast_time * 8 < slow_time {
                break;
            }
        }
        assert!(
            fast_time * 8 < slow_time,
            "{sql}: {fast_time:?} against {slow_time:?}"
        );
    }
}

/// A subquery that finds few keys makes the server read those rows only.
#[test]
fn few_found_keys_give_the_same_rows_as_reading_the_table() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut a = session(&sc, false);
    exec(&mut a, "CREATE DATABASE IF NOT EXISTS app");
    let types = [
        ("small_n", "TINYINT", -128i64),
        ("small_u", "TINYINT UNSIGNED", 0),
        ("n", "INT", -900),
        ("u", "BIGINT UNSIGNED", 0),
        ("big", "BIGINT", -900),
    ];
    for (table, key, first) in types {
        exec(
            &mut a,
            &format!("CREATE TABLE {table} (id {key} PRIMARY KEY, g INT, s VARCHAR(10), KEY (g))"),
        );
        let values: Vec<String> = (first..first + 250)
            .chain(
                first + 250..if key.contains("TINY") {
                    0
                } else {
                    first + 2_000
                },
            )
            .map(|n| format!("({n}, {}, 's{n}')", n.rem_euclid(5)))
            .collect();
        exec(
            &mut a,
            &format!("INSERT INTO {table} VALUES {}", values.join(",")),
        );
    }
    exec(
        &mut a,
        "CREATE TABLE keys_found (id INT PRIMARY KEY, k BIGINT, kind INT)",
    );
    exec(
        &mut a,
        "INSERT INTO keys_found VALUES (1, 5, 1), (2, 6, 1), (3, 7, 1), (4, 100, 1), (5, 100, 1), \
         (6, NULL, 1), (7, -3, 1), (8, 99999999999, 1), (9, -9223372036854775808, 1), \
         (10, 9223372036854775807, 1), (11, 300, 1), (12, 124, 1), (13, 124, 2), (14, NULL, 3), \
         (15, 1090, 1), (16, 1099, 1)",
    );
    let check = |fast: &mut Session, slow: &mut Session, label: &str| {
        for (table, ..) in types {
            for kind in 1..=4 {
                for items in [
                    "id, s",
                    "*",
                    "COUNT(*)",
                    "SUM(g), MIN(id), MAX(s)",
                    "g, COUNT(*)",
                ] {
                    for condition in [
                        "EXISTS (SELECT 1 FROM keys_found f WHERE f.k = t.id AND f.kind = K)",
                        "id IN (SELECT k FROM keys_found WHERE kind = K)",
                        "NOT EXISTS (SELECT 1 FROM keys_found f WHERE f.k = t.id AND f.kind = K)",
                        "id NOT IN (SELECT k FROM keys_found WHERE kind = K)",
                        "g > 1 AND id IN (SELECT k FROM keys_found WHERE kind = K) AND s <> 's6'",
                        "id < 101 AND id IN (SELECT k FROM keys_found WHERE kind = K)",
                    ] {
                        let condition = condition.replace('K', &kind.to_string());
                        let tail = if items.starts_with("g,") {
                            " GROUP BY g ORDER BY g"
                        } else if items.contains('(') {
                            ""
                        } else {
                            " ORDER BY id DESC"
                        };
                        let sql = format!("SELECT {items} FROM {table} t WHERE {condition}{tail}");
                        assert_eq!(outcome(fast, &sql), outcome(slow, &sql), "{label}: {sql}");
                    }
                }
            }
        }
    };
    let mut reference = session(&sc, true);
    check(&mut a, &mut reference, "committed");

    // Another session changes rows after two snapshots were taken.
    exec(&mut a, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    exec(&mut reference, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let mut b = session(&sc, false);
    for (table, ..) in types {
        exec(&mut b, &format!("DELETE FROM {table} WHERE id IN (6, 124)"));
        exec(
            &mut b,
            &format!("UPDATE {table} SET s = 'new', g = 9 WHERE id IN (5, 100)"),
        );
    }
    check(&mut a, &mut reference, "snapshot");
    exec(&mut a, "COMMIT");
    exec(&mut reference, "COMMIT");
    check(&mut a, &mut reference, "after the changes");

    // The changes of an open transaction.
    exec(&mut a, "BEGIN");
    for (table, ..) in types {
        exec(
            &mut a,
            &format!("INSERT INTO {table} VALUES (124, 2, 'mine')"),
        );
        exec(&mut a, &format!("DELETE FROM {table} WHERE id = 7"));
    }
    let wanted =
        "SELECT id, s FROM n t WHERE id IN (SELECT k FROM keys_found WHERE kind = 1) ORDER BY id";
    let ids: Vec<String> = rows(&mut a, wanted)
        .iter()
        .map(|row| format!("{} {}", row[0], row[1]))
        .collect();
    assert_eq!(
        ids,
        [
            "-3 s-3",
            "5 new",
            "100 new",
            "124 mine",
            "300 s300",
            "1090 s1090",
            "1099 s1099"
        ]
    );
    exec(&mut a, "ROLLBACK");
}
