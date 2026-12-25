//! `UPDATE`, `DELETE` and locking reads find their rows through indexes, with the same result as
//! reading the whole table.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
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
            "rustsql_audit_dml_{}_{nanos}_{seq}",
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

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

const DDL: [&str; 3] = [
    "CREATE TABLE t (id INT PRIMARY KEY, a INT, b INT NOT NULL, name VARCHAR(20), \
     price DECIMAL(8,2), KEY ka (a), KEY kb (b, a), UNIQUE KEY un (name), KEY kp (price))",
    "CREATE TABLE c (x INT, y VARCHAR(10), n INT, PRIMARY KEY (x, y), KEY kn (n))",
    "CREATE TABLE h (a INT, b INT, KEY ka (a))",
];

fn predicate(r: &mut Rng, q: &str) -> String {
    let n = r.below(60) as i64;
    let m = n + r.below(12) as i64;
    match r.below(17) {
        0 => format!("{q}id = {n}"),
        1 => format!("{q}a = {}", n % 9),
        2 => format!("{q}a IS NULL"),
        3 => format!("{q}a IN ({}, {}, NULL)", n % 9, m % 9),
        4 => format!("{q}b = {} AND {q}a > {}", n % 5, m % 9),
        5 => format!("{q}name = 'N{n}'"),
        6 => format!("{q}name >= 'n{n}' AND {q}name < 'n{m}'"),
        7 => format!("{q}id BETWEEN {n} AND {m}"),
        8 => format!("{q}id IN ({n}, {m}, 7)"),
        9 => format!("{q}price = {}.50", n % 8),
        10 => format!("{q}price > {}.4 AND {q}price <= {}", n % 8, m % 8),
        11 => format!("{q}a = {} OR {q}b = {}", n % 9, m % 5),
        12 => format!("{q}id > {n} AND {q}b <> 2"),
        13 => format!(
            "{q}a = {} AND {q}id IN (SELECT n FROM c WHERE x < 3)",
            n % 9
        ),
        14 => format!("{q}id = 1 AND {q}id = 2"),
        15 => format!("{q}a = '{}'", n % 9),
        _ => format!("{q}b = {} AND {q}price IS NOT NULL", n % 5),
    }
}

fn random_statement(r: &mut Rng, next_id: &mut i64) -> String {
    // Without `ORDER BY` the first rows are those of the index that is read, which is another one
    // in a full scan: see `limit_takes_the_first_rows_in_index_order`.
    let limit = match r.below(4) {
        0 => " ORDER BY id LIMIT 2",
        1 => " ORDER BY b DESC, id LIMIT 3",
        _ => "",
    };
    let small = r.below(9);
    match r.below(12) {
        0..=2 => {
            let p = predicate(r, "");
            let set = r.pick(&[
                "a = a + 1",
                "b = b + 1, a = 3",
                "a = NULL",
                "price = price + 1.5",
            ]);
            format!("UPDATE t SET {set} WHERE {p}{limit}")
        }
        3 => format!(
            "UPDATE t AS z SET z.b = {small} WHERE {}",
            predicate(r, "z.")
        ),
        4 => format!("DELETE FROM t WHERE {}{limit}", predicate(r, "")),
        5 => format!(
            "SELECT * FROM t WHERE {} ORDER BY id FOR UPDATE",
            predicate(r, "")
        ),
        6 => format!("UPDATE c SET n = n + 1 WHERE x = {}", small % 5),
        7 => format!("DELETE FROM c WHERE x = {} AND y = 'K{small}'", small % 5),
        8 => format!(
            "UPDATE h SET b = b + 1 WHERE a = {small}{}",
            if small > 4 { " LIMIT 1" } else { "" }
        ),
        9 => format!("UPDATE t SET id = id + 1000 WHERE a = {small}"),
        _ => {
            *next_id += 1;
            format!(
                "INSERT INTO t VALUES ({next_id}, {small}, {}, 'n{next_id}', {small}.50)",
                small % 5
            )
        }
    }
}

/// The same random statements with and without index access must leave the same data behind, also
/// inside transactions that read their own changes.
#[test]
fn index_access_changes_the_same_rows_as_a_full_scan() {
    for seed in 1..=6u64 {
        let dir = TempDir::new();
        let catalogs = [
            (SharedCatalog::open(&dir.0).unwrap(), false),
            (SharedCatalog::new(), false),
            (SharedCatalog::new(), true),
        ];
        let mut sessions: Vec<Session> = catalogs
            .iter()
            .map(|(sc, full)| session(sc, *full))
            .collect();
        for s in &mut sessions {
            for ddl in DDL {
                exec(s, ddl);
            }
            for i in 0..60 {
                let a = if i % 11 == 0 {
                    "NULL".to_owned()
                } else {
                    (i % 9).to_string()
                };
                exec(
                    s,
                    &format!(
                        "INSERT INTO t VALUES ({i}, {a}, {}, 'n{i}', {}.50)",
                        i % 5,
                        i % 8
                    ),
                );
                exec(s, &format!("INSERT INTO c VALUES ({}, 'k{i}', {i})", i % 5));
                exec(s, &format!("INSERT INTO h VALUES ({}, {i})", i % 9));
            }
        }
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut next_id = 100;
        for step in 0..250 {
            let sql = match step % 25 {
                5 => "BEGIN".to_owned(),
                20 => rng.pick(&["COMMIT", "ROLLBACK"]).to_owned(),
                _ => random_statement(&mut rng, &mut next_id),
            };
            let results: Vec<String> = sessions.iter_mut().map(|s| outcome(s, &sql)).collect();
            assert!(
                results.iter().all(|r| *r == results[2]),
                "seed {seed} step {step}: {sql}\n{results:#?}"
            );
            for table in ["t ORDER BY id", "c ORDER BY x, y", "h ORDER BY a, b"] {
                let check = format!("SELECT * FROM {table}");
                let results: Vec<_> = sessions.iter_mut().map(|s| rows(s, &check)).collect();
                assert!(
                    results.iter().all(|r| *r == results[2]),
                    "seed {seed} step {step}: {table} differs after {sql}"
                );
            }
        }
    }
}

/// `LIMIT` without `ORDER BY` takes the first rows of the index that is read, and among equal ones
/// those with the smallest primary key. The expected rows are those of MySQL 8.4.10.
#[test]
fn limit_takes_the_first_rows_in_index_order() {
    let dir = TempDir::new();
    for sc in [SharedCatalog::open(&dir.0).unwrap(), SharedCatalog::new()] {
        let s = &mut session(&sc, false);
        let expect = |s: &mut Session, sql: &str, expected: &[&[i32]]| {
            let expected: Vec<Vec<Value>> = expected
                .iter()
                .map(|row| row.iter().map(|&n| Value::Int(n)).collect())
                .collect();
            assert_eq!(rows(s, sql), expected, "{sql}");
        };
        for sql in [
            "SET SESSION cte_max_recursion_depth = 2000",
            "CREATE TABLE t (id INT PRIMARY KEY, v INT, s VARCHAR(20), KEY(v))",
            "INSERT INTO t WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<900) \
             SELECT n, 1000 - n DIV 3, 'x' FROM c",
            "CREATE TABLE p (a INT, b INT, v INT, s VARCHAR(20), PRIMARY KEY (a, b), KEY(v))",
            "INSERT INTO p SELECT 100 - id DIV 10, id MOD 10, v, 'x' FROM t ORDER BY s, v",
            "CREATE TABLE h (n INT, v INT, s VARCHAR(20), KEY(v))",
            "INSERT INTO h SELECT id, v, 'x' FROM t ORDER BY id",
        ] {
            exec(s, sql);
        }

        exec(s, "UPDATE t SET s='u' WHERE v BETWEEN 800 AND 810 LIMIT 5");
        expect(
            s,
            "SELECT id, v FROM t WHERE s='u' ORDER BY v, id",
            &[
                &[600, 800],
                &[601, 800],
                &[602, 800],
                &[597, 801],
                &[598, 801],
            ],
        );
        exec(
            s,
            "DELETE FROM t WHERE v BETWEEN 850 AND 860 AND id MOD 2 = 1 LIMIT 4",
        );
        expect(
            s,
            "SELECT id, v FROM t WHERE v BETWEEN 850 AND 860 ORDER BY v, id LIMIT 6",
            &[
                &[450, 850],
                &[452, 850],
                &[448, 851],
                &[444, 852],
                &[446, 852],
                &[441, 853],
            ],
        );
        expect(
            s,
            "SELECT id, v FROM t WHERE v BETWEEN 900 AND 905 LIMIT 4 FOR UPDATE",
            &[&[300, 900], &[301, 900], &[302, 900], &[297, 901]],
        );
        // Added in another order than that of the primary key.
        exec(s, "UPDATE p SET s='u' WHERE v BETWEEN 800 AND 810 LIMIT 5");
        expect(
            s,
            "SELECT a, b, v FROM p WHERE s='u' ORDER BY v, a, b",
            &[
                &[40, 0, 800],
                &[40, 1, 800],
                &[40, 2, 800],
                &[41, 7, 801],
                &[41, 8, 801],
            ],
        );
        exec(s, "UPDATE h SET s='u' WHERE v BETWEEN 800 AND 810 LIMIT 5");
        expect(
            s,
            "SELECT n, v FROM h WHERE s='u' ORDER BY v, n",
            &[
                &[600, 800],
                &[601, 800],
                &[602, 800],
                &[597, 801],
                &[598, 801],
            ],
        );
        exec(s, "DELETE FROM t WHERE v IN (980, 720, 900) LIMIT 4");
        expect(
            s,
            "SELECT id, v FROM t WHERE v IN (980, 720, 900) ORDER BY v, id",
            &[&[301, 900], &[302, 900], &[60, 980], &[61, 980], &[62, 980]],
        );

        // Among the changes of the transaction itself.
        for sql in [
            "BEGIN",
            "INSERT INTO t VALUES (1000, 755, 'n'), (2, 754, 'n') ON DUPLICATE KEY UPDATE v=754, s='n'",
            "UPDATE t SET v = 750 WHERE id = 1000",
            "DELETE FROM t WHERE v = 751 AND id < 749",
            "UPDATE t SET s='own' WHERE v BETWEEN 750 AND 760 LIMIT 11",
        ] {
            exec(s, sql);
        }
        let first = [
            [750, 750],
            [751, 750],
            [752, 750],
            [1000, 750],
            [749, 751],
            [744, 752],
            [745, 752],
            [746, 752],
            [741, 753],
            [742, 753],
            [743, 753],
        ];
        expect(
            s,
            "SELECT id, v FROM t WHERE s='own' ORDER BY v, id",
            &first.each_ref().map(|row| row.as_slice()),
        );
        exec(
            s,
            "UPDATE t SET v = v + 1 WHERE v BETWEEN 750 AND 760 LIMIT 11",
        );
        expect(
            s,
            "SELECT id, v FROM t WHERE s='own' ORDER BY v, id",
            &[
                &[750, 751],
                &[751, 751],
                &[752, 751],
                &[1000, 751],
                &[749, 752],
                &[744, 753],
                &[745, 753],
                &[746, 753],
                &[741, 754],
                &[742, 754],
                &[743, 754],
            ],
        );
        exec(s, "COMMIT");
    }
}

/// Random `UPDATE ... LIMIT` over ranges of an index against a list of the rows, also inside
/// transactions, with single and composite primary keys and with none.
#[test]
fn limit_with_an_index_matches_a_sorted_list() {
    const TABLES: [&str; 3] = [
        "CREATE TABLE t (id INT, v INT, n INT, PRIMARY KEY (id), KEY (v))",
        "CREATE TABLE t (id INT, v INT, n INT, PRIMARY KEY (id, n), KEY (v))",
        "CREATE TABLE t (id INT, v INT, n INT, KEY (v))",
    ];
    for (i, ddl) in TABLES.into_iter().enumerate() {
        let dir = TempDir::new();
        for sc in [SharedCatalog::open(&dir.0).unwrap(), SharedCatalog::new()] {
            let s = &mut session(&sc, false);
            exec(s, ddl);
            let mut r = Rng(0x9E37_79B9_7F4A_7C15 + i as u64);
            // Pairs of `v` and `id`.
            let mut model: Vec<(i32, i32)> = Vec::new();
            let mut ids: Vec<i32> = (0..600).collect();
            if i < 2 {
                for at in (1..ids.len()).rev() {
                    ids.swap(at, r.below(at as u64 + 1) as usize);
                }
            }
            for ids in ids.chunks(200) {
                let new: Vec<(i32, i32)> =
                    ids.iter().map(|&id| (r.below(150) as i32, id)).collect();
                let values: Vec<String> =
                    new.iter().map(|(v, id)| format!("({id},{v},0)")).collect();
                exec(s, &format!("INSERT INTO t VALUES {}", values.join(",")));
                model.extend(new);
            }
            let mut before_tx = None;
            for step in 0..200 {
                match step % 10 {
                    2 => {
                        exec(s, "BEGIN");
                        before_tx = Some(model.clone());
                    }
                    9 => {
                        let undo = r.below(2) == 0;
                        exec(s, if undo { "ROLLBACK" } else { "COMMIT" });
                        let before = before_tx.take().unwrap();
                        if undo {
                            model = before;
                        }
                    }
                    _ => {}
                }
                let from = r.below(150) as i32;
                let to = from + r.below(12) as i32;
                let (pick, is_list) = ([to + 30, from, to], r.below(3) == 0);
                let odd = r.below(3) == 0;
                let limit = 1 + r.below(40) as usize;
                let delta = r.below(5) as i32 - 2;
                model.sort_unstable();
                let is_match = |&(v, id): &(i32, i32)| {
                    let is_in = if is_list {
                        pick.contains(&v)
                    } else {
                        (from..=to).contains(&v)
                    };
                    is_in && (!odd || id % 2 == 1)
                };
                let picked = model.iter_mut().filter(|row| is_match(row)).take(limit);
                let expected = picked.map(|row| row.0 += delta).count() as u64;
                let range = if is_list {
                    format!("v IN ({}, {from}, {to})", pick[0])
                } else {
                    format!("v BETWEEN {from} AND {to}")
                };
                let odd = if odd { " AND id MOD 2 = 1" } else { "" };
                let sql =
                    format!("UPDATE t SET v = v + ({delta}) WHERE {range}{odd} LIMIT {limit}");
                let QueryOutput::Exec { matched_rows, .. } = exec(s, &sql) else {
                    panic!("no status");
                };
                assert_eq!(matched_rows, expected, "table {i} step {step}: {sql}");
                model.sort_unstable();
                let now: Vec<Vec<Value>> = model
                    .iter()
                    .map(|&(v, id)| vec![Value::Int(v), Value::Int(id)])
                    .collect();
                let is_same = rows(s, "SELECT v, id FROM t ORDER BY v, id") == now;
                assert!(is_same, "table {i} step {step}: other rows after {sql}");
            }
        }
    }
}

/// Statements of a transaction, of which some fail half-way, against a plain map: the rows after
/// each of them, after going back to a savepoint, and after the commit or rollback, read through
/// the table and through both of its indexes.
#[test]
fn transactions_match_a_model() {
    type Model = std::collections::BTreeMap<i64, (i64, i64)>;
    const KEYS: [&str; 3] = [
        "id INT PRIMARY KEY",
        "id INT NOT NULL, x INT NOT NULL DEFAULT 1, PRIMARY KEY (x, id)",
        "id INT NOT NULL, KEY (id)",
    ];

    fn check(s: &mut Session, model: &Model, after: &str) {
        let ints = |row: Vec<Value>| -> Vec<i64> {
            let int = |v: &Value| v.to_string().parse().unwrap();
            row.iter().map(int).collect()
        };
        for from in ["", " WHERE u >= 0", " WHERE v >= 0"] {
            let sql = format!("SELECT id, u, v FROM t{from} ORDER BY id");
            let got: Vec<_> = rows(s, &sql).into_iter().map(ints).collect();
            let want: Vec<_> = model.iter().map(|(&id, &(u, v))| vec![id, u, v]).collect();
            assert_eq!(got, want, "{sql} after {after}");
        }
    }

    for (kind, key) in KEYS.into_iter().enumerate() {
        let dir = TempDir::new();
        for (sc, stored) in [
            (SharedCatalog::open(&dir.0).unwrap(), true),
            (SharedCatalog::new(), false),
        ] {
            let s = &mut session(&sc, false);
            exec(
                s,
                &format!("CREATE TABLE t ({key}, u INT, v INT, UNIQUE KEY (u), KEY (v))"),
            );
            // A statement fails when nothing is left of the changes, but the savepoint has some.
            exec(s, "BEGIN");
            exec(s, "INSERT INTO t (id, u, v) VALUES (1, 1, 1)");
            exec(s, "SAVEPOINT a");
            exec(s, "DELETE FROM t WHERE id = 1");
            let twice = "INSERT INTO t (id, u, v) VALUES (2, 5, 1), (3, 5, 1)";
            assert_eq!(outcome(s, twice), "error 1062");
            exec(s, "ROLLBACK TO a");
            exec(s, "COMMIT");
            check(s, &Model::from([(1, (1, 1))]), "a savepoint");
            exec(s, "DELETE FROM t");

            let mut r = Rng(0x51ed_270b + kind as u64);
            let mut model = Model::new();
            let (mut next_u, mut failed) = (0i64, 0);
            for _ in 0..60 {
                let mut now = model.clone();
                let mut savepoint: Option<Model> = None;
                exec(s, "BEGIN");
                for _ in 0..1 + r.below(8) {
                    // Few rows, so that a transaction changes some of them again and again.
                    let (from, n) = (r.below(40) as i64, r.below(10) as i64);
                    let to = from + n;
                    let taken = now.values().nth(r.below(60) as usize);
                    let u = taken.map_or(0, |row| row.0);
                    let used_by = now.iter().find(|(_, row)| row.0 == u).map(|(&id, _)| id);
                    let in_range: Vec<i64> = now.range(from..=to).map(|(&id, _)| id).collect();
                    let mut next = now.clone();
                    let (sql, fits, changed) = match r.below(8) {
                        // The last row may repeat a unique value.
                        0..=2 => {
                            let free = (0i64..).filter(|id| !now.contains_key(id));
                            let mut values = Vec::new();
                            for id in free.take(n as usize + 1) {
                                next_u += 1;
                                let last = values.len() as i64 == n;
                                let row = (if last { u } else { next_u }, id % 7);
                                values.push(format!("({id}, {}, {})", row.0, row.1));
                                next.insert(id, row);
                            }
                            let sql =
                                format!("INSERT INTO t (id, u, v) VALUES {}", values.join(", "));
                            (sql, used_by.is_none(), n + 1)
                        }
                        // One of the rows may take the unique value of another one.
                        3 | 4 => {
                            for id in &in_range {
                                let row = next.get_mut(id).unwrap();
                                *row = (if *id == to { u } else { row.0 }, row.1 + 1);
                            }
                            let sql = format!(
                                "UPDATE t SET v = v + 1, u = IF(id = {to}, {u}, u) \
                                 WHERE id BETWEEN {from} AND {to}"
                            );
                            let takes = now.contains_key(&to);
                            let fits = !takes || used_by.is_none_or(|id| id == to);
                            (sql, fits, in_range.len() as i64)
                        }
                        5 => {
                            let mut changed = 0;
                            for row in next.values_mut().filter(|row| row.1 == n) {
                                row.1 = n + 1;
                                changed += 1;
                            }
                            (
                                format!("UPDATE t SET v = v + 1 WHERE v = {n}"),
                                true,
                                changed,
                            )
                        }
                        6 => {
                            next.retain(|id, _| !(from..=to).contains(id));
                            let sql = format!("DELETE FROM t WHERE id BETWEEN {from} AND {to}");
                            (sql, true, in_range.len() as i64)
                        }
                        _ => {
                            if let Some(before) = savepoint.take() {
                                exec(s, "ROLLBACK TO a");
                                now = before;
                            } else {
                                exec(s, "SAVEPOINT a");
                                savepoint = Some(now.clone());
                            }
                            check(s, &now, "a savepoint");
                            continue;
                        }
                    };
                    if fits {
                        match exec(s, &sql) {
                            QueryOutput::Exec { affected_rows, .. } => {
                                assert_eq!(affected_rows as i64, changed, "{sql}");
                            }
                            other => panic!("{sql}: {other:?}"),
                        }
                        now = next;
                    } else {
                        assert_eq!(outcome(s, &sql), "error 1062", "{sql}");
                        failed += 1;
                    }
                    check(s, &now, &sql);
                }
                if r.below(4) == 0 {
                    exec(s, "ROLLBACK");
                } else {
                    exec(s, "COMMIT");
                    model = now;
                }
                check(s, &model, "the transaction");
            }
            assert!(failed > 10, "{failed}");
            if stored {
                let found = rows(s, "CHECK TABLE t");
                assert_eq!(
                    found[0].last(),
                    Some(&Value::Text("OK".to_owned())),
                    "{found:?}"
                );
            }
        }
    }
}

/// A primary key of nine bytes from 0xFF on is a value like any other. It was taken for the mark of a
/// new row without a key, so that these rows were neither locked nor changed.
#[test]
fn rows_with_any_binary_primary_key_are_locked_and_changed() {
    const KEYS: &str = "(0xFF0102030405060708, 1), (0xFFFFFFFFFFFFFFFFFF, 1), (0xFF01, 1)";
    let dir = TempDir::new();
    for sc in [SharedCatalog::open(&dir.0).unwrap(), SharedCatalog::new()] {
        let s = &mut session(&sc, false);
        let expect = |s: &mut Session, sql: &str, expected: [i32; 3]| {
            let expected = expected.map(|n| vec![Value::Int(n)]);
            assert_eq!(rows(s, sql), expected, "{sql}");
        };
        let changed = |s: &mut Session, sql: &str, expected: u64| match exec(s, sql) {
            QueryOutput::Exec { affected_rows, .. } => assert_eq!(affected_rows, expected, "{sql}"),
            other => panic!("{sql}: {other:?}"),
        };
        exec(
            s,
            "CREATE TABLE b (k VARBINARY(20) PRIMARY KEY, v INT, KEY (v))",
        );
        exec(s, &format!("INSERT INTO b VALUES {KEYS}"));
        changed(s, "UPDATE b SET v = 2", 3);
        changed(s, "UPDATE b SET v = v + 1 WHERE v = 2 LIMIT 3", 3);
        changed(s, "UPDATE b SET v = 5 WHERE k = 0xFF0102030405060708", 1);
        expect(s, "SELECT v FROM b ORDER BY k", [3, 5, 3]);
        expect(
            s,
            "SELECT v FROM b WHERE v > 0 ORDER BY k FOR UPDATE",
            [3, 5, 3],
        );

        exec(s, "BEGIN");
        exec(s, "SELECT v FROM b FOR UPDATE");
        let other = &mut session(&sc, false);
        exec(other, "SET SESSION innodb_lock_wait_timeout = 1");
        assert_eq!(
            outcome(other, "UPDATE b SET v = 9 WHERE k = 0xFFFFFFFFFFFFFFFFFF"),
            "error 1205"
        );
        changed(s, "DELETE FROM b", 3);
        exec(s, "ROLLBACK");
        changed(
            s,
            "INSERT INTO b VALUES (0xFF0102030405060708, 1) ON DUPLICATE KEY UPDATE v = 7",
            2,
        );
        changed(s, "REPLACE INTO b VALUES (0xFFFFFFFFFFFFFFFFFF, 8)", 2);
        expect(s, "SELECT v FROM b ORDER BY k", [3, 7, 8]);
        changed(s, "DELETE FROM b WHERE v > 6", 2);
    }
}

#[test]
fn selective_dml_does_not_read_the_whole_table() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc, false);
    exec(
        &mut s,
        "CREATE TABLE big (id INT PRIMARY KEY, code INT NOT NULL, tag VARCHAR(20) NOT NULL, \
         n INT NOT NULL, KEY (code), UNIQUE KEY (tag))",
    );
    exec(
        &mut s,
        "CREATE TABLE pair (x INT, y INT, n INT, PRIMARY KEY (x, y))",
    );
    exec(
        &mut s,
        "CREATE VIEW big_view AS SELECT id, code AS c, n FROM big WHERE n >= 0",
    );
    exec(
        &mut s,
        "CREATE VIEW inner_view AS SELECT c AS cc, id FROM big_view",
    );
    for chunk in 0..20 {
        let ids = || (chunk * 1000)..(chunk * 1000 + 1000);
        let big: Vec<String> = ids().map(|i| format!("({i},{},'t{i}',0)", i / 4)).collect();
        let pair: Vec<String> = ids()
            .map(|i| format!("({},{},0)", i / 10, i % 10))
            .collect();
        exec(&mut s, &format!("INSERT INTO big VALUES {}", big.join(",")));
        exec(
            &mut s,
            &format!("INSERT INTO pair VALUES {}", pair.join(",")),
        );
    }
    let statements = [
        "UPDATE big SET n = n + 1 WHERE code = 77",
        "UPDATE big SET n = n + 1 WHERE tag = 't500'",
        "UPDATE big b SET b.n = b.n + 1 WHERE b.id = 9000",
        "UPDATE big SET n = n + 1 WHERE id IN (5, 10000, 19999)",
        "UPDATE big SET n = n + 1 WHERE id BETWEEN 9000 AND 9005",
        "UPDATE big SET n = n + 1 WHERE n >= 0 LIMIT 1",
        "SELECT * FROM big WHERE code = 77 FOR UPDATE",
        "SELECT * FROM big_view WHERE c = 77 FOR UPDATE",
        "SELECT * FROM inner_view v WHERE v.cc = 77 AND v.id > 0 FOR SHARE",
        "UPDATE pair SET n = n + 1 WHERE x = 1500 AND y = 3",
        "DELETE FROM pair WHERE x = 1501",
    ];
    let mut full = session(&sc, true);
    for sql in statements {
        // The fastest of several runs inside one transaction: finding the rows is what counts, not
        // how long the disk needs to flush a commit.
        let time = |s: &mut Session, sql: &str, runs: u32| {
            exec(s, "BEGIN");
            let fastest = (0..runs)
                .map(|_| {
                    let started = Instant::now();
                    exec(s, sql);
                    started.elapsed()
                })
                .min()
                .unwrap();
            exec(s, "ROLLBACK");
            fastest
        };
        let indexed = time(&mut s, sql, 10);
        // `LIMIT` stops early in both modes, so compare that one with a statement that cannot.
        let scan = if sql.ends_with("LIMIT 1") {
            time(&mut full, "UPDATE big SET n = n + 1 WHERE n < 0", 2)
        } else {
            time(&mut full, sql, 2)
        };
        assert!(
            indexed * 5 < scan,
            "{sql}: {indexed:?} against {scan:?} for a full scan"
        );
    }
}

#[test]
fn concurrent_updates_through_an_index_lose_nothing() {
    let dir = TempDir::new();
    for sc in [SharedCatalog::open(&dir.0).unwrap(), SharedCatalog::new()] {
        let mut s = session(&sc, false);
        exec(
            &mut s,
            "CREATE TABLE t (id INT PRIMARY KEY, k INT, n INT NOT NULL, KEY (k))",
        );
        exec(
            &mut s,
            "CREATE TABLE jobs (id INT PRIMARY KEY, owner INT, KEY (owner))",
        );
        for i in 0..40 {
            exec(&mut s, &format!("INSERT INTO t VALUES ({i}, {}, 0)", i % 4));
        }
        for i in 0..120 {
            exec(&mut s, &format!("INSERT INTO jobs VALUES ({i}, NULL)"));
        }
        let workers: Vec<_> = (0..6)
            .map(|w| {
                let sc = sc.clone();
                thread::spawn(move || {
                    let mut s = session(&sc, false);
                    let mut claimed = 0u64;
                    for i in 0..40 {
                        exec(
                            &mut s,
                            &format!("UPDATE t SET n = n + 1 WHERE k = {}", (i + w) % 4),
                        );
                    }
                    loop {
                        let order = if w % 2 == 0 { "" } else { "ORDER BY id " };
                        let sql = format!(
                            "UPDATE jobs SET owner = {w} WHERE owner IS NULL {order}LIMIT 1"
                        );
                        let QueryOutput::Exec { affected_rows, .. } = exec(&mut s, &sql) else {
                            panic!("no status");
                        };
                        if affected_rows == 0 {
                            return claimed;
                        }
                        claimed += affected_rows;
                    }
                })
            })
            .collect();
        let started = Instant::now();
        let claimed: u64 = workers.into_iter().map(|w| w.join().unwrap()).sum();
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(claimed, 120, "every job is claimed exactly once");
        // 240 statements with 10 rows each.
        assert_eq!(
            format!("{:?}", rows(&mut s, "SELECT CAST(SUM(n) AS SIGNED) FROM t")),
            "[[BigInt(2400)]]"
        );
    }
}
