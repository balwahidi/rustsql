//! `ORDER BY`, `OFFSET`, `MIN`, `MAX` and `DISTINCT` answered from an index give the same rows as
//! reading and sorting the whole table.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "rustsql_audit_ordered_{}_{nanos}_{seq}",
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

fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        max_sql_bytes: 1 << 20,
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

fn text(value: &Value) -> String {
    match value {
        Value::Text(s) => s.clone(),
        other => format!("{other:?}"),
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

    fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len() as u64) as usize]
    }
}

const WORDS: [&str; 9] = [
    "apple", "Apple", "APPLE", "banana", "Banana", "cherry", "éclair", "Eclair", "fig",
];

fn insert(s: &mut Session, table: &str, rows: &[String]) {
    for chunk in rows.chunks(250) {
        exec(
            s,
            &format!("INSERT INTO {table} VALUES {}", chunk.join(",")),
        );
    }
}

fn maybe_null(rng: &mut Rng, one_in: u64, value: String) -> String {
    if rng.below(one_in) == 0 {
        "NULL".to_owned()
    } else {
        value
    }
}

fn item(rng: &mut Rng, id: u64) -> String {
    let word = format!("'{}'", rng.pick(&WORDS));
    let price = format!("{}.{:02}", rng.below(60), rng.below(4) * 25);
    let qty = rng.below(10).to_string();
    format!(
        "({id},{},{},{},{})",
        rng.below(23),
        maybe_null(rng, 12, word),
        maybe_null(rng, 15, price),
        maybe_null(rng, 20, qty),
    )
}

/// A table with a clustered primary key, one with a composite key, one without a key and one
/// with a text key.
fn setup(s: &mut Session, rng: &mut Rng) {
    exec(
        s,
        "CREATE TABLE items (id INT PRIMARY KEY, cat INT NOT NULL, name VARCHAR(20), \
         price DECIMAL(10,2), qty INT, KEY k_cat (cat), KEY k_name (name), KEY k_price (price), \
         KEY k_cat_price (cat, price))",
    );
    exec(
        s,
        "CREATE TABLE pairs (a INT, b INT, c VARCHAR(10), d INT, PRIMARY KEY (a, b), KEY kd (d))",
    );
    exec(
        s,
        "CREATE TABLE heap (x INT, y INT, z INT, KEY kx (x), KEY kxy (x, y))",
    );
    exec(
        s,
        "CREATE TABLE words (w VARCHAR(40) PRIMARY KEY, n INT, KEY kn (n))",
    );
    // Inserted out of key order.
    let items: Vec<String> = (0..1200).map(|i| item(rng, i * 7 % 1200)).collect();
    insert(s, "items", &items);
    let pairs: Vec<String> = (0..900)
        .map(|i| {
            let k = i * 11 % 900;
            let d = rng.below(20).to_string();
            format!(
                "({},{},'{}',{})",
                k / 30,
                k % 30,
                rng.pick(&WORDS),
                maybe_null(rng, 10, d)
            )
        })
        .collect();
    insert(s, "pairs", &pairs);
    let heap: Vec<String> = (0..700)
        .map(|_| {
            let x = rng.below(15).to_string();
            format!(
                "({},{},{})",
                maybe_null(rng, 10, x),
                rng.below(40),
                rng.below(5)
            )
        })
        .collect();
    insert(s, "heap", &heap);
    let words: Vec<String> = (0..600)
        .map(|i| {
            let k = i * 13 % 600;
            let first = if k % 2 == 0 { "w" } else { "W" };
            format!("('{first}{k:04}',{})", rng.below(25))
        })
        .collect();
    insert(s, "words", &words);
}

fn limit_clause(rng: &mut Rng) -> String {
    let n = 1 + rng.below(30);
    match rng.below(8) {
        0 => String::new(),
        1 => "LIMIT 0".to_owned(),
        2 => format!("LIMIT {n} OFFSET {}", rng.below(2000)),
        3 => format!("LIMIT {n} OFFSET {}", rng.below(60)),
        4 => format!("LIMIT {}", 200 + rng.below(1500)),
        _ => format!("LIMIT {n}"),
    }
}

/// An `ORDER BY` query whose order is total, so that there is one right answer.
fn ordered_query(rng: &mut Rng) -> String {
    let c = rng.below(25);
    let c2 = rng.below(25);
    let p = rng.below(60);
    let p2 = p + rng.below(20);
    let i = rng.below(1300);
    let i2 = i + rng.below(200);
    let q = rng.below(11);
    let w = rng.pick(&WORDS);
    let (select, from, condition, order) = match rng.below(8) {
        0..=4 => {
            let conditions = [
                String::new(),
                String::new(),
                format!("cat = {c}"),
                format!("cat = {c} AND price > {p}"),
                format!("cat = {c} AND price <= {p}.50"),
                format!("cat = {c} AND qty = {q}"),
                format!("cat = {c} AND id < {i}"),
                format!("cat = '{c}'"),
                format!("cat > {c}"),
                format!("cat IN ({c}, {c2})"),
                format!("cat = {c} OR cat = {c2}"),
                format!("price > {p}"),
                format!("price < {p}"),
                format!("price >= {p} AND price < {p2}"),
                format!("price BETWEEN {p}.25 AND {p2}"),
                format!("price = {p}.00"),
                "price IS NULL".to_owned(),
                "price IS NOT NULL".to_owned(),
                format!("name = '{w}'"),
                format!("name > '{w}'"),
                format!("name <= '{w}' AND name > 'a'"),
                format!("qty = {q}"),
                "qty = 999".to_owned(),
                format!("qty IS NULL AND cat = {c}"),
                format!("id > {i}"),
                format!("id BETWEEN {i} AND {i2}"),
                format!("price > {p}.5e0"),
                format!("cat = {c} AND cat > {c2}"),
            ];
            let order = rng.pick(&[
                "id",
                "id DESC",
                "price, id",
                "price DESC, id DESC",
                "price, id DESC",
                "price DESC, id",
                "cat, id",
                "cat DESC, id DESC",
                "cat, price, id",
                "cat DESC, price DESC, id DESC",
                "cat, price DESC, id",
                "price, cat, id",
                "name, id",
                "name DESC, id DESC",
                "name DESC, id",
            ]);
            let select = rng.pick(&[
                "*",
                "id",
                "id, price",
                "id, name",
                "cat, price, id",
                "price, id",
                "id, qty, cat",
                "id + 1 AS n, price",
            ]);
            let condition = conditions[rng.below(conditions.len() as u64) as usize].clone();
            (select, "items", condition, order)
        }
        5 => {
            let a = rng.below(32);
            let d = rng.below(21);
            let conditions = [
                String::new(),
                format!("a = {a}"),
                format!("a = {a} AND b > {}", rng.below(30)),
                format!("a > {a}"),
                format!("d = {d}"),
                format!("d > {d}"),
                "d IS NULL".to_owned(),
                format!("c = '{w}'"),
                format!("a = {a} AND d = {d}"),
            ];
            let order = rng.pick(&[
                "a, b",
                "a DESC, b DESC",
                "a, b DESC",
                "b, a",
                "d, a, b",
                "d DESC, a DESC, b DESC",
            ]);
            let select = rng.pick(&["*", "a, b", "a, b, d"]);
            let condition = conditions[rng.below(conditions.len() as u64) as usize].clone();
            (select, "pairs", condition, order)
        }
        6 => {
            // No key identifies a row: only the ordered columns are returned, so that rows that
            // tie are alike.
            let x = rng.below(16);
            let conditions = [
                String::new(),
                format!("x = {x}"),
                format!("x = {x} AND y > {}", rng.below(40)),
                format!("x > {x}"),
                format!("z = {}", rng.below(5)),
                "x IS NULL".to_owned(),
            ];
            let (select, order) = [
                ("x, y", "x, y"),
                ("x, y", "x DESC, y DESC"),
                ("x, y", "y, x"),
                ("x", "x"),
                ("x", "x DESC"),
            ][rng.below(5) as usize];
            let condition = conditions[rng.below(conditions.len() as u64) as usize].clone();
            (select, "heap", condition, order)
        }
        _ => {
            let n = rng.below(26);
            let k = rng.below(600);
            let conditions = [
                String::new(),
                format!("w > 'w{k:04}'"),
                format!("w = 'w{k:04}'"),
                format!("n = {n}"),
                format!("n > {n}"),
                format!("n = {n} AND w < 'W{k:04}'"),
            ];
            let order = rng.pick(&["w", "w DESC", "n, w", "n DESC, w DESC"]);
            let select = rng.pick(&["*", "w", "w, n"]);
            let condition = conditions[rng.below(conditions.len() as u64) as usize].clone();
            (select, "words", condition, order)
        }
    };
    let condition = if condition.is_empty() {
        condition
    } else {
        format!("WHERE {condition}")
    };
    format!(
        "SELECT {select} FROM {from} {condition} ORDER BY {order} {}",
        limit_clause(rng)
    )
}

fn extreme_or_distinct_query(rng: &mut Rng) -> String {
    let c = rng.below(25);
    let p = rng.below(60);
    let a = rng.below(32);
    let x = rng.below(16);
    let n = 1 + rng.below(12);
    let queries = [
        "SELECT MIN(price), MAX(price) FROM items".to_owned(),
        "SELECT MAX(id), MIN(id), MAX(cat) FROM items".to_owned(),
        "SELECT COALESCE(MAX(id), 0) + 1 AS next FROM items".to_owned(),
        "SELECT MIN(name), MAX(name) FROM items".to_owned(),
        format!("SELECT MAX(price) FROM items WHERE cat = {c}"),
        format!("SELECT MIN(price), MAX(id) FROM items WHERE cat = {c}"),
        format!("SELECT MAX(id) FROM items WHERE cat = {c} AND qty = 3"),
        format!("SELECT MIN(price) FROM items WHERE price > {p}"),
        format!("SELECT MAX(price) FROM items WHERE cat = {c} AND price < {p}"),
        "SELECT MAX(id) FROM items WHERE qty = 999".to_owned(),
        format!("SELECT MAX(b), MIN(b) FROM pairs WHERE a = {a}"),
        "SELECT MAX(a), MIN(a), MAX(d), MIN(d) FROM pairs".to_owned(),
        format!("SELECT MIN(y), MAX(y) FROM heap WHERE x = {x}"),
        "SELECT MIN(x), MAX(x) FROM heap".to_owned(),
        "SELECT MIN(w), MAX(w), MAX(n) FROM words".to_owned(),
        "SELECT COUNT(DISTINCT cat) FROM items".to_owned(),
        "SELECT COUNT(DISTINCT price), COUNT(DISTINCT name) FROM items".to_owned(),
        format!("SELECT COUNT(DISTINCT price) FROM items WHERE cat = {c}"),
        format!("SELECT COUNT(DISTINCT cat) FROM items WHERE cat > {c}"),
        "SELECT COUNT(DISTINCT x), COUNT(DISTINCT x, y) FROM heap".to_owned(),
        "SELECT COUNT(DISTINCT a) FROM pairs".to_owned(),
        "SELECT DISTINCT cat FROM items".to_owned(),
        format!("SELECT DISTINCT cat FROM items ORDER BY cat DESC LIMIT {n}"),
        format!("SELECT DISTINCT cat FROM items WHERE cat > {c} ORDER BY cat LIMIT {n} OFFSET 2"),
        "SELECT DISTINCT cat, price FROM items ORDER BY cat, price".to_owned(),
        format!("SELECT DISTINCT price FROM items WHERE cat = {c} ORDER BY price DESC"),
        format!("SELECT DISTINCT price FROM items ORDER BY price LIMIT {n}"),
        "SELECT DISTINCT name FROM items ORDER BY name".to_owned(),
        "SELECT DISTINCT x FROM heap ORDER BY x DESC".to_owned(),
        "SELECT DISTINCT a FROM pairs ORDER BY a DESC".to_owned(),
        format!("SELECT DISTINCT n FROM words ORDER BY n LIMIT {n}"),
    ];
    queries[rng.below(queries.len() as u64) as usize].clone()
}

/// The statement's result, read with and without indexes.
fn both_ways(s: &mut Session, sql: &str) -> (String, String) {
    let mut run = |force_full_scan| {
        s.config_mut().force_full_scan = force_full_scan;
        match s.execute_one(sql) {
            Ok(QueryOutput::Rows { rows, .. }) => format!("{rows:?}"),
            Ok(other) => format!("{other:?}"),
            Err(e) => format!("error {}", e.errno),
        }
    };
    let expected = run(true);
    let got = run(false);
    (expected, got)
}

fn compare(s: &mut Session, rng: &mut Rng, ordered: usize, others: usize, context: &str) {
    for i in 0..ordered + others {
        let sql = if i < ordered {
            ordered_query(rng)
        } else {
            extreme_or_distinct_query(rng)
        };
        let (expected, got) = both_ways(s, &sql);
        // `DISTINCT` without `ORDER BY` returns the values in the order of whatever read them.
        if sql.contains("DISTINCT") && !sql.contains("ORDER BY") && !sql.contains("COUNT") {
            let sorted = |mut rows: Vec<Vec<Value>>| {
                rows.sort_by_key(|row| format!("{row:?}"));
                rows
            };
            s.config_mut().force_full_scan = true;
            let expected = sorted(rows(s, &sql));
            s.config_mut().force_full_scan = false;
            assert_eq!(sorted(rows(s, &sql)), expected, "{context}: {sql}");
        } else {
            assert_eq!(got, expected, "{context}: {sql}");
        }
    }
}

/// Rows inserted, changed and deleted in every table.
fn change(s: &mut Session, rng: &mut Rng, round: u64) {
    let base = 2000 + round * 100;
    let added: Vec<String> = (base..base + 40).map(|id| item(rng, id)).collect();
    insert(s, "items", &added);
    let c = rng.below(20);
    let p = rng.below(50);
    for sql in [
        format!(
            "UPDATE items SET cat = cat + 1, price = price + 3 WHERE id BETWEEN {} AND {}",
            c * 30,
            c * 30 + 40
        ),
        format!("UPDATE items SET price = NULL, name = 'Banana' WHERE cat = {c} AND id < 600"),
        format!("DELETE FROM items WHERE price >= {p} AND price < {}", p + 3),
        format!("DELETE FROM items WHERE id > {base} AND id < {}", base + 5),
        format!(
            "INSERT INTO pairs VALUES ({}, {}, 'fig', 7), ({}, 0, 'x', NULL)",
            40 + round,
            round,
            50 + round
        ),
        format!("UPDATE pairs SET d = d + 1 WHERE a = {c}"),
        format!("DELETE FROM pairs WHERE a = {} AND b > 10", c + 2),
        format!("INSERT INTO heap VALUES (NULL, {p}, 1), ({c}, {p}, 2), (99, 0, 0)"),
        format!("UPDATE heap SET y = y + 1 WHERE x = {c}"),
        format!("DELETE FROM heap WHERE x = {} AND y < 20", c / 2),
        format!("INSERT INTO words VALUES ('a{round}', 3), ('zz{round}', NULL)"),
        format!("UPDATE words SET n = n + 1 WHERE n = {c}"),
        format!("DELETE FROM words WHERE n = {}", c + 1),
    ] {
        exec(s, &sql);
    }
}

fn differential(sc: &SharedCatalog, seed: u64, analyze: bool) {
    let mut rng = Rng(seed);
    let mut s = session(sc);
    setup(&mut s, &mut rng);
    if analyze {
        exec(&mut s, "ANALYZE TABLE items, pairs, heap, words");
    }
    compare(&mut s, &mut rng, 160, 60, "committed");

    // Empty whole leaves.
    exec(&mut s, "DELETE FROM items WHERE id BETWEEN 200 AND 700");
    exec(&mut s, "DELETE FROM items WHERE cat BETWEEN 3 AND 6");
    exec(&mut s, "DELETE FROM pairs WHERE a BETWEEN 5 AND 20");
    exec(&mut s, "DELETE FROM words WHERE w < 'w0200'");
    compare(&mut s, &mut rng, 60, 30, "after deletes");

    exec(&mut s, "BEGIN");
    change(&mut s, &mut rng, 0);
    compare(&mut s, &mut rng, 80, 30, "own uncommitted changes");
    exec(&mut s, "ROLLBACK");

    // A snapshot that another session's commits leave behind, then also written to.
    exec(&mut s, "BEGIN");
    rows(&mut s, "SELECT COUNT(*) FROM items");
    let mut other = session(sc);
    change(&mut other, &mut rng, 1);
    compare(&mut s, &mut rng, 80, 30, "snapshot");
    exec(&mut s, "UPDATE items SET price = 7.25 WHERE id % 97 = 0");
    exec(
        &mut s,
        "INSERT INTO items VALUES (5000, 4, 'apple', 7.25, 1)",
    );
    compare(&mut s, &mut rng, 80, 30, "snapshot with own changes");
    exec(&mut s, "COMMIT");
    compare(&mut s, &mut rng, 40, 20, "after commit");
}

#[test]
fn indexed_order_matches_sorting_in_memory() {
    differential(&SharedCatalog::new(), 0x5EED_0001, false);
}

#[test]
fn indexed_order_matches_sorting_on_disk() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    differential(&sc, 0x5EED_0002, true);
}

/// The `type`, `key` and `Extra` of the only row of `EXPLAIN`.
fn explain(s: &mut Session, sql: &str) -> (String, String, String) {
    let plan = rows(s, &format!("EXPLAIN {sql}"));
    assert_eq!(plan.len(), 1, "{sql}: {plan:?}");
    (text(&plan[0][4]), text(&plan[0][6]), text(&plan[0][11]))
}

#[test]
fn the_shapes_that_an_index_answers_are_not_sorted() {
    let mut s = session(&SharedCatalog::new());
    let mut rng = Rng(3);
    setup(&mut s, &mut rng);
    for (sql, kind, key, extra) in [
        (
            "SELECT id, name FROM items ORDER BY price DESC LIMIT 20",
            "index",
            "k_price",
            "Backward index scan",
        ),
        (
            "SELECT id FROM items ORDER BY id LIMIT 20 OFFSET 500",
            "index",
            "PRIMARY",
            "Using index",
        ),
        (
            "SELECT id, name FROM items ORDER BY id DESC LIMIT 20",
            "index",
            "PRIMARY",
            "Backward index scan",
        ),
        (
            "SELECT id FROM items WHERE cat = 5 ORDER BY id DESC LIMIT 5",
            "ref",
            "k_cat",
            "Backward index scan; Using index",
        ),
        (
            "SELECT * FROM items WHERE cat = 5 ORDER BY price LIMIT 5",
            "ref",
            "k_cat_price",
            "Null",
        ),
        (
            "SELECT * FROM items WHERE qty = 3 ORDER BY price DESC LIMIT 5",
            "index",
            "k_price",
            "Using where; Backward index scan",
        ),
        (
            "SELECT id, price FROM items WHERE price < 50 ORDER BY price DESC, id DESC LIMIT 5",
            "range",
            "k_price",
            "Using where; Backward index scan; Using index",
        ),
        (
            "SELECT DISTINCT cat FROM items",
            "range",
            "k_cat",
            "Using index for group-by",
        ),
        (
            "SELECT COUNT(DISTINCT cat) FROM items",
            "range",
            "k_cat",
            "Using index for group-by",
        ),
        (
            "SELECT MIN(price), MAX(price) FROM items",
            "Null",
            "Null",
            "Select tables optimized away",
        ),
        (
            "SELECT MAX(id) FROM items",
            "Null",
            "Null",
            "Select tables optimized away",
        ),
        (
            "SELECT MAX(price) FROM items WHERE cat = 5",
            "Null",
            "Null",
            "Select tables optimized away",
        ),
    ] {
        assert_eq!(
            explain(&mut s, sql),
            (kind.to_owned(), key.to_owned(), extra.to_owned()),
            "{sql}"
        );
    }
    let tree = rows(
        &mut s,
        "EXPLAIN ANALYZE SELECT id, name FROM items ORDER BY price DESC LIMIT 20",
    );
    let tree = text(&tree[0][0]);
    assert!(
        tree.contains("Index scan on items using k_price (reverse)"),
        "{tree}"
    );
    assert!(!tree.contains("Sort"), "{tree}");
    assert!(!tree.contains("rows=1200"), "{tree}");
    for sql in [
        "SELECT MIN(price), MAX(price) FROM items",
        "SELECT COUNT(DISTINCT cat) FROM items",
        "SELECT id FROM items WHERE price < 50 ORDER BY price DESC, id DESC LIMIT 5",
    ] {
        let tree = text(&rows(&mut s, &format!("EXPLAIN ANALYZE {sql}"))[0][0]);
        assert!(!tree.contains("never executed"), "{sql}: {tree}");
        assert!(!tree.contains("Table scan"), "{sql}: {tree}");
    }
}
