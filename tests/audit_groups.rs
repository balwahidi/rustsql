//! GROUP_CONCAT, window functions, DISTINCT and joins give the same results in one pass over the
//! rows as when all rows are read first and the query is interpreted on them.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
            "rustsql_audit_groups_{}_{nanos}_{seq}",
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
        max_sql_bytes: 4 << 20,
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

/// The rows as text, with `NULL` for a missing value.
fn texts(s: &mut Session, sql: &str) -> Vec<String> {
    let text = |row: &Vec<Value>| {
        let values: Vec<String> = row.iter().map(ToString::to_string).collect();
        values.join("|")
    };
    rows(s, sql).iter().map(text).collect()
}

type Outcome = Result<Vec<String>, String>;

fn outcome(s: &mut Session, sql: &str, drop_last: bool) -> Outcome {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => Ok(rows
            .into_iter()
            .map(|mut row| {
                if drop_last {
                    row.pop();
                }
                format!("{row:?}")
            })
            .collect()),
        Ok(_) => panic!("{sql}: no rows"),
        Err(e) => {
            assert_ne!(e.errno, 1064, "{sql}: {}", e.message);
            Err(format!("{} {}", e.errno, e.message))
        }
    }
}

fn show(r: &Outcome) -> String {
    match r {
        Ok(rows) => format!("{} rows: {:?}", rows.len(), &rows[..rows.len().min(4)]),
        Err(e) => format!("error {e}"),
    }
}

/// Runs a query both ways. An assignment in the select list makes the server read all rows and
/// interpret the query on each of them.
fn check(s: &mut Session, items: &str, rest: &str) -> Result<usize, String> {
    let fast = format!("SELECT {items} FROM {rest}");
    let slow = format!("SELECT {items}, @groups_test := 1 FROM {rest}");
    let (fast_result, slow_result) = (outcome(s, &fast, false), outcome(s, &slow, true));
    let same = match (&fast_result, &slow_result) {
        // Rows in no order may come in any. Which of them a LIMIT keeps is open as well.
        (Ok(fast), Ok(slow)) if !rest.contains("ORDER BY") => {
            let in_order = |rows: &[String]| {
                let mut rows = rows.to_vec();
                rows.sort();
                rows
            };
            fast.len() == slow.len() && (rest.contains("LIMIT") || in_order(fast) == in_order(slow))
        }
        _ => fast_result == slow_result,
    };
    if same {
        return Ok(fast_result.map_or(0, |rows| rows.len()));
    }
    Err(format!(
        "{fast}\n  one pass: {}\n  normal:   {}",
        show(&fast_result),
        show(&slow_result)
    ))
}

fn check_all(s: &mut Session, label: &str, queries: &[(String, String)]) {
    let mut failures = String::new();
    let mut with_rows = 0;
    for (items, rest) in queries {
        match check(s, items, rest) {
            Ok(n) => with_rows += usize::from(n > 0),
            Err(e) => writeln!(failures, "[{label}] {e}").unwrap(),
        }
    }
    assert!(failures.is_empty(), "{failures}");
    assert!(
        with_rows * 2 > queries.len(),
        "[{label}] only {with_rows} of {} queries return rows",
        queries.len()
    );
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[usize::try_from(self.below(from.len() as u64)).unwrap()]
    }
}

const COLUMNS: &str = "g INT, k INT, i INT, bu BIGINT UNSIGNED, de DECIMAL(20,4), db DOUBLE, \
     dt DATE, ts DATETIME(6), en ENUM('x','Y','zz'), vc VARCHAR(20), \
     vb VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin, bn VARBINARY(10), js JSON";
const NAMES: &str = "id, g, k, i, bu, de, db, dt, ts, en, vc, vb, bn, js";
const EACH: &[&str] = &[
    "g", "i", "bu", "de", "db", "dt", "ts", "en", "vc", "vb", "bn", "js",
];

const TEXTS: &[&str] = &[
    "'abc'", "'ABC'", "'abd'", "''", "'é'", "'E'", "'a,c'", "'10'", "'zz top'", "'ﬀ'", "'ff'",
    "'a '",
];

fn random_row(r: &mut Random) -> String {
    let values = [
        r.below(9).to_string(),
        r.below(60).to_string(),
        (r.below(40) as i64 - 10).to_string(),
        r.pick(&["0", "1", "18446744073709551615", "9223372036854775808"])
            .to_owned(),
        r.pick(&["0", "1.5", "-1.5", "1.5000", "-0.0001", "123456789012.4567"])
            .to_owned(),
        r.pick(&["0", "-0.0", "1.5", "-2.25", "0.1", "98765432.125"])
            .to_owned(),
        r.pick(&["'2024-01-01'", "'2024-02-29'", "'1999-12-31'"])
            .to_owned(),
        r.pick(&["'2024-01-01 00:00:00'", "'2024-01-01 10:00:00.5'"])
            .to_owned(),
        r.pick(&["'x'", "'Y'", "'zz'"]).to_owned(),
        r.pick(TEXTS).to_owned(),
        r.pick(TEXTS).to_owned(),
        r.pick(&["'a'", "'A'", "x'00'", "x'0001'", "''"]).to_owned(),
        r.pick(&["'1'", "'[1, 2]'", "'{\"a\": 1}'", "'null'"])
            .to_owned(),
    ];
    let values: Vec<String> = values
        .into_iter()
        .map(|v| {
            if r.below(7) == 0 {
                "NULL".to_owned()
            } else {
                v
            }
        })
        .collect();
    values.join(", ")
}

fn insert(s: &mut Session, table: &str, r: &mut Random, ids: impl Iterator<Item = u64>) {
    let rows: Vec<String> = ids.map(|id| format!("({id}, {})", random_row(r))).collect();
    exec(
        s,
        &format!("INSERT INTO {table} ({NAMES}) VALUES {}", rows.join(", ")),
    );
}

/// A table of `count` rows and another one to join it with.
fn load(s: &mut Session, count: u64) {
    exec(s, "CREATE DATABASE IF NOT EXISTS app");
    exec(s, "USE app");
    exec(
        s,
        &format!(
            "CREATE TABLE t (id INT PRIMARY KEY, {COLUMNS}, KEY kk (k), KEY ki (k, i), \
             KEY gi (g, i), KEY kv (vc), KEY kde (de))"
        ),
    );
    exec(
        s,
        &format!("CREATE TABLE u (id INT PRIMARY KEY, {COLUMNS})"),
    );
    exec(
        s,
        &format!("CREATE TABLE none (id INT PRIMARY KEY, {COLUMNS})"),
    );
    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    for start in (0..count).step_by(500) {
        insert(
            s,
            "t",
            &mut r,
            (start..count.min(start + 500)).map(|n| n * 3 + 1),
        );
    }
    insert(s, "u", &mut r, (0..70).map(|n| 900 - n));
}

/// Little room for sorting and for groups, so that rows go to disk.
fn limit_memory(s: &mut Session) {
    exec(s, "SET sort_buffer_size = 32768");
    exec(s, "SET tmp_table_size = 1024, max_heap_table_size = 16384");
}

/// How often sorted rows on disk have been merged.
fn spilled(s: &mut Session) -> u64 {
    let rows = texts(s, "SHOW SESSION STATUS LIKE 'Sort_merge_passes'");
    rows[0].rsplit('|').next().unwrap().parse().unwrap()
}

/// Changes that only some transactions see.
fn change(s: &mut Session, r: &mut Random, first: u64) {
    exec(s, "DELETE FROM t WHERE id % 7 = 1");
    exec(
        s,
        "UPDATE t SET i = i + 3, k = k + 1, vb = 'new' WHERE id % 5 = 0",
    );
    insert(s, "t", r, [first, first + 1, first + 2].into_iter());
}

/// Runs the queries on stored tables, with little memory, on tables in memory, and in
/// transactions that see rows other than the stored ones.
fn compare(queries: &[(String, String)]) {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut a = session(&sc);
    load(&mut a, 400);
    check_all(&mut a, "stored", queries);
    let mut small = session(&sc);
    limit_memory(&mut small);
    check_all(&mut small, "little memory", queries);
    // One of three is enough for the rest.
    let queries: &[(String, String)] = &queries.iter().step_by(3).cloned().collect::<Vec<_>>();

    let mut r = Random(77);
    exec(&mut a, "BEGIN");
    change(&mut a, &mut r, 4000);
    check_all(&mut a, "own changes", queries);
    exec(&mut a, "ROLLBACK");
    exec(&mut a, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let before = texts(&mut a, "SELECT COUNT(*), SUM(i), SUM(k) FROM t");
    change(&mut session(&sc), &mut r, 5000);
    assert_eq!(
        before,
        texts(&mut a, "SELECT COUNT(*), SUM(i), SUM(k) FROM t")
    );
    check_all(&mut a, "snapshot", queries);
    exec(&mut a, "COMMIT");

    let mut memory = session(&SharedCatalog::new());
    load(&mut memory, 200);
    check_all(&mut memory, "in memory", queries);
}

fn pair(items: impl Into<String>, rest: impl Into<String>) -> (String, String) {
    (items.into(), rest.into())
}

#[test]
fn group_concat_gives_the_same_texts() {
    let mut queries = Vec::new();
    for e in EACH {
        for call in [
            format!("GROUP_CONCAT({e} ORDER BY id)"),
            format!("GROUP_CONCAT({e} ORDER BY {e}, id DESC SEPARATOR '')"),
            format!("GROUP_CONCAT(DISTINCT {e} ORDER BY {e})"),
            format!("GROUP_CONCAT(DISTINCT {e} ORDER BY {e} DESC SEPARATOR ' é ')"),
            format!("GROUP_CONCAT(id ORDER BY {e} DESC, id)"),
            format!("GROUP_CONCAT(id, ':', {e} ORDER BY i, id)"),
        ] {
            queries.push(pair(format!("g, {call}"), "t GROUP BY g"));
            queries.push(pair(call.clone(), "t"));
            queries.push(pair(
                format!("g, {call} AS c, COUNT(*)"),
                "t WHERE i > 3 GROUP BY g HAVING c > '2' ORDER BY c, g",
            ));
            queries.push(pair(format!("g, {call}"), "t WHERE id < 900 GROUP BY g, i"));
        }
    }
    for call in [
        "GROUP_CONCAT(IF(i % 2, i, de) ORDER BY id)",
        "GROUP_CONCAT(DISTINCT IF(i % 2, i, de) ORDER BY IF(i % 2, i, de))",
        "GROUP_CONCAT(DISTINCT de / 3 ORDER BY de / 3)",
        "GROUP_CONCAT(vc, i ORDER BY id)",
        "GROUP_CONCAT(DISTINCT vc, i ORDER BY vc, i)",
        "GROUP_CONCAT(DISTINCT g, i ORDER BY i, g)",
        "GROUP_CONCAT(DISTINCT i % 5 ORDER BY i % 5)",
        "GROUP_CONCAT(DISTINCT vc ORDER BY id)",
        "GROUP_CONCAT(i + 1 ORDER BY 1, id)",
        "GROUP_CONCAT(i ORDER BY i, id), GROUP_CONCAT(DISTINCT vc ORDER BY vc), SUM(i)",
        "GROUP_CONCAT(NULL), GROUP_CONCAT('x' ORDER BY id), GROUP_CONCAT(DISTINCT 'x')",
        "CONCAT('<', GROUP_CONCAT(UPPER(vc) ORDER BY id SEPARATOR '|'), '>')",
        "LENGTH(GROUP_CONCAT(vb ORDER BY id)), COUNT(DISTINCT vb)",
        "GROUP_CONCAT(IF(i > 5, vc, NULL) ORDER BY id), MIN(vc)",
    ] {
        for rest in [
            "t",
            "t WHERE id < 0",
            "t WHERE id < 0 GROUP BY g",
            "t GROUP BY g",
            "t GROUP BY vc",
            "t GROUP BY g, en",
            "t GROUP BY g WITH ROLLUP",
            "t GROUP BY g, en WITH ROLLUP",
            "t GROUP BY g + 1 HAVING COUNT(*) > 4 ORDER BY COUNT(*), MIN(id) LIMIT 5",
            "(SELECT * FROM t WHERE i < 12) AS d GROUP BY g",
        ] {
            queries.push(pair(call, rest));
        }
    }
    for call in [
        "GROUP_CONCAT(y.vc ORDER BY x.id, y.id)",
        "GROUP_CONCAT(DISTINCT y.vb ORDER BY y.vb DESC), COUNT(*)",
        "GROUP_CONCAT(DISTINCT x.i, y.i ORDER BY y.i, x.i), SUM(y.i)",
        "GROUP_CONCAT(x.de, y.dt ORDER BY y.id DESC, x.id SEPARATOR ' ')",
    ] {
        for join in ["JOIN", "LEFT JOIN"] {
            for group in [
                "",
                "GROUP BY x.g",
                "GROUP BY y.vc",
                "GROUP BY x.g WITH ROLLUP",
            ] {
                queries.push(pair(
                    call,
                    format!("u AS x {join} t AS y ON y.k = x.k {group}"),
                ));
            }
        }
    }
    compare(&queries);
}

#[test]
fn group_concat_cuts_long_texts_and_says_so() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    exec(&mut s, "CREATE DATABASE IF NOT EXISTS app");
    exec(&mut s, "USE app");
    exec(
        &mut s,
        "CREATE TABLE c (id INT PRIMARY KEY, g INT, v VARCHAR(9))",
    );
    exec(
        &mut s,
        "INSERT INTO c VALUES (1,1,'aaa'),(2,1,'bbb'),(3,1,'ccc'),(4,2,'dd'),(5,2,'ee'),\
         (6,3,'fff'),(7,3,'ggg'),(8,3,'é€é'),(9,4,NULL)",
    );
    exec(&mut s, "SET group_concat_max_len = 6");
    // As MySQL 8.4 says.
    for (sql, expected, cut_at) in [
        (
            "SELECT g, GROUP_CONCAT(v ORDER BY id) FROM c GROUP BY g",
            vec!["1|aaa,bb", "2|dd,ee", "3|fff,gg", "4|NULL"],
            vec![2, 6],
        ),
        (
            "SELECT g, GROUP_CONCAT(v ORDER BY id DESC) FROM c GROUP BY g",
            vec!["1|ccc,bb", "2|ee,dd", "3|é€", "4|NULL"],
            vec![2, 5],
        ),
        (
            "SELECT g, GROUP_CONCAT(v ORDER BY id) FROM c GROUP BY g HAVING g < 3",
            vec!["1|aaa,bb", "2|dd,ee"],
            vec![2],
        ),
        (
            "SELECT GROUP_CONCAT(v ORDER BY id) FROM c",
            vec!["aaa,bb"],
            vec![2],
        ),
    ] {
        assert_eq!(texts(&mut s, sql), expected, "{sql}");
        let warnings: Vec<String> = cut_at
            .iter()
            .map(|row| format!("Warning|1260|Row {row} was cut by GROUP_CONCAT()"))
            .collect();
        assert_eq!(texts(&mut s, "SHOW WARNINGS"), warnings, "{sql}");
    }
    for len in [4, 5, 7, 8, 11, 100] {
        exec(&mut s, &format!("SET group_concat_max_len = {len}"));
        let calls = [
            "GROUP_CONCAT(v ORDER BY id)",
            "GROUP_CONCAT(v)",
            "GROUP_CONCAT(DISTINCT v ORDER BY v DESC SEPARATOR '€')",
            "GROUP_CONCAT(id, v ORDER BY v)",
        ];
        for call in calls {
            for rest in ["c", "c GROUP BY g", "c GROUP BY g WITH ROLLUP"] {
                let found = check(&mut s, call, rest);
                assert!(found.is_ok(), "length {len}: {}", found.unwrap_err());
            }
        }
    }
}

const FUNCTIONS: &[&str] = &[
    "ROW_NUMBER()",
    "RANK()",
    "DENSE_RANK()",
    "PERCENT_RANK()",
    "CUME_DIST()",
    "NTILE(3)",
    "COUNT(*)",
    "COUNT(#)",
    "MIN(#)",
    "MAX(#)",
    "FIRST_VALUE(#)",
    "LAST_VALUE(#)",
    "LAG(#)",
    "LEAD(#, 2)",
    "LAG(#, 1, #)",
    "LEAD(#, 1, NULL)",
    "LAG(#, 0)",
    "LAG(de, 1, -9)",
    "LEAD(vc, 2, 7)",
    "LAG(i, 1, 5)",
    "LEAD(i, 1, 2.5)",
    "NTH_VALUE(#, 2)",
];

/// Values that take the type of several branches, and quotients with digits that are not shown.
const BRANCHES: [&str; 6] = [
    "IF(i % 2, i, de)",
    "CASE WHEN i % 3 = 0 THEN g ELSE de END, i % 2",
    "IFNULL(de, i), COALESCE(i, de)",
    "IF(i % 2, i, db), IF(i % 3, g, vc)",
    "de / 3, i / 7",
    "IF(i % 2, i, de), 1, 2, 3, IF(i % 2, i, de / 3)",
];

/// What windows are over; all orders are total or say nothing about rows that are equal.
const WINDOWS: &[&str] = &[
    "ORDER BY i, id",
    "PARTITION BY g ORDER BY i DESC, id",
    "PARTITION BY g, en ORDER BY de, id DESC",
    "PARTITION BY vc ORDER BY vb, id",
    "PARTITION BY i % 3 ORDER BY id",
    "PARTITION BY g ORDER BY i, id ROWS UNBOUNDED PRECEDING",
    "PARTITION BY g ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
    "PARTITION BY g ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING",
    "PARTITION BY g ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING",
    "PARTITION BY g ORDER BY i RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
    "PARTITION BY g ORDER BY id ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING",
];

#[test]
fn window_functions_give_the_same_values() {
    let mut queries = Vec::new();
    let mut n = 0;
    for window in WINDOWS {
        for function in FUNCTIONS {
            n += 1;
            let column = EACH[n % EACH.len()];
            let call = format!("{} OVER ({window})", function.replace('#', column));
            queries.push(pair(format!("id, {call}"), "t ORDER BY id"));
            if n % 3 == 0 {
                queries.push(pair(
                    format!("id, g, {call} AS w"),
                    "t WHERE i > 4 ORDER BY w, id",
                ));
            }
            if n % 5 == 0 {
                queries.push(pair(
                    format!("DISTINCT g, {call} AS w"),
                    "t ORDER BY g, w LIMIT 30",
                ));
            }
            if n % 7 == 0 {
                queries.push(pair(format!("id, {call}"), "t"));
            }
        }
        for column in ["g", "i", "bu", "de", "db", "vc"] {
            queries.push(pair(
                format!("id, SUM({column}) OVER ({window}), AVG({column}) OVER ({window})"),
                "t WHERE bu < 5 OR bu IS NULL ORDER BY id",
            ));
        }
        for column in EACH {
            queries.push(pair(
                format!(
                    "id, MAX({column}) OVER ({window}), COUNT({column}) OVER ({window}), \
                     LAG({column}, 3, {column}) OVER ({window})"
                ),
                "t ORDER BY id LIMIT 200",
            ));
        }
    }
    for column in ["IF(i % 2, i, de)", "de / 3", "IF(i % 3, g, vc)"] {
        for window in &WINDOWS[..4] {
            queries.push(pair(
                format!(
                    "id, MAX({column}) OVER ({window}), LAG({column}) OVER ({window}), \
                     FIRST_VALUE({column}) OVER ({window})"
                ),
                "t ORDER BY id",
            ));
            queries.push(pair(
                format!("DISTINCT g, MAX({column}) OVER ({window}) AS w"),
                "t ORDER BY g, w LIMIT 30",
            ));
        }
    }
    for column in EACH {
        for function in [
            "RANK()",
            "DENSE_RANK()",
            "CUME_DIST()",
            "SUM(i)",
            "COUNT(*)",
        ] {
            for window in [
                format!("ORDER BY {column}"),
                format!("PARTITION BY g ORDER BY {column} DESC"),
                format!("PARTITION BY {column} ORDER BY i"),
            ] {
                queries.push(pair(
                    format!("id, {function} OVER ({window})"),
                    "t ORDER BY id",
                ));
            }
        }
    }
    for (items, rest) in [
        (
            "id, ROW_NUMBER() OVER (ORDER BY i, id) + RANK() OVER (ORDER BY i, id) AS s",
            "t ORDER BY s, id LIMIT 7, 30",
        ),
        (
            "id, ROW_NUMBER() OVER w, SUM(i) OVER w, SUM(i) OVER (w ROWS UNBOUNDED PRECEDING)",
            "t WINDOW w AS (PARTITION BY g ORDER BY id) ORDER BY id",
        ),
        (
            "id, i * 2, ROW_NUMBER() OVER (PARTITION BY i * 2 ORDER BY vc, id)",
            "t ORDER BY 2, 1",
        ),
        (
            "id, i - AVG(i) OVER (PARTITION BY g), IF(LAG(g) OVER (ORDER BY g, id) = g, 1, 0)",
            "t ORDER BY id",
        ),
        (
            "id",
            "t ORDER BY ROW_NUMBER() OVER (PARTITION BY g ORDER BY id), id",
        ),
        (
            "g, COUNT(*), RANK() OVER (ORDER BY COUNT(*) DESC, g)",
            "t GROUP BY g ORDER BY g",
        ),
        (
            "g, SUM(i), SUM(SUM(i)) OVER (ORDER BY g)",
            "t GROUP BY g HAVING COUNT(*) > 3 ORDER BY g",
        ),
        (
            "x.id, y.id, ROW_NUMBER() OVER (PARTITION BY x.g ORDER BY y.i, y.id, x.id)",
            "u AS x JOIN t AS y ON y.k = x.k ORDER BY x.id, y.id",
        ),
        (
            "x.id, y.id, SUM(y.i) OVER (PARTITION BY x.id ORDER BY y.id)",
            "u AS x LEFT JOIN t AS y ON y.k = x.k AND y.i > 3 ORDER BY x.id, y.id",
        ),
        (
            "g, id",
            "(SELECT g, id, ROW_NUMBER() OVER (PARTITION BY g ORDER BY i, id) AS n FROM t) AS d \
             WHERE n <= 3 ORDER BY g, n",
        ),
        ("id, SUM(i) OVER (ORDER BY id)", "t WHERE id < 0"),
        ("id, NTILE(1000) OVER (ORDER BY id)", "t ORDER BY id"),
        (
            "id, (SELECT COUNT(*) FROM u WHERE u.g = t.g), RANK() OVER (ORDER BY g, id)",
            "t ORDER BY id",
        ),
    ] {
        queries.push(pair(items, rest));
    }
    for window in ["", "PARTITION BY g", "PARTITION BY vc, en"] {
        for column in EACH {
            let calls = [
                "COUNT(#)",
                "MIN(#)",
                "MAX(#)",
                "COUNT(*)",
                "RANK()",
                "CUME_DIST()",
            ]
            .map(|call| format!("{} OVER ({window})", call.replace('#', column)));
            queries.push(pair(format!("id, {}", calls.join(", ")), "t ORDER BY id"));
        }
        for call in ["SUM(i)", "SUM(de)", "AVG(i)", "AVG(de)"] {
            queries.push(pair(format!("id, {call} OVER ({window})"), "t"));
        }
    }
    compare(&queries);

    // Rows that nothing orders are in the order in which the table was read.
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    load(&mut s, 700);
    let mut queries = Vec::new();
    for window in ["", "PARTITION BY g", "PARTITION BY g ORDER BY en"] {
        for (n, function) in FUNCTIONS.iter().enumerate() {
            let call = function.replace('#', EACH[n % EACH.len()]);
            queries.push(pair(format!("id, {call} OVER ({window})"), "t ORDER BY id"));
        }
    }
    check_all(&mut s, "in the order read", &queries);
}

#[test]
fn distinct_rows_are_the_same() {
    let mut queries = Vec::new();
    let mut add = |items: &str, rest: String| queries.push(pair(format!("DISTINCT {items}"), rest));
    for (n, column) in EACH.iter().enumerate() {
        let other = EACH[(n + 5) % EACH.len()];
        for items in [
            (*column).to_owned(),
            format!("{column}, {other}"),
            format!("{other}, {column}, i % 2"),
        ] {
            add(&items, "t".to_owned());
            add(&items, "t LIMIT 5".to_owned());
            add(&items, "t WHERE i > 5".to_owned());
            add(&items, format!("t ORDER BY {items}"));
            add(&items, format!("t ORDER BY {items} LIMIT 2, 6"));
            add(&items, format!("t GROUP BY {items}, k"));
        }
        add(
            &format!("x.{column}, y.g"),
            "u AS x JOIN t AS y ON y.k = x.k".to_owned(),
        );
    }
    for items in BRANCHES {
        add(items, "t".to_owned());
        add(items, "t LIMIT 5".to_owned());
        add(items, format!("t ORDER BY {items}"));
        add(items, format!("t ORDER BY {items} LIMIT 2, 6"));
        add(items, format!("t GROUP BY {items}, k"));
        add(items, "u JOIN t USING (k, i, g, de, db)".to_owned());
    }
    compare(&queries);

    let mut s = session(&SharedCatalog::new());
    load(&mut s, 400);
    for (n, column) in EACH.iter().enumerate() {
        let other = EACH[(n + 3) % EACH.len()];
        for items in [(*column).to_owned(), format!("{column}, {other}")] {
            for rest in ["t", "t WHERE i > 3", "t LIMIT 9", "none"] {
                let expected = rows(&mut s, &format!("SELECT DISTINCT {items} FROM {rest}")).len();
                for sql in [
                    format!("SELECT COUNT(*) FROM (SELECT DISTINCT {items} FROM {rest}) AS d"),
                    format!(
                        "WITH d AS (SELECT DISTINCT {items} FROM {rest}) SELECT COUNT(*) FROM d"
                    ),
                    format!(
                        "SELECT COUNT(*) FROM (SELECT DISTINCT {items} FROM {rest}) AS d WHERE 1 = 1"
                    ),
                ] {
                    assert_eq!(texts(&mut s, &sql), [expected.to_string()], "{sql}");
                }
            }
        }
    }
}

/// The rows of a query in no order.
fn sorted(s: &mut Session, sql: &str) -> Outcome {
    outcome(s, sql, false).map(|mut rows| {
        rows.sort();
        rows
    })
}

#[test]
fn joins_through_an_index_find_the_same_rows() {
    let queries: Vec<String> = [
        "SELECT x.id, COUNT(y.id), SUM(y.i) FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k GROUP BY x.id",
        "SELECT x.id, COUNT(*) FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k GROUP BY x.id",
        "SELECT COUNT(*) FROM u AS x JOIN t AS y@ ON y.k = x.k",
        "SELECT COUNT(*) FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k",
        "SELECT COUNT(y.k) FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k AND y.i > 3",
        "SELECT x.id, y.id, y.i FROM u AS x JOIN t AS y@ ON y.k = x.k WHERE x.i < y.i",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k AND y.i = x.i",
        "SELECT x.id, y.id FROM u AS x JOIN t AS y@ ON y.k = x.k AND y.i = 5",
        "SELECT x.id, y.id, y.vb FROM u AS x JOIN t AS y@ ON y.k = x.k",
        "SELECT x.id, y.id, y.vc FROM u AS x LEFT JOIN t AS y@ ON y.vc = x.vc",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.vc = x.vb",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.db",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.de",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.bu",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.vc",
        "SELECT x.id, y.id FROM u AS x LEFT JOIN t AS y@ ON y.de = x.de",
        "SELECT x.id FROM u AS x LEFT JOIN t AS y@ ON y.k = x.k WHERE y.id IS NULL",
        "SELECT x.id FROM u AS x WHERE NOT EXISTS (SELECT * FROM t AS y@ WHERE y.k = x.k)",
        "SELECT x.id FROM u AS x WHERE x.k IN (SELECT y.k FROM t AS y@ WHERE y.i > 2)",
        "SELECT x.id, y.id, z.id FROM u AS x JOIN t AS y@ ON y.k = x.k LEFT JOIN u AS z ON z.g = y.i",
        "SELECT x.g, y.k, COUNT(*) FROM u AS x JOIN t AS y@ USING (k) GROUP BY x.g, y.k",
        "SELECT x.id, y.id FROM u AS x NATURAL JOIN (SELECT k, id + 0 AS o FROM t) AS z \
         LEFT JOIN t AS y@ ON y.k = x.k AND y.id = z.o",
    ]
    .map(str::to_owned)
    .to_vec();
    let compare = |s: &mut Session, label: &str| {
        let mut with_rows = 0;
        for sql in &queries {
            let plain = sorted(s, &sql.replace('@', " IGNORE INDEX (kk, ki, gi, kv, kde)"));
            for hint in [
                "",
                " FORCE INDEX (kk)",
                " FORCE INDEX (ki)",
                " FORCE INDEX (kv)",
            ] {
                let sql = sql.replace('@', hint);
                let found = sorted(s, &sql);
                assert_eq!(found, plain, "[{label}] {sql}");
            }
            with_rows += usize::from(plain.is_ok_and(|rows| !rows.is_empty()));
        }
        assert!(with_rows + 3 > queries.len(), "[{label}] {with_rows}");
    };
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut a = session(&sc);
    load(&mut a, 500);
    compare(&mut a, "stored");
    let mut small = session(&sc);
    limit_memory(&mut small);
    compare(&mut small, "little memory");
    let mut r = Random(5);
    exec(&mut a, "BEGIN");
    change(&mut a, &mut r, 4000);
    compare(&mut a, "own changes");
    exec(&mut a, "ROLLBACK");
    exec(&mut a, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let before = texts(&mut a, "SELECT COUNT(*), SUM(k) FROM t");
    change(&mut session(&sc), &mut r, 5000);
    compare(&mut a, "snapshot");
    assert_eq!(before, texts(&mut a, "SELECT COUNT(*), SUM(k) FROM t"));
    exec(&mut a, "COMMIT");
    compare(&mut a, "after changes");
    let mut memory = session(&SharedCatalog::new());
    load(&mut memory, 200);
    compare(&mut memory, "in memory");
}

const LARGE: &[&str] = &[
    "SELECT g, LENGTH(GROUP_CONCAT(vc, id ORDER BY i, id)) FROM t GROUP BY g",
    "SELECT LENGTH(GROUP_CONCAT(DISTINCT id, vb ORDER BY vb, id)) FROM t",
    "SELECT id, ROW_NUMBER() OVER (PARTITION BY g ORDER BY vc, id) FROM t",
    "SELECT id, vc, SUM(i) OVER (ORDER BY vb, id) FROM t",
    "SELECT DISTINCT id, vc FROM t",
    "SELECT COUNT(*) FROM (SELECT DISTINCT id, vc FROM t) AS d",
];

#[test]
fn windows_and_sorts_go_to_disk() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s, 3000);
    limit_memory(&mut s);
    for (items, rest) in [
        (
            "id, vb, ROW_NUMBER() OVER (PARTITION BY g ORDER BY vb, id) AS n",
            "t ORDER BY g, n",
        ),
        (
            "id, SUM(i) OVER (ORDER BY vc, id), RANK() OVER (PARTITION BY g ORDER BY de DESC)",
            "t ORDER BY id",
        ),
        ("id, vb, js", "t ORDER BY vb DESC, id"),
    ] {
        let before = spilled(&mut s);
        rows(&mut s, &format!("SELECT {items} FROM {rest}"));
        assert!(spilled(&mut s) > before, "{items}: nothing went to disk");
        let found = check(&mut s, items, rest);
        assert_eq!(found, Ok(3000));
    }
}

#[test]
fn a_cancelled_query_stops() {
    let sc = SharedCatalog::new();
    load(&mut session(&sc), 3000);
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = session(&sc).with_cancel_flag(Arc::clone(&cancel));
    for sql in LARGE {
        cancel.store(false, Ordering::Relaxed);
        assert!(!rows(&mut s, sql).is_empty(), "{sql}");
        cancel.store(true, Ordering::Relaxed);
        let error = s.execute_one(sql).expect_err(sql);
        assert_eq!(error.errno, 1317, "{sql}: {}", error.message);
    }
}

#[test]
fn a_query_that_needs_too_much_memory_fails() {
    let sc = SharedCatalog::new();
    load(&mut session(&sc), 250);
    let config = SessionConfig {
        database: Some("app".to_owned()),
        // The least there is: 16 MiB.
        max_spill_bytes: 1 << 20,
        ..SessionConfig::default()
    };
    let mut s = Session::with_shared_catalog(config, sc.clone());
    exec(&mut s, "SET group_concat_max_len = 100000000");
    // 62,500 rows of 400 bytes.
    for sql in [
        "SELECT x.g, GROUP_CONCAT(y.id, LPAD('', 400, 'x') ORDER BY y.id) FROM t x, t y GROUP BY x.g",
        "SELECT GROUP_CONCAT(DISTINCT x.id, LPAD(y.id, 400, 'x')) FROM t x, t y",
        "SELECT LPAD(y.id, 400, 'x'), ROW_NUMBER() OVER (ORDER BY x.id, y.id) FROM t x, t y",
        "SELECT MAX(LPAD(y.id, 400, 'x')) OVER (PARTITION BY x.id ORDER BY y.id) FROM t x, t y",
        "SELECT DISTINCT x.id, LPAD(y.id, 400, 'x') FROM t x, t y",
        "SELECT COUNT(*) FROM (SELECT DISTINCT x.id, LPAD(y.id, 400, 'x') FROM t x, t y) AS d",
    ] {
        let error = match s.execute_one(sql) {
            Err(error) => error,
            Ok(QueryOutput::Rows { rows, .. }) => panic!("{sql}: {} rows", rows.len()),
            Ok(other) => panic!("{sql}: {other:?}"),
        };
        assert_eq!(error.errno, 1038, "{sql}: {}", error.message);
        // The next statement has all of it again.
        let count = "SELECT COUNT(*) FROM (SELECT DISTINCT g FROM t) AS d";
        assert_eq!(texts(&mut s, count), ["10"]);
    }
}

/// A query that is started in one pass and has to be done in the general way after all warns of
/// each problem once.
#[test]
fn an_abandoned_attempt_leaves_no_warnings() {
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    exec(&mut s, "CREATE DATABASE IF NOT EXISTS app");
    exec(&mut s, "USE app");
    exec(
        &mut s,
        "CREATE TABLE w (id INT PRIMARY KEY, g INT, js JSON)",
    );
    exec(
        &mut s,
        "INSERT INTO w VALUES (1, 1, NULL), (2, 1, NULL), (3, 2, NULL), (4, 2, '[1]'), (5, 3, '2')",
    );
    exec(&mut s, "CREATE TABLE one (g INT)");
    exec(&mut s, "INSERT INTO one VALUES (1), (2), (3)");
    exec(&mut s, "SET sql_mode = 'ERROR_FOR_DIVISION_BY_ZERO'");
    for sql in [
        // The first documents are NULL, so it takes a while to see that there are some.
        "SELECT js, SUM(id / (g - g)) FROM w GROUP BY js",
        "SELECT w.js, SUM(w.id / (w.g - w.g)) FROM one JOIN w ON w.g = one.g GROUP BY w.js",
        "SELECT id / (g - g), js FROM w ORDER BY js",
        "SELECT w.id / (w.g - w.g), w.js FROM one JOIN w ON w.g = one.g ORDER BY w.js",
        "SELECT g, SUM(id / (g - g)), GROUP_CONCAT(id ORDER BY js, id) FROM w GROUP BY g",
        "SELECT id / (g - g), ROW_NUMBER() OVER (ORDER BY js, id) FROM w",
        "SELECT DISTINCT id / (g - g), js FROM w",
    ] {
        rows(&mut s, sql);
        // MySQL has one for each row.
        let warnings = texts(&mut s, "SHOW WARNINGS");
        let divisions = warnings.iter().filter(|w| w.contains("|1365|")).count();
        assert_eq!(divisions, 5, "{sql}: {warnings:?}");
    }
    // Warnings about strings, of which there are four.
    for sql in [
        "SELECT js, SUM(CONCAT('1x', id)) FROM w WHERE id > 1 GROUP BY js",
        "SELECT 0 + CONCAT('1x', id), js FROM w WHERE id > 1 ORDER BY js",
        "SELECT DISTINCT 0 + CONCAT('1x', w.id), js FROM one JOIN w ON w.g = one.g WHERE w.id > 1",
        "SELECT g, SUM(CONCAT('1x', id)), GROUP_CONCAT(id ORDER BY js, id) FROM w WHERE id > 1 \
         GROUP BY g",
    ] {
        rows(&mut s, sql);
        let warnings = texts(&mut s, "SHOW WARNINGS");
        let mut expected: Vec<String> = (2..=5)
            .map(|id| format!("Warning|1292|Truncated incorrect DOUBLE value: '1x{id}'"))
            .collect();
        expected.retain(|w| !warnings.contains(w));
        assert_eq!(
            (warnings.len(), expected),
            (4, vec![]),
            "{sql}: {warnings:?}"
        );
    }
}

#[test]
fn having_keeps_the_same_groups_in_the_same_order() {
    let mut queries = Vec::new();
    for column in EACH.iter().filter(|c| **c != "js") {
        for having in [
            "COUNT(*) > 2",
            "n > 3 AND m IS NOT NULL",
            "MAX(i) > 30 OR MIN(id) < 40",
            "n < 0",
            "n / (n - 2) > 1",
            "(SELECT COUNT(*) FROM u WHERE u.g = m) > 6",
        ] {
            for rest in ["", " ORDER BY n DESC LIMIT 7", " ORDER BY m DESC, 1"] {
                queries.push(pair(
                    format!("{column}, COUNT(*) AS n, MIN(g) AS m"),
                    format!("t GROUP BY {column}, i % 4 HAVING {having}{rest}"),
                ));
            }
        }
        queries.push(pair(
            format!("{column}, GROUP_CONCAT(id ORDER BY id) AS ids"),
            format!("t GROUP BY {column} HAVING COUNT(*) > 40 OR ids LIKE '1%'"),
        ));
        queries.push(pair(
            format!("x.{column}, COUNT(y.id) AS n, x.id"),
            format!("u AS x LEFT JOIN t AS y ON y.k = x.k GROUP BY x.id HAVING n > 5 AND x.{column} IS NOT NULL"),
        ));
    }
    compare(&queries);

    // Rows without an order come as the general path gives them: in that of the groups.
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    load(&mut s, 400);
    exec(&mut s, "SET sql_mode = 'ERROR_FOR_DIVISION_BY_ZERO'");
    // Each group that has the problem says so once.
    for (sql, problems) in [
        (
            "SELECT vb, COUNT(*) AS n@ FROM t GROUP BY vb HAVING n > 3",
            "SELECT 0",
        ),
        (
            "SELECT i, COUNT(*) AS n@ FROM t GROUP BY i HAVING 1 / (i % 2) IS NULL",
            "SELECT COUNT(DISTINCT i) FROM t WHERE i % 2 = 0",
        ),
        (
            "SELECT vb, 1@ FROM t GROUP BY vb HAVING CONCAT(vb, 'x') + 0 < 5",
            "SELECT COUNT(DISTINCT vb) FROM t",
        ),
    ] {
        let count = texts(&mut s, problems)[0].parse::<usize>().unwrap();
        let mut found = Vec::new();
        for assign in ["", ", @groups_test := 1"] {
            let mut rows = rows(&mut s, &sql.replace('@', assign));
            rows.iter_mut().for_each(|row| row.truncate(2));
            let mut warnings = texts(&mut s, "SHOW WARNINGS");
            warnings.retain(|w| !w.contains("1287"));
            assert_eq!(warnings.len(), count, "{sql}: {warnings:?}");
            found.push((rows, warnings));
        }
        assert_eq!(found[0], found[1], "{sql}");
    }
}

/// Conditions of the outer query are checked while the rows of a derived table are computed.
#[test]
fn conditions_on_a_derived_table_find_the_same_rows() {
    let mut s = session(&SharedCatalog::new());
    load(&mut s, 200);
    check_derived(&mut s);

    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    load(&mut s, 1000);
    limit_memory(&mut s);
    let before = spilled(&mut s);
    check_derived(&mut s);
    assert!(spilled(&mut s) > before, "nothing went to disk");
}

fn check_derived(s: &mut Session) {
    let mut tables = Vec::new();
    for (n, column) in EACH.iter().enumerate() {
        let other = EACH[(n + 5) % EACH.len()];
        tables.push(format!(
            "{column} AS a, {other} AS b, \
             ROW_NUMBER() OVER (PARTITION BY {column} ORDER BY id) AS r FROM t"
        ));
        tables.push(format!("{column} AS a, {other} AS b, id % 5 AS r FROM t"));
    }
    for table in [
        "CONCAT(vc, 'x') AS a, de / 3 AS b, RANK() OVER (ORDER BY g) AS r FROM t",
        "1 / i AS a, vc + 0 AS b, ROW_NUMBER() OVER (PARTITION BY g ORDER BY id) AS r FROM t",
        "1 / i AS a, vc + 0 AS b, id AS r FROM t WHERE i % 2 = 0",
        "IF(i % 2, i, de) AS a, vc AS b, SUM(i) OVER (PARTITION BY g ORDER BY id) AS r FROM t",
        "x.g AS a, y.vc AS b, DENSE_RANK() OVER (PARTITION BY x.g ORDER BY y.i) AS r \
         FROM t AS x JOIN u AS y ON y.k = x.k",
        "g AS a, MAX(vc) AS b, COUNT(*) AS r FROM t GROUP BY g, k",
        "DISTINCT g AS a, vc AS b, i % 4 AS r FROM t",
        "g AS a, vc AS b, i AS r FROM t ORDER BY id LIMIT 50",
        "g AS a, vc AS b, i AS r FROM t HAVING i > 3",
        "g AS a, vc AS b, i AS r FROM t UNION ALL SELECT g, vb, k FROM t",
    ] {
        tables.push(table.to_owned());
    }
    let conditions = [
        "r <= 1",
        "r > 2 AND a IS NOT NULL",
        "NOT (r = 1) AND r IN (1, 2, 3, NULL)",
        "r BETWEEN 2 AND 4 OR a IS NULL",
        "a = b OR r = 1",
        "a = 'abc'",
        "a LIKE 'a%' AND r <= 5",
        "b > a",
        // A condition that gives warnings or fails sees the same rows as before.
        "r <= 3 AND 1 / (r - 2) IS NULL",
        "1 / (r - 2) IS NULL AND r <= 3",
        "r = 1 AND CONCAT(r, 'x') + 0 = 1",
        "a = 'x' AND r <= 2",
        "r <= 2 AND EXISTS (SELECT 1 FROM u WHERE u.k = d.r)",
        "r < 3 AND no_such_column = 1",
        "d.r < 3 AND 18446744073709551615 + r > 0",
    ];
    let mut with_rows = 0;
    let mut with_warnings = 0;
    for table in &tables {
        for condition in conditions {
            let mut found = Vec::new();
            // An assignment in the derived table makes the server compute all of its rows first.
            for first in ["", "@groups_test := 1 AS z, "] {
                let sql = match table.strip_prefix("DISTINCT ") {
                    Some(items) => format!("DISTINCT {first}{items}"),
                    None if table.contains("UNION") => table.clone(),
                    None => format!("{first}{table}"),
                };
                let sql = format!("SELECT a, b, r FROM (SELECT {sql}) AS d WHERE {condition}");
                let result = outcome(s, &sql, false).map(|mut rows| {
                    rows.sort();
                    rows
                });
                let mut warnings = texts(s, "SHOW WARNINGS");
                warnings.sort();
                found.push((sql, result, warnings));
            }
            let (sql, result, warnings) = &found[0];
            assert_eq!((result, warnings), (&found[1].1, &found[1].2), "{sql}");
            with_rows += usize::from(result.as_ref().is_ok_and(|rows| !rows.is_empty()));
            with_warnings += usize::from(!warnings.is_empty());
        }
    }
    assert!(
        with_rows * 2 > tables.len() * conditions.len(),
        "{with_rows}"
    );
    assert!(with_warnings > 20, "{with_warnings}");
}
