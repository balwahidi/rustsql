//! Filters and aggregates that are computed while a table is read give the same results as reading
//! all rows first and interpreting the query on them.

use std::fmt::Write as _;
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
            "rustsql_audit_scan_{}_{nanos}_{seq}",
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
        .unwrap_or_else(|e| panic!("{} {}: {sql}", e.errno, e.message))
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows
}

/// Runs a query both ways. An assignment in the select list makes the server read all rows and
/// interpret the query on each of them.
fn check(s: &mut Session, items: &str, rest: &str) -> Result<usize, String> {
    let fast = format!("SELECT {items} FROM {rest}");
    let slow = format!("SELECT {items}, @scan_test := 1 FROM {rest}");
    let mut outcome = |sql: &str, drop_last: bool| match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => Ok(rows
            .into_iter()
            .map(|mut row| {
                if drop_last {
                    row.pop();
                }
                format!("{row:?}")
            })
            .collect::<Vec<_>>()),
        Ok(_) => panic!("{sql}: no rows"),
        Err(e) => {
            assert_ne!(e.errno, 1064, "{sql}: {}", e.message);
            Err(format!("{} {}", e.errno, e.message))
        }
    };
    let (fast_result, slow_result) = (outcome(&fast, false), outcome(&slow, true));
    if fast_result == slow_result {
        return Ok(fast_result.map_or(0, |rows| rows.len()));
    }
    let show = |r: &Result<Vec<String>, String>| match r {
        Ok(rows) => format!("{} rows: {:?}", rows.len(), &rows[..rows.len().min(4)]),
        Err(e) => format!("error {e}"),
    };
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

const COLUMNS: &str = "ti TINYINT, su SMALLINT UNSIGNED, i INT, bu BIGINT UNSIGNED, \
     de DECIMAL(20,4), fl FLOAT, db DOUBLE, dt DATE, ts DATETIME(6), tm TIME, y YEAR, \
     b BIT(5), en ENUM('x','Y','zz'), st SET('a','b','c'), vc VARCHAR(20), \
     vb VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin, bn VARBINARY(10), js JSON";

const NAMES: &str = "id, ti, su, i, bu, de, fl, db, dt, ts, tm, y, b, en, st, vc, vb, bn, js";

const TEXTS: &[&str] = &[
    "'abc'", "'ABC'", "'abd'", "''", "'é'", "'E'", "'a_c'", "'a%c'", "'10'", "'zz top'", "'ﬀ'",
];

fn random_row(r: &mut Random) -> String {
    let values = [
        r.pick(&["-128", "-1", "0", "1", "5", "127"]).to_owned(),
        r.pick(&["0", "1", "5", "65535"]).to_owned(),
        r.below(40).to_string(),
        r.pick(&["0", "1", "18446744073709551615", "9223372036854775808"])
            .to_owned(),
        r.pick(&[
            "0",
            "1.5",
            "-1.5",
            "1.5000",
            "-0.0001",
            "1234567890123.4567",
        ])
        .to_owned(),
        r.pick(&["0", "1.5", "-2.25", "0.1", "123456"]).to_owned(),
        r.pick(&["0", "-0.0", "1.5", "-2.25", "0.1", "98765432.125"])
            .to_owned(),
        r.pick(&["'2024-01-01'", "'2024-02-29'", "'1999-12-31'"])
            .to_owned(),
        r.pick(&[
            "'2024-01-01 00:00:00'",
            "'2024-01-01 10:00:00.5'",
            "'1999-12-31 23:59:59.999999'",
        ])
        .to_owned(),
        r.pick(&["'00:00:00'", "'-12:30:00'", "'100:00:01'"])
            .to_owned(),
        r.pick(&["1999", "2024", "0"]).to_owned(),
        r.pick(&["0", "1", "31"]).to_owned(),
        r.pick(&["'x'", "'Y'", "'zz'"]).to_owned(),
        r.pick(&["''", "'a'", "'a,c'", "'b'"]).to_owned(),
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

/// Tables stored by primary key, without one, and by row id because the key has two columns.
fn load(s: &mut Session) {
    exec(s, "CREATE DATABASE IF NOT EXISTS app");
    exec(s, "USE app");
    exec(
        s,
        &format!("CREATE TABLE t (id INT PRIMARY KEY, {COLUMNS})"),
    );
    exec(s, &format!("CREATE TABLE heap (id INT, {COLUMNS})"));
    exec(
        s,
        &format!(
            "CREATE TABLE wide (id INT, {COLUMNS}, part INT DEFAULT 1, PRIMARY KEY (part, id))"
        ),
    );
    exec(
        s,
        "CREATE TABLE none (id INT PRIMARY KEY, a INT, s VARCHAR(9))",
    );
    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    for start in [1u64, 1000] {
        insert(s, "t", &mut r, (0..220).map(|n| start + n * 3));
    }
    insert(s, "heap", &mut r, (0..150).map(|n| 1000 - n));
    insert(s, "wide", &mut r, (0..150).map(|n| 1000 - n));
}

const CONDITIONS: &[&str] = &[
    "i = 5",
    "5 < i",
    "i <> 5",
    "i <=> NULL",
    "i <=> 7",
    "i = NULL",
    "NOT (i > 5)",
    "i BETWEEN 5 AND 20",
    "i NOT BETWEEN 5 AND 20",
    "i BETWEEN 20 AND 5",
    "i BETWEEN NULL AND 20",
    "i IN (1, 2, 3, 30)",
    "i NOT IN (1, 2, 3, 30)",
    "i IN (1, NULL, 3)",
    "i NOT IN (1, NULL, 3)",
    "i IN (1, '2', 3.0)",
    "i = '12'",
    "i > 12.5",
    "i > '12.5'",
    "i + 1 = 6",
    "i * 2 > ti - 3",
    "bu = 18446744073709551615",
    "bu > 9223372036854775807",
    "bu > -1",
    "bu IN (0, 18446744073709551615)",
    "su > ti",
    "ti",
    "NOT ti",
    "ti IS NULL",
    "ti IS NOT NULL AND i IS NULL",
    "de = 1.5",
    "de > '1'",
    "de BETWEEN -1.5 AND 1.5",
    "de IN (1.5, 0)",
    "fl = 1.5",
    "db = 0",
    "db < 1",
    "db",
    "dt = '2024-01-01'",
    "dt > '2024-01-01 00:00:01'",
    "dt >= '2024-1-1'",
    "dt BETWEEN '1999-01-01' AND '2024-01-01'",
    "dt = ts",
    "ts = '2024-01-01'",
    "ts > '2024-01-01 09:59:59'",
    "ts < CAST('2024-01-01' AS DATE)",
    "tm > '00:00:00'",
    "tm = '-12:30:00'",
    "y = 2024",
    "y > '2000'",
    "b = 1",
    "b",
    "en = 'y'",
    "en = 2",
    "en > 'x'",
    "en IN ('x', 'zz')",
    "st = 'a,c'",
    "st",
    "vc = 'ABC'",
    "vc = 'e'",
    "vc > 'abc'",
    "vc <> vb",
    "vc IN ('abc', 'zz TOP')",
    "vc BETWEEN 'a' AND 'b'",
    "vc = 10",
    "vb = 'ABC'",
    "vb = 'abc' COLLATE utf8mb4_0900_ai_ci",
    "vc LIKE 'a%'",
    "vc LIKE 'A_C'",
    "vc LIKE 'a\\_c'",
    "vc LIKE 'a|%c' ESCAPE '|'",
    "vc NOT LIKE '%b%'",
    "vc LIKE NULL",
    "vc LIKE vb",
    "vb LIKE 'A%'",
    "i LIKE '1%'",
    "en LIKE '%z%'",
    "bn = 'a'",
    "bn LIKE 'a%'",
    "bn > x'00'",
    "js = CAST('1' AS JSON)",
    "UPPER(vc) = 'ABC'",
    "LENGTH(vb) > 2 OR i < 3",
    "CASE WHEN i > 5 THEN ti ELSE su END > 0",
    "CASE ti WHEN 1 THEN TRUE WHEN 5 THEN NULL END",
    "i > 5 AND (ti = 1 OR su = 5) AND NOT (vc = 'abc')",
    "(i > 5) <> (ti > 0)",
    "COALESCE(i, 0) = 0",
    "1 = 1",
    "NULL",
    "i > (SELECT MIN(id) FROM none)",
    "id > 100 AND id <= 500",
    "id IN (1, 4, 1000, 5)",
    "id BETWEEN 10 AND 100 OR id = 1003",
    "vc = 3 + 'x'",
    "i + '2' = 7",
    "'1.5' + i > ti",
    "'1'",
    "' 0 '",
    "vc IN (vb, 'abc')",
    "vb IN ('ABC', 'zz TOP' COLLATE utf8mb4_0900_ai_ci)",
    "vb IN ('ABC', i)",
    "vc = CONCAT(vb, '')",
    "CASE WHEN i > 5 THEN vc ELSE i END > '3'",
    "CASE WHEN i > 5 THEN i ELSE vb END IN ('abc', 7, 12)",
    "CASE WHEN i > 5 THEN en ELSE 5 END >= 'x'",
    "CASE WHEN i > 5 THEN bn ELSE i END = '3'",
    "COALESCE(en, i) > '2'",
    "IF(i > 5, dt, 'none') > '2'",
    "missing = 1",
];

const AGGREGATES: &[&str] = &[
    "COUNT(*)",
    "COUNT(i), COUNT(DISTINCT i), SUM(i), AVG(i), MIN(i), MAX(i)",
    "SUM(ti), AVG(su), SUM(bu), MAX(bu), MIN(bu), COUNT(DISTINCT bu)",
    "SUM(de), AVG(de), MIN(de), MAX(de), COUNT(DISTINCT de), SUM(DISTINCT de)",
    "MIN(fl), MAX(fl), MIN(db), MAX(db), COUNT(DISTINCT db)",
    "MIN(dt), MAX(dt), MIN(ts), MAX(ts), MIN(tm), MAX(tm), MIN(y), MAX(y)",
    "MIN(b), MAX(b), COUNT(DISTINCT b), COUNT(DISTINCT en), COUNT(DISTINCT st)",
    "MIN(vb), MAX(vb), COUNT(DISTINCT vc), COUNT(DISTINCT vb), COUNT(DISTINCT bn)",
    "MIN(bn), MAX(bn), COUNT(js), COUNT(DISTINCT dt), COUNT(DISTINCT ts)",
    "SUM(i * 2 + 1), SUM(CASE WHEN i > 5 THEN 1 ELSE 0 END), SUM(i > 5), AVG(DISTINCT i)",
    "SUM(i) + COUNT(*), IFNULL(MAX(i), 0) * 2, COUNT(NULL), MAX(NULL), SUM(LENGTH(vb))",
    "COUNT(DISTINCT CASE WHEN i > 5 THEN ti END), MIN(CONCAT(vb, i))",
    "SUM(de / 3), AVG(i / 7) * 7, COUNT(DISTINCT i / 7), SUM(DISTINCT i / 7), MAX(i / 7)",
    "SUM(db), SUM(db * 1e3), AVG(DISTINCT db), SUM(DISTINCT fl), SUM(1.5e-3)",
    "GROUP_CONCAT(id ORDER BY id), COUNT(*)",
    "MIN(en), MAX(en), MIN(st), MAX(st), MIN(js)",
    "MIN(CASE WHEN i > 5 THEN i ELSE vb END), MAX(IFNULL(i, vc)), SUM('2'), SUM(i + '1.5')",
    "JSON_ARRAYAGG(i), COUNT(*)",
];

const KEYS: &[&str] = &[
    "i / 7",
    "db * 1e-3",
    "ti",
    "su",
    "i",
    "bu",
    "de",
    "fl",
    "db",
    "dt",
    "ts",
    "tm",
    "y",
    "b",
    "en",
    "st",
    "vb",
    "bn",
    "js",
    "i > 5",
    "i + 1",
    "LENGTH(vb)",
    "ti, vb",
    "vb, ti",
    "en, y, dt",
    "bn, vb",
    "CASE WHEN i > 5 THEN vb END",
    "CASE WHEN i > 5 THEN i ELSE vb END",
    "COALESCE(en, i)",
];

fn queries() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut add = |items: &str, rest: String| out.push((items.to_owned(), rest));
    for (n, condition) in CONDITIONS.iter().enumerate() {
        for table in ["t", "heap", "wide"] {
            add(
                "id, i, vc",
                format!("{table} WHERE {condition} ORDER BY id"),
            );
            let aggregates = AGGREGATES[n % AGGREGATES.len()];
            add(aggregates, format!("{table} WHERE {condition}"));
        }
        add("*", format!("t WHERE {condition}"));
        add("id, de", format!("wide WHERE {condition}"));
        add("id", format!("t WHERE {condition} LIMIT 3, 4"));
        let key = KEYS[n % KEYS.len()];
        add(
            &format!("{key}, COUNT(*)"),
            format!("t WHERE {condition} GROUP BY {key}"),
        );
    }
    for aggregates in AGGREGATES {
        add(aggregates, "t WHERE id < 0".to_owned());
        for table in ["t", "heap", "wide"] {
            add(aggregates, table.to_owned());
            add(aggregates, format!("{table} GROUP BY ti"));
        }
    }
    for (n, key) in KEYS.iter().enumerate() {
        let aggregates = AGGREGATES[n % AGGREGATES.len()];
        for table in ["t", "heap", "wide"] {
            add(
                &format!("{key}, {aggregates}"),
                format!("{table} GROUP BY {key}"),
            );
        }
        add(
            &format!("{key}, COUNT(*) AS n, SUM(i)"),
            format!("t GROUP BY {key} HAVING n > 2 AND SUM(i) > 30 ORDER BY n DESC, {key} LIMIT 9"),
        );
        add(
            "DISTINCT COUNT(*) AS n, MAX(i) - MIN(i) AS w",
            format!("t GROUP BY {key} HAVING w IS NOT NULL ORDER BY MAX(i) DESC, n, w"),
        );
    }
    for (items, rest) in [
        ("ti AS k, COUNT(*)", "GROUP BY 1 ORDER BY 1"),
        (
            "ti + 1 AS k, SUM(i)",
            "GROUP BY k HAVING k > 1 ORDER BY 2, k",
        ),
        (
            "ti + 1 AS k, SUM(i) AS total",
            "GROUP BY k + 1 ORDER BY total + k",
        ),
        ("MIN(i) AS ti, COUNT(*)", "GROUP BY ti ORDER BY 2 DESC, ti"),
        (
            "vc AS id, id AS vc",
            "WHERE id > 100 ORDER BY id, 2 LIMIT 40",
        ),
    ] {
        for table in ["t", "heap", "wide"] {
            add(items, format!("{table} {rest}"));
        }
    }
    for rest in [
        "t AS x WHERE x.i > 5 GROUP BY x.ti ORDER BY SUM(x.i) DESC, x.ti",
        "(SELECT ti, i, vb FROM t WHERE i > 3) AS x WHERE i < 30 GROUP BY ti",
        "(SELECT ti, SUM(bu) AS i FROM t GROUP BY ti) AS x WHERE i > 10 GROUP BY ti",
        "(SELECT ti, de AS i FROM t) AS x WHERE i IN (0, 1) GROUP BY ti",
        "t AS x JOIN heap AS y USING (i) WHERE i > 3 GROUP BY x.ti",
        "t AS x LEFT JOIN heap AS y ON x.i = y.i AND y.ti > 0 WHERE x.i > 3 GROUP BY y.ti",
    ] {
        let qualified = rest.contains(" x JOIN") || rest.contains("AS y");
        let ti = match (qualified, rest.contains("LEFT")) {
            (true, true) => "y.ti",
            (true, false) => "x.ti",
            _ => "ti",
        };
        let i = if rest.contains("LEFT") { "x.i" } else { "i" };
        add(
            &format!("{ti}, COUNT(*), SUM({i}), COUNT(DISTINCT {i})"),
            rest.to_owned(),
        );
    }
    out
}

fn compare_in(sc: &SharedCatalog, label: &str) {
    let queries = queries();
    let mut a = session(sc);
    load(&mut a);
    exec(&mut a, "SET sql_mode = 'STRICT_ALL_TABLES'");
    check_all(&mut a, label, &queries);

    // Changes that only this transaction sees.
    let mut r = Random(77);
    let change = |s: &mut Session, r: &mut Random, first: u64| {
        for table in ["t", "heap", "wide"] {
            exec(s, &format!("DELETE FROM {table} WHERE id % 7 = 1"));
            exec(
                s,
                &format!("UPDATE {table} SET i = i + 3, vb = 'new' WHERE id % 5 = 0"),
            );
            insert(s, table, r, [0, first, first + 1, 20_000].into_iter());
        }
        exec(s, "UPDATE t SET id = id + 10000 WHERE id % 11 = 2");
    };
    exec(&mut a, "BEGIN");
    change(&mut a, &mut r, 4002);
    check_all(&mut a, &format!("{label}, own changes"), &queries);
    exec(&mut a, "ROLLBACK");

    // Changes that another transaction commits, which this one must not see.
    exec(&mut a, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let before = rows(&mut a, "SELECT COUNT(*), SUM(i), SUM(id), MAX(vb) FROM t");
    let mut b = session(sc);
    change(&mut b, &mut r, 5002);
    let after = rows(&mut a, "SELECT COUNT(*), SUM(i), SUM(id), MAX(vb) FROM t");
    assert_eq!(before, after, "[{label}] the snapshot changed");
    check_all(&mut a, &format!("{label}, snapshot"), &queries);
    insert(&mut a, "t", &mut r, [7002, 7003].into_iter());
    exec(&mut a, "DELETE FROM t WHERE id = 7");
    check_all(
        &mut a,
        &format!("{label}, snapshot and own changes"),
        &queries,
    );
    exec(&mut a, "COMMIT");
    assert_ne!(
        before,
        rows(&mut a, "SELECT COUNT(*), SUM(i), SUM(id), MAX(vb) FROM t")
    );
}

#[test]
fn stored_tables_give_the_same_results() {
    let dir = TempDir::new();
    compare_in(&SharedCatalog::open(&dir.0).unwrap(), "stored");
}

#[test]
fn tables_in_memory_give_the_same_results() {
    compare_in(&SharedCatalog::new(), "in memory");
}

/// Conditions with subqueries on every column type, that depend on the row through `=` or not at all.
/// Function calls, with `$` for a column.
const CALLS: &[&str] = &[
    "IF($, vc, vb)",
    "IF(i > 5, $, i)",
    "IF(vc > 'b', $, 'none')",
    "IFNULL($, 'none')",
    "IFNULL($, i)",
    "IFNULL(NULLIF(i, 5), $)",
    "COALESCE(i, $)",
    "COALESCE(IF(i > 7, NULL, i), $, 0)",
    "NULLIF($, vc)",
    "NULLIF($, 5)",
    "UPPER($)",
    "LOWER($)",
    "LENGTH($)",
    "CHAR_LENGTH($)",
    "BIT_LENGTH($)",
    "CONCAT($, '-', vc)",
    "CONCAT(vb, $)",
    "CONCAT_WS($, vc, i, vb)",
    "CONCAT_WS(',', vc, $, NULL, vb)",
    "SUBSTRING($, 2)",
    "SUBSTRING($, 1, 2)",
    "SUBSTRING($, -2, 1)",
    "SUBSTRING(vc, i % 4, $)",
    "SUBSTRING(CONCAT('é', vc, 'ß'), -3, 2)",
    "SUBSTRING($, 0, 2)",
    "SUBSTRING($, 40)",
    "SUBSTRING($, 2, -1)",
    "SUBSTRING($, -9)",
    "LEFT($, 2)",
    "LEFT(CONCAT('é', $), 1)",
    "LEFT(vc, $)",
    "RIGHT($, 2)",
    "RIGHT(CONCAT(vc, 'é'), i % 5)",
    "RIGHT($, 0)",
    "TRIM(CONCAT('  ', $, ' '))",
    "LTRIM(CONCAT('  ', $, ' '))",
    "RTRIM(CONCAT('  ', $, ' '))",
    "TRIM(REPEAT(' ', i % 3))",
    "REPLACE($, '1', 'one')",
    "REPLACE(vc, 'a', $)",
    "REVERSE($)",
    "LPAD($, 12, 'xy')",
    "RPAD($, 3, 'xy')",
    "INSTR($, '1')",
    "INSTR(vc, $)",
    "LOCATE('B', $, 2)",
    "SUBSTRING_INDEX($, '-', 2)",
    "HEX($)",
    "UNHEX($)",
    "STRCMP($, vc)",
    "FIND_IN_SET($, 'abc,10,a')",
    "FIELD($, 5, i, '10')",
    "FIELD($, vc, 'abc', vb)",
    "ABS($)",
    "ROUND($)",
    "ROUND($, 1)",
    "ROUND(de, i % 4)",
    "FLOOR($)",
    "CEIL($)",
    "MOD($, 7)",
    "MOD(i, $)",
    "SQRT(ABS($))",
    "GREATEST($, i, 3)",
    "LEAST($, vc)",
    "YEAR($)",
    "MONTH($)",
    "DAYOFMONTH($)",
    "HOUR($)",
    "SECOND($)",
    "MICROSECOND($)",
    "DATEDIFF($, dt)",
    "TIME_TO_SEC($)",
    "SEC_TO_TIME($)",
    "ADDTIME($, '01:00:00')",
    "TIMEDIFF($, tm)",
    "REGEXP_LIKE($, '^[a-e].*c$')",
    "REGEXP_LIKE($, 'A', 'c')",
    "REGEXP_REPLACE($, '[0-9]+', '#')",
    "REGEXP_SUBSTR(vc, 'b.')",
    "$ REGEXP '1'",
    "vc REGEXP 'B|z.*t'",
    "vb NOT REGEXP 'B|z.*t'",
    "JSON_VALID($)",
    "JSON_TYPE($)",
    "JSON_EXTRACT($, '$.a')",
    "JSON_EXTRACT(js, '$.a', '$[0]')",
    "JSON_UNQUOTE(JSON_EXTRACT(js, '$.a'))",
    "JSON_LENGTH($)",
    "JSON_KEYS($)",
    "JSON_OBJECT('k', $)",
    "JSON_ARRAY($, vc)",
    "JSON_SET(js, '$.b', $)",
    "JSON_CONTAINS(js, '1')",
    "JSON_CONTAINS_PATH(js, 'one', '$.a')",
    "MD5($)",
    "CRC32($)",
    "SIGN($)",
    "ISNULL($)",
];

/// Conditions with many constants, of which each row equals few.
const LISTS: &[&str] = &[
    "i + 0 IN (1, 5, 7, 9, 20)",
    "i + 0 NOT IN (1, 5, 7, 9, 20)",
    "i + 0 IN (1, 5, NULL, 9, 20)",
    "i + 0 NOT IN (1, 5, NULL, 9, 20)",
    "bu + 0 IN (0, 1, 5, 18446744073709551615, 9)",
    "de IN (0, 1, 5, 7, 10)",
    "i + 0 IN (0, 1.5, 5, 7, 10)",
    "db IN (0, 1, 5, 7, 10)",
    "vc IN ('ABC', 'E', 'x', 'y', '')",
    "vc NOT IN ('ABC', 'E', 'x', 'y', NULL)",
    "vb IN ('ABC', 'E', 'x', 'y', '')",
    "LOWER(vb) IN ('abc', 'e', 'x', 'y', '')",
    "en IN ('X', 'zz', 'q', 'r')",
    "dt IN ('2024-01-01', '2024-02-29', '1999-12-31', '2000-01-01')",
    "i = 1 OR i = 5 OR i = 7 OR i = 9 OR i = 20",
    "NOT (i = 1 OR i = 5 OR i = 7 OR i = 9 OR i = 20)",
    "(i = 1 AND ti > 0) OR (i = 5 AND ti < 5) OR (i = 7 AND vc > 'b') OR (vc = 'abc' AND i = 9)",
    "NOT ((i = 1 AND ti > 0) OR (i = 5 AND ti < 5) OR (i = 7 AND ti = 1) OR (ti = 5 AND i = 5))",
    "(i = 1 AND ti = 5) OR (i = 1 AND ti = 1) OR (i = 5 AND ti = 1) OR (i = 5 AND ti = 0) OR dt IS NULL",
    "NOT ((i = 1 AND ti = 5) OR (i = 7 AND ti = 1) OR (i = 5 AND ti = 1) OR (i = 6 AND ti = 0) OR dt > '2000-01-01')",
    "(ti = 1 AND i = 1) OR (ti = 1 AND i = 5) OR (ti = 1 AND i = 7) OR (ti = 1 AND i = 9) OR (ti = 5 AND i = 9)",
    "vc = 'ABC' OR vc = 'E' OR vc = '10' OR vc = 'zz TOP' OR i = 5",
    "vb = 'ABC' AND i > 5 OR vb = 'E' OR vb = '10' OR vb = 'zz top' AND ti = 1",
    "NOT (vc = 'ABC' OR 'E' = vc OR vc = '10' AND i < 5 OR vc = '')",
    "en = 'x' OR en = 'Y' OR en = 'zz' OR en = 'w'",
    "i = 1 OR (i = 5 OR (i = 7 OR (i = 9 OR ti = 5)))",
    "su = 0 OR su = 1 OR su = 65535 OR su = 5 OR su = -1",
    "bu = 0 OR bu = 1 OR bu = 18446744073709551615 OR bu = 5 AND i > 5",
    "i = 1 OR i = NULL OR i = 5 OR i = 7 OR i = 9",
    "i = 1 OR i = 5 OR vc REGEXP 'b' OR i = 7 OR i = 9",
    "i = 1 OR i > 5 OR i = 7 OR i = 9 OR i <> 3",
    "CASE WHEN i = 1 OR i = 5 OR i = 7 OR i = 9 THEN ti ELSE su END > 1",
];

/// Conditions with operators and subqueries that have one value.
const OPERATORS: &[&str] = &[
    "i / 2 > 3",
    "i / ti > 1",
    "de / 3 > 0.5",
    "db / 0 IS NULL",
    "i % 3 = 1",
    "i % ti = 1",
    "de % 2 > 0.5",
    "-i < -5",
    "-de > 0",
    "-bu < 0",
    "+i = 5",
    "BINARY vc = 'abc'",
    "vc COLLATE utf8mb4_bin = 'ABC'",
    "vb COLLATE utf8mb4_0900_ai_ci = 'ABC'",
    "CAST(i AS CHAR) LIKE '1%'",
    "CAST(ts AS DATE) = dt",
    "CAST(de AS SIGNED) = 5",
    "CAST(db AS CHAR) > '1'",
    "CONVERT(vc USING utf8mb4) = 'abc'",
    "CAST(i AS DECIMAL(10,2)) / 4 > 1.25",
    "vc REGEXP '^[a-b].*C$'",
    "vc NOT REGEXP '^[a-b].*C$'",
    "vb REGEXP 'a'",
    "i REGEXP '^1'",
    "bn REGEXP 'a'",
    "vc REGEXP NULL",
    "vc REGEXP vb",
    "en REGEXP 'z'",
    "i > (SELECT AVG(i) FROM heap)",
    "i > (SELECT AVG(i) FROM heap) / 2 AND ti < (SELECT MAX(ti) FROM heap)",
    "i = (SELECT MIN(i) FROM heap WHERE i > 5)",
    "i <> (SELECT i FROM heap WHERE id < 0)",
    "NOT (i > (SELECT i FROM heap WHERE id < 0) AND ti = 1)",
    "vc = (SELECT MAX(vc) FROM heap)",
    "vb > (SELECT MIN(vc) FROM heap)",
    "dt > (SELECT MIN(dt) FROM heap)",
    "ts BETWEEN (SELECT MIN(ts) FROM heap) AND (SELECT MAX(dt) FROM heap)",
    "en = (SELECT MAX(en) FROM heap)",
    "CONCAT(vc, (SELECT MIN(vc) FROM heap)) > 'b'",
    "CASE WHEN i > (SELECT AVG(i) FROM heap) THEN vc ELSE vb END > 'b'",
    "IFNULL(i, (SELECT MAX(i) FROM heap)) > 5",
    "i IN (5, (SELECT MAX(i) FROM heap), 7)",
    "de > 1.2 * (SELECT AVG(de) FROM heap WHERE de > 0)",
];

fn condition_queries() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for condition in LISTS.iter().chain(OPERATORS) {
        for table in ["t", "wide"] {
            out.push((
                "COUNT(*), SUM(id)".to_owned(),
                format!("{table} WHERE {condition}"),
            ));
            out.push((
                "id".to_owned(),
                format!("{table} WHERE NOT ({condition}) ORDER BY id"),
            ));
        }
        out.push((
            format!("{condition} AS c, COUNT(*)"),
            "t GROUP BY c".to_owned(),
        ));
    }
    // Lists longer than anybody writes by hand, checked against a set of the same numbers.
    let mut r = Random(41);
    for columns in [["i", "ti"], ["ti", "su"]] {
        let pairs: Vec<String> = (0..600)
            .map(|_| {
                let (a, b) = (r.below(40), r.below(8));
                format!("({} = {a} AND {} = {b})", columns[0], columns[1])
            })
            .collect();
        out.push((
            "id".to_owned(),
            format!("t WHERE {} ORDER BY id", pairs.join(" OR ")),
        ));
    }
    out
}

#[test]
fn many_constants_and_operators_give_the_same_results() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s);
    check_all(&mut s, "conditions", &condition_queries());
}

/// A subquery that fails is an error only if a row needs its value.
#[test]
fn a_subquery_with_two_rows_fails_like_the_interpreter() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s);
    let several = "(SELECT i FROM heap WHERE i IS NOT NULL)";
    for (condition, errno) in [
        (format!("i > {several}"), Some(1242)),
        (format!("id < 0 AND i > {several}"), None),
        (format!("id < 0 AND (i > {several} OR ti = 1)"), None),
    ] {
        let sql = format!("SELECT COUNT(*) FROM t WHERE {condition}");
        assert_eq!(s.execute_one(&sql).err().map(|e| e.errno), errno, "{sql}");
    }
}

fn call_queries() -> Vec<(String, String)> {
    let columns: Vec<&str> = NAMES.split(", ").collect();
    let mut out = Vec::new();
    for call in CALLS {
        for column in &columns[..if call.contains('$') { columns.len() } else { 1 }] {
            // `$.a` is a path.
            let of = |c: &str| {
                call.replace("$,", &format!("{c},"))
                    .replace("$)", &format!("{c})"))
            };
            let e = of(column).replace("$ ", &format!("{column} "));
            let table = ["t", "wide"][out.len() % 2];
            out.push(match out.len() % 3 {
                0 => (
                    format!("COUNT({e}), CONCAT(MIN({e})), CONCAT(MAX({e})), COUNT(DISTINCT {e})"),
                    table.to_owned(),
                ),
                1 => (
                    format!("{e}, COUNT(*), SUM(i)"),
                    format!("{table} GROUP BY {e}"),
                ),
                _ => (
                    "id".to_owned(),
                    format!("{table} WHERE HEX({e}) >= '4' ORDER BY id"),
                ),
            });
            out.push((
                format!("GROUP_CONCAT({e} ORDER BY id)"),
                format!("{table} GROUP BY ti"),
            ));
        }
    }
    out
}

#[test]
fn functions_give_the_same_results() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s);
    check_all(&mut s, "functions", &call_queries());
}

/// Select lists with everything that happens to rows after the conditions.
fn projection_queries() -> Vec<(String, String)> {
    let columns: Vec<&str> = NAMES.split(", ").collect();
    let mut out = Vec::new();
    let mut add = |items: &str, rest: &str| out.push((items.to_owned(), rest.to_owned()));
    for (n, column) in columns.iter().enumerate() {
        let other = columns[(n * 5 + 3) % columns.len()];
        let table = ["t", "wide", "heap"][n % 3];
        add(&format!("DISTINCT {column}"), table);
        add(
            &format!("DISTINCT {column}, {other}"),
            &format!("{table} WHERE i > 9"),
        );
        add(
            &format!("DISTINCT {column} c"),
            &format!("{table} ORDER BY c LIMIT 1, 3"),
        );
        add(
            &format!("DISTINCT {other}, {column}"),
            &format!("{table} ORDER BY 2 DESC, 1 LIMIT 40"),
        );
        add(
            &format!("DISTINCT {column}"),
            &format!("{table} LIMIT 2, 2"),
        );
        add(
            &format!("DISTINCT COALESCE({column}, {column}) c"),
            &format!("{table} ORDER BY c"),
        );
        add(
            &format!("id, {column}"),
            &format!("{table} ORDER BY {column}, id"),
        );
        add(
            &format!("id, {column} c"),
            &format!("{table} ORDER BY c DESC, 1 DESC LIMIT 7, 30"),
        );
        add(
            &format!("{other}, {column}"),
            &format!("{table} ORDER BY {column} IS NULL, {column}, {other}, id LIMIT 25"),
        );
        add(
            &format!("id, {column} c"),
            &format!("{table} HAVING c IS NOT NULL ORDER BY id"),
        );
        add(
            &format!("id, IFNULL({column}, {other}) x, COALESCE({column}, {column}) y"),
            &format!("{table} ORDER BY id LIMIT 60"),
        );
    }
    for table in ["t", "wide", "heap"] {
        for (items, rest) in [
            ("DISTINCT i / 3", "T"),
            ("DISTINCT i / 3 q, ti", "T ORDER BY q DESC, ti LIMIT 5, 50"),
            ("DISTINCT de / 7, i % 2", "T ORDER BY 1, 2"),
            ("DISTINCT i % 4, UPPER(vc)", "T ORDER BY 1, 2 LIMIT 20"),
            ("DISTINCT vc", "T ORDER BY vc"),
            ("DISTINCT vc, LENGTH(vb)", "T ORDER BY LENGTH(vb), vc"),
            (
                "DISTINCT CASE WHEN i > 20 THEN 'x' ELSE ti END c",
                "T ORDER BY c",
            ),
            ("DISTINCT 1, NULL", "T"),
            ("DISTINCT *", "T ORDER BY id LIMIT 30"),
            ("*", "T ORDER BY i, id LIMIT 100, 20"),
            ("id, i + ti s", "T HAVING s > 10 ORDER BY s, id"),
            (
                "id, i + ti s",
                "T WHERE su > 0 HAVING s > 10 ORDER BY s DESC, id LIMIT 9",
            ),
            ("id, ti", "T HAVING ti > 0 AND id < 900 ORDER BY 2, 1"),
            ("id, i", "T ORDER BY i * -1, id DESC"),
            (
                "id, i",
                "T ORDER BY i % 3, ti + 1, UPPER(vb) DESC, id LIMIT 3, 40",
            ),
            ("id, UPPER(vb) vb", "T ORDER BY vb, id"),
            ("id, -id AS id2", "T ORDER BY id2 LIMIT 5"),
            ("id + 0 AS x, x.i", "T x ORDER BY x.i, x LIMIT 12"),
            ("id", "T ORDER BY id LIMIT 0"),
            ("id", "T ORDER BY i, id LIMIT 100000, 5"),
            ("id", "T ORDER BY i, id LIMIT 18446744073709551615"),
            ("id, i", "T WHERE i > 100000 ORDER BY i"),
            (
                "id, (SELECT MAX(a) FROM none) m",
                "T ORDER BY i, id LIMIT 4",
            ),
        ] {
            add(items, &rest.replacen('T', table, 1));
        }
    }
    for (items, rest) in [
        (
            "a.id, b.vc",
            "t a JOIN wide b ON a.id = b.id ORDER BY b.vc, a.id",
        ),
        (
            "DISTINCT a.ti, b.en",
            "t a JOIN wide b ON a.id = b.id ORDER BY 1, 2",
        ),
        (
            "DISTINCT a.i",
            "t a JOIN heap b ON a.i = b.i WHERE a.ti > 0 ORDER BY a.i DESC LIMIT 2, 9",
        ),
        (
            "a.id, b.id, a.i + b.i s",
            "t a JOIN heap b ON a.i = b.i HAVING s > 20 ORDER BY s, 1, 2",
        ),
        (
            "a.id, b.id",
            "t a LEFT JOIN wide b ON a.id = b.id ORDER BY b.id, a.id LIMIT 300, 40",
        ),
        (
            "id, t.i, wide.i",
            "t LEFT JOIN wide USING (id) ORDER BY id LIMIT 50",
        ),
        (
            "id, t.vc",
            "t RIGHT JOIN wide USING (id) ORDER BY id DESC LIMIT 50",
        ),
        (
            "DISTINCT id > 500, wide.ti",
            "t RIGHT JOIN wide USING (id) ORDER BY 1, 2",
        ),
        (
            "x.c, x.n",
            "(SELECT i c, COUNT(*) n FROM t GROUP BY i) x ORDER BY x.n DESC, x.c LIMIT 11",
        ),
        (
            "DISTINCT x.vc",
            "(SELECT vc, id FROM t WHERE id % 2 = 0) x ORDER BY 1",
        ),
    ] {
        add(items, rest);
    }
    out
}

#[test]
fn rows_are_computed_and_sorted_the_same_while_a_table_is_read() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s);
    let queries = projection_queries();
    check_all(&mut s, "stored", &queries);
    // Little memory, so sorted and distinct rows go through temporary files.
    exec(&mut s, "SET sort_buffer_size = 32768");
    exec(&mut s, "SET tmp_table_size = 1024");
    // The rows of a temporary file are in another order if the query asks for none.
    let ordered: Vec<_> = queries
        .iter()
        .filter(|(_, rest)| rest.contains("ORDER BY"))
        .cloned()
        .collect();
    check_all(&mut s, "with little memory", &ordered);
    let mut s = session(&SharedCatalog::new());
    load(&mut s);
    check_all(&mut s, "in memory", &queries);
}

/// What `UNION`, `INTERSECT` and `EXCEPT` return, against `EXISTS` with the same comparison.
#[test]
fn set_operations_agree_with_exists() {
    let dir = TempDir::new();
    let sc = SharedCatalog::open(&dir.0).unwrap();
    let mut s = session(&sc);
    load(&mut s);
    let sorted = |mut rows: Vec<Vec<Value>>| {
        rows.sort_by_cached_key(|row| format!("{row:?}"));
        rows
    };
    let mut failures = String::new();
    let mut compared = 0;
    for columns in [
        vec!["ti"],
        vec!["su"],
        vec!["i"],
        vec!["bu"],
        vec!["de"],
        vec!["fl"],
        vec!["db"],
        vec!["dt"],
        vec!["ts"],
        vec!["tm"],
        vec!["y"],
        vec!["b"],
        vec!["vc"],
        vec!["vb"],
        vec!["bn"],
        vec!["ti", "vc"],
        vec!["i", "dt", "vb"],
        vec!["de", "bu"],
        vec!["i / 3"],
    ] {
        let list = |table: &str| {
            let items: Vec<String> = columns
                .iter()
                .enumerate()
                .map(|(n, c)| format!("{c} AS c{n}"))
                .collect();
            format!("SELECT {} FROM {table}", items.join(", "))
        };
        let same: Vec<String> = (0..columns.len())
            .map(|n| format!("l.c{n} <=> r.c{n}"))
            .collect();
        let same = same.join(" AND ");
        let (left, right) = (
            list("t WHERE id % 3 <> 0 AND i < 30"),
            list("wide WHERE i > 10"),
        );
        let kept = |not: &str, left: &str, right: &str| {
            format!(
                "SELECT DISTINCT * FROM ({left}) l WHERE {not} EXISTS (SELECT 1 FROM ({right}) r WHERE {same})"
            )
        };
        let mut read = |sql: String| sorted(rows(&mut s, &sql));
        let both = read(kept("", &left, &right));
        let only_left = read(kept("NOT", &left, &right));
        let only_right = read(kept("NOT", &right, &left));
        let union = sorted([&both[..], &only_left, &only_right].concat());
        for tmp_table_size in [16_777_216, 1024] {
            exec(&mut s, &format!("SET tmp_table_size = {tmp_table_size}"));
            for (query, expected) in [
                (format!("{left} INTERSECT {right}"), &both),
                (format!("{left} EXCEPT {right}"), &only_left),
                (format!("{right} EXCEPT {left}"), &only_right),
                (format!("{left} UNION {right}"), &union),
            ] {
                let found = sorted(rows(&mut s, &query));
                compared += usize::from(!found.is_empty());
                if format!("{found:?}") != format!("{expected:?}") {
                    writeln!(
                        failures,
                        "{query}: {} rows instead of {}: {:?} / {:?}",
                        found.len(),
                        expected.len(),
                        &found[..found.len().min(5)],
                        &expected[..expected.len().min(5)]
                    )
                    .unwrap();
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures}");
    assert!(compared > 80, "only {compared} queries return rows");
}

fn set_queries() -> Vec<(String, String)> {
    let mut conditions = Vec::new();
    let columns = NAMES.split(", ").filter(|c| *c != "js");
    for c in columns {
        conditions.extend([
            format!("EXISTS (SELECT 1 FROM wide w WHERE w.{c} = t.{c} AND w.id < 60)"),
            format!("NOT EXISTS (SELECT 1 FROM heap h WHERE h.{c} = t.{c} AND h.ti = t.ti)"),
            format!("{c} IN (SELECT {c} FROM wide WHERE id < 60 AND {c} IS NOT NULL)"),
            format!("NOT {c} IN (SELECT w.{c} FROM wide w WHERE w.y = t.y)"),
        ]);
    }
    conditions.extend(
        [
            // Types that differ.
            "i IN (SELECT de FROM heap)",
            "de IN (SELECT i FROM heap)",
            "de = ANY (SELECT ti FROM heap WHERE ti = de)",
            "fl IN (SELECT db FROM wide)",
            "bu IN (SELECT i FROM heap)",
            "i IN (SELECT bu FROM heap)",
            "dt IN (SELECT ts FROM wide)",
            "EXISTS (SELECT 1 FROM wide w WHERE w.ts = t.dt)",
            "vc IN (SELECT vb FROM wide)",
            "bn IN (SELECT vc FROM wide)",
            "i IN (SELECT vc FROM wide)",
            "id IN (SELECT i + 1 FROM heap)",
            // NULL on either side, and no rows at all.
            "ti NOT IN (SELECT ti FROM heap)",
            "ti NOT IN (SELECT ti FROM heap WHERE ti IS NOT NULL)",
            "ti NOT IN (SELECT ti FROM heap WHERE id < 0)",
            "ti NOT IN (SELECT h.ti FROM heap h WHERE h.su = t.su AND h.id < 90)",
            "ti <> ALL (SELECT ti FROM heap WHERE id < 40 AND ti > 0)",
            // Several conditions, some of which have no set.
            "i > 0 AND id IN (SELECT i FROM heap) AND EXISTS (SELECT 1 FROM wide w WHERE w.y = t.y)",
            "ti > 5 AND EXISTS (SELECT 1 FROM heap h WHERE h.ti < t.ti AND h.su = t.su)",
            "id < 3 AND EXISTS (SELECT 1 FROM heap h WHERE h.id = t.id)",
            "id = 5 AND EXISTS (SELECT 1 FROM heap h WHERE h.id = t.id)",
            "EXISTS (SELECT 1 FROM heap h JOIN wide w ON w.id = h.id WHERE h.ti = t.ti AND w.y > 2000)",
            "EXISTS (SELECT 1 FROM heap h WHERE h.ti = t.ti LIMIT 3)",
            "ti IN (SELECT h.ti FROM heap h WHERE h.y = t.y ORDER BY h.id LIMIT 3)",
            "ti IN (SELECT DISTINCT ti FROM heap ORDER BY ti LIMIT 4)",
            "ti IN (SELECT ti FROM heap WHERE id < 9 UNION SELECT ti FROM wide WHERE id < 9)",
            "ti IN (SELECT MAX(h.ti) FROM heap h GROUP BY h.y)",
            "ti IN (SELECT h.ti + t.ti FROM heap h WHERE h.y = t.y)",
            "(ti IN (SELECT ti FROM heap WHERE id < 9) OR y = 2001)",
            "EXISTS (SELECT 1 FROM heap h WHERE h.i = t.i AND EXISTS (SELECT 1 FROM wide w WHERE w.id = h.id))",
            "id IN (SELECT h.id FROM heap h WHERE h.ti IN (SELECT w.ti FROM wide w WHERE w.y = t.y))",
            "js IN (SELECT js FROM heap)",
        ]
        .map(str::to_owned),
    );
    conditions
        .into_iter()
        .flat_map(|condition| {
            [
                (
                    "id, vc".to_owned(),
                    format!("t WHERE {condition} ORDER BY id"),
                ),
                (
                    "COUNT(*), MIN(id), MAX(vc)".to_owned(),
                    format!("t WHERE {condition}"),
                ),
                // An index has all columns.
                (
                    "COUNT(*), SUM(id)".to_owned(),
                    format!("small t WHERE {}", condition.replace("js", "vb")),
                ),
            ]
        })
        .collect()
}

/// Runs queries as they are, and in a session that evaluates every subquery for every row.
fn check_sets(s: &mut Session, reference: &mut Session, label: &str) {
    let outcome = |s: &mut Session, sql: &str| match s.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => Ok(rows),
        Ok(_) => panic!("{sql}: no rows"),
        Err(e) => {
            assert_ne!(e.errno, 1064, "{sql}: {}", e.message);
            Err(format!("{} {}", e.errno, e.message))
        }
    };
    let mut failures = String::new();
    let (mut found, mut errors) = (0, 0);
    let queries = set_queries();
    for (items, rest) in &queries {
        let sql = format!("SELECT {items} FROM {rest}");
        let (fast, slow) = (outcome(s, &sql), outcome(reference, &sql));
        errors += usize::from(slow.is_err());
        found += usize::from(slow.as_ref().is_ok_and(|rows| match rows.first() {
            Some(row) => row[0] != Value::BigInt(0),
            None => false,
        }));
        if fast != slow {
            let show = |r: &Result<Vec<Vec<Value>>, String>| match r {
                Ok(rows) => format!("{} rows: {:?}", rows.len(), &rows[..rows.len().min(4)]),
                Err(e) => format!("error {e}"),
            };
            writeln!(
                failures,
                "[{label}] {sql}\n  sets:   {}\n  normal: {}",
                show(&fast),
                show(&slow)
            )
            .unwrap();
        }
    }
    assert!(failures.is_empty(), "{failures}");
    assert!(
        found * 2 > queries.len() && errors * 8 < queries.len(),
        "[{label}] {found} of {} queries return rows, {errors} fail",
        queries.len()
    );
}

#[test]
fn subqueries_as_sets_give_the_same_results_on_stored_tables() {
    let dir = TempDir::new();
    compare_sets(&SharedCatalog::open(&dir.0).unwrap(), "stored");
}

#[test]
fn subqueries_as_sets_give_the_same_results_in_memory() {
    compare_sets(&SharedCatalog::new(), "in memory");
}

fn compare_sets(sc: &SharedCatalog, label: &str) {
    let mut a = session(sc);
    load(&mut a);
    exec(&mut a, "DELETE FROM t WHERE id > 200");
    // Their numbers go down from 1000.
    exec(&mut a, "DELETE FROM heap WHERE id <= 900");
    exec(&mut a, "DELETE FROM wide WHERE id <= 900");
    exec(&mut a, "UPDATE heap SET id = 1001 - id");
    exec(&mut a, "UPDATE wide SET id = 1001 - id");
    exec(
        &mut a,
        &format!("CREATE TABLE small (id INT PRIMARY KEY, {COLUMNS})"),
    );
    exec(&mut a, "INSERT INTO small SELECT * FROM t");
    for c in NAMES.split(", ").filter(|c| !matches!(*c, "id" | "js")) {
        exec(&mut a, &format!("CREATE INDEX k_{c} ON small ({c})"));
    }
    exec(&mut a, "CREATE INDEX k_ti_y ON heap (ti, y)");
    exec(&mut a, "CREATE INDEX k_i ON wide (i)");
    let reference = |sc: &SharedCatalog| {
        let mut s = session(sc);
        s.config_mut().force_full_scan = true;
        s
    };
    check_sets(&mut a, &mut reference(sc), label);

    exec(&mut a, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let mut before = reference(sc);
    exec(&mut before, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
    let mut r = Random(99);
    let mut b = session(sc);
    for table in ["t", "heap", "wide", "small"] {
        exec(&mut b, &format!("DELETE FROM {table} WHERE id % 7 = 1"));
        exec(
            &mut b,
            &format!("UPDATE {table} SET ti = 3, i = id WHERE id % 5 = 0"),
        );
        insert(&mut b, table, &mut r, [9000, 9001].into_iter());
    }
    check_sets(&mut a, &mut before, &format!("{label}, snapshot"));
    exec(&mut a, "COMMIT");
    check_sets(&mut a, &mut reference(sc), &format!("{label}, later"));
}

#[test]
fn an_aggregate_of_no_rows_is_one_row() {
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    load(&mut s);
    assert_eq!(
        rows(
            &mut s,
            "SELECT COUNT(*), SUM(a), MIN(s), COUNT(DISTINCT a) FROM none"
        ),
        [[Value::BigInt(0), Value::Null, Value::Null, Value::BigInt(0)]]
    );
    assert!(rows(&mut s, "SELECT a, COUNT(*) FROM none GROUP BY a").is_empty());
}

#[test]
fn outer_columns_in_a_subquery_are_constants_of_its_scan() {
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    load(&mut s);
    let rest = "(SELECT id, i, ti FROM heap WHERE id > 980) AS o ORDER BY id";
    for item in [
        "(SELECT COUNT(*) FROM t WHERE t.i > o.i)",
        "(SELECT SUM(t.i + o.i) FROM t WHERE t.i > o.i AND t.vb LIKE 'a%')",
        "(SELECT COUNT(DISTINCT t.ti) FROM t WHERE t.i < o.i OR o.ti IS NULL)",
    ] {
        let fast = rows(&mut s, &format!("SELECT id, i, ti, {item} FROM {rest}"));
        assert_eq!(fast.len(), 20);
        for row in fast {
            let text = |v: &Value| match v {
                Value::Null => "NULL".to_owned(),
                Value::TinyInt(n) => n.to_string(),
                Value::Int(n) => n.to_string(),
                Value::BigInt(n) => n.to_string(),
                other => panic!("{other:?}"),
            };
            let alone = item
                .replace("o.i", &text(&row[1]))
                .replace("o.ti", &text(&row[2]));
            let expected = rows(&mut s, &format!("SELECT {alone}, @scan_test := 1"));
            assert_eq!(row[3], expected[0][0], "{item} for {row:?}");
        }
    }
}

fn time(s: &mut Session, sql: &str) -> Duration {
    let start = Instant::now();
    exec(s, sql);
    start.elapsed()
}

#[test]
fn a_filtered_count_costs_less_than_reading_the_rows() {
    let dir = TempDir::new();
    let mut s = session(&SharedCatalog::open(&dir.0).unwrap());
    exec(&mut s, "CREATE DATABASE IF NOT EXISTS app");
    exec(&mut s, "USE app");
    exec(
        &mut s,
        "CREATE TABLE big (id INT PRIMARY KEY, a INT, name VARCHAR(60), note VARCHAR(60))",
    );
    for block in 0..20 {
        let rows: Vec<String> = (0..1000)
            .map(|n| {
                let id = block * 1000 + n;
                format!(
                    "({id}, {}, 'customer number {id}', 'a note about {id}')",
                    id % 97
                )
            })
            .collect();
        exec(
            &mut s,
            &format!("INSERT INTO big VALUES {}", rows.join(", ")),
        );
    }
    for tail in [
        "COUNT(*) FROM big WHERE name LIKE '%er 77%'",
        "SUM(a), AVG(a) FROM big WHERE a > 3 AND note IS NOT NULL",
        "a, COUNT(*) FROM big GROUP BY a",
    ] {
        // Other tests share the processor, so the fastest runs count, and more runs if in doubt.
        let (mut fast, mut slow) = (Duration::MAX, Duration::MAX);
        for run in 0..40 {
            fast = fast.min(time(&mut s, &format!("SELECT {tail}")));
            slow = slow.min(time(&mut s, &format!("SELECT @scan_test := 1, {tail}")));
            if run >= 2 && fast * 4 < slow * 3 {
                break;
            }
        }
        assert!(fast * 4 < slow * 3, "{tail}: {fast:?} against {slow:?}");
    }
}

/// The column of an `IS NULL` that nothing else in the query reads comes from the index entry too.
#[test]
fn a_null_check_reads_its_column_from_an_index() {
    let sc = SharedCatalog::new();
    let mut s = session(&sc);
    for sql in [
        "CREATE DATABASE IF NOT EXISTS app",
        "USE app",
        "CREATE TABLE t(id INT PRIMARY KEY, a INT, x INT, y INT, KEY xa(x, a))",
        "INSERT INTO t VALUES (1,NULL,5,1), (2,7,5,2), (3,NULL,6,3), (4,8,NULL,4), (5,9,6,5)",
        "CREATE TABLE o(k INT PRIMARY KEY, x INT, KEY(x))",
        "INSERT INTO o VALUES (1,5), (2,6), (3,NULL)",
    ] {
        exec(&mut s, sql);
    }
    for (query, expected) in [
        ("SELECT COUNT(*) FROM t WHERE a IS NULL", "2"),
        ("SELECT COUNT(*) FROM t WHERE a IS NOT NULL", "3"),
        ("SELECT SUM(x), COUNT(*) FROM t WHERE a IS NULL", "11,2"),
        ("SELECT SUM(x), COUNT(*) FROM t WHERE a IS NOT NULL", "11,3"),
        ("SELECT x FROM t WHERE a IS NULL ORDER BY x", "5;6"),
        ("SELECT x FROM t WHERE a IS NOT NULL ORDER BY x", "NULL;5;6"),
        ("SELECT MIN(x), MAX(x) FROM t WHERE a IS NULL", "5,6"),
        (
            "SELECT x, COUNT(*) FROM t WHERE a IS NOT NULL GROUP BY x ORDER BY x",
            "NULL,1;5,1;6,1",
        ),
        ("SELECT COUNT(*) FROM t WHERE x = 5 AND a IS NULL", "1"),
        (
            "SELECT k FROM o WHERE 7 NOT IN (SELECT x FROM t WHERE a IS NULL) ORDER BY k",
            "1;2;3",
        ),
        (
            "SELECT COUNT(*) FROM t WHERE 7 NOT IN (SELECT x FROM o WHERE k IS NOT NULL)",
            "0",
        ),
    ] {
        let shown = |rows: Vec<Vec<Value>>| {
            let row = |row: &Vec<Value>| {
                let values = row.iter().map(|value| match value {
                    Value::Null => "NULL".to_owned(),
                    value => value.to_string(),
                });
                values.collect::<Vec<_>>().join(",")
            };
            rows.iter().map(row).collect::<Vec<_>>().join(";")
        };
        assert_eq!(shown(rows(&mut s, query)), expected, "{query}");
        let without_index = query.replace("FROM t ", "FROM t IGNORE INDEX (xa) ");
        assert_eq!(
            shown(rows(&mut s, &without_index)),
            expected,
            "{without_index}"
        );
    }
}
