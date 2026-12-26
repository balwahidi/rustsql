//! Generated columns, functional and full-text indexes. The statements of some files in
//! `tests/data/answers` run over the wire, in memory and on disk, and every cell and error is compared
//! with what MySQL 8.4 answered. `tools/compare/record.cjs` writes these files.
#![forbid(unsafe_code)]

use std::fmt::Write as _;

use rustsql::admin::{export_logical_sql_from_dir, import_logical_sql};
use rustsql::{LoopbackServer, ServerConfig, Session};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, ServerError, TempDir};

fn start(dir: Option<&TempDir>) -> LoopbackServer {
    let config = ServerConfig::new(0, "app", "secret", "appdb");
    LoopbackServer::bind(match dir {
        Some(dir) => config.with_data_dir(dir.path()),
        None => config,
    })
    .unwrap()
}

/// A client whose literals have the collation `utf8mb4_0900_ai_ci`, as in MySQL.
fn connect(server: &LoopbackServer) -> Client {
    let login = Login::new("app", "secret").db("appdb");
    login.connect(server.port()).unwrap()
}

/// The answer to `sql` in the form of the files.
fn answer(client: &mut Client, sql: &str) -> Vec<String> {
    match client.query(sql) {
        Reply::Ok { .. } => Vec::new(),
        Reply::Err(ServerError(errno, state, message)) => {
            vec![format!("! {errno} {state} {message}")]
        }
        Reply::Rows { rows, .. } => {
            let cells = |row: &Vec<Option<String>>| {
                let cells = row.iter().map(|cell| cell.as_deref().unwrap_or("NULL"));
                cells.collect::<Vec<_>>().join(" | ")
            };
            rows.iter().map(|row| format!("= {}", cells(row))).collect()
        }
        Reply::SendFile(name) => panic!("{sql}: asks for {name}"),
    }
}

fn replay(file: &str, client: &mut Client) {
    for sql in ["CREATE DATABASE answers", "USE answers"] {
        client.ok(sql);
    }
    let mut wrong = String::new();
    let mut lines = file
        .lines()
        .filter(|line| !line.starts_with('#'))
        .peekable();
    let mut statements = 0;
    while let Some(sql) = lines.next() {
        let is_answer = |line: &&str| line.starts_with(['=', '!']);
        let expected: Vec<&str> = std::iter::from_fn(|| lines.next_if(is_answer)).collect();
        let got = answer(client, sql);
        if got != expected {
            let (expected, got) = (expected.join("\n          "), got.join("\n          "));
            writeln!(wrong, "{sql}\n  MySQL   {expected}\n  RustSQL {got}").unwrap();
        }
        statements += 1;
    }
    assert!(statements > 10);
    assert!(wrong.is_empty(), "\n{wrong}");
}

macro_rules! answers {
    ($($name:ident)*) => {$(
        #[test]
        fn $name() {
            let file = include_str!(concat!("data/answers/", stringify!($name), ".txt"));
            replay(file, &mut connect(&start(None)));
            let dir = TempDir::new(stringify!($name));
            replay(file, &mut connect(&start(Some(&dir))));
        }
    )*};
}

answers! {
    binary_strings_in_columns
    clipped_generated_values
    dates_behind_aliases
    dates_behind_plus_signs
    dates_beside_parameters
    dates_between_constants
    dates_between_parameters
    dates_of_choices
    full_text_arguments
    full_text_columns
    full_text_words
    functional_index_collations
    indexes_over_dates
    json_in_columns
    searches_in_views
    tables_from_generated_columns
    times_beside_numbers
    times_in_lists
    values_compared_once
    variables_beside_subqueries
}

#[test]
fn a_search_in_an_old_snapshot_gives_times_in_the_zone_of_the_session() {
    let dir = TempDir::new("search_in_an_old_snapshot");
    let server = start(Some(&dir));
    let (mut reader, mut writer) = (connect(&server), connect(&server));
    for sql in [
        "CREATE TABLE f(id INT PRIMARY KEY, t TEXT, ts TIMESTAMP NULL,
           h INT AS (HOUR(ts)) VIRTUAL, FULLTEXT KEY(t))",
        "SET time_zone = '+05:00'",
        "INSERT INTO f(id, t, ts) VALUES (1, 'quick brown fox', '2024-01-01 02:00:00'),
           (2, 'lazy dog', '2024-01-01 02:00:00')",
        "START TRANSACTION WITH CONSISTENT SNAPSHOT",
    ] {
        reader.ok(sql);
    }
    writer.ok("UPDATE f SET ts = ts + INTERVAL 1 DAY WHERE id = 1");
    let found = |client: &mut Client, condition: &str| {
        answer(
            client,
            &format!("SELECT id, ts, h FROM f WHERE {condition}"),
        )
    };
    for condition in [
        "id = 1",
        "MATCH(t) AGAINST('quick')",
        "MATCH(t) AGAINST('+quick -dog' IN BOOLEAN MODE)",
    ] {
        assert_eq!(
            found(&mut reader, condition),
            ["= 1 | 2024-01-01 02:00:00 | 2"],
            "{condition}"
        );
    }
    reader.ok("COMMIT");
    assert_eq!(
        found(&mut reader, "MATCH(t) AGAINST('quick')"),
        ["= 1 | 2024-01-02 02:00:00 | 2"]
    );
}

/// `CREATE TABLE` does not show the collation that the text of an index took from the connection.
#[test]
fn a_dump_keeps_the_collation_of_an_expression_in_an_index() {
    let dir = TempDir::new("dump_of_an_expression_index");
    let mut session = Session::open(dir.path()).unwrap();
    let mut run = |sql: &str| session.execute_one(sql).map_err(|err| err.errno);
    let table = |name: &str| {
        format!(
            "CREATE TABLE {name}(id INT PRIMARY KEY, j JSON, UNIQUE KEY k((CAST(j->>'$.n' AS CHAR(30)))))"
        )
    };
    run(&table("tells_case")).unwrap();
    run("SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci").unwrap();
    run(&table("ignores_case")).unwrap();
    for name in ["tells_case", "ignores_case"] {
        run(&format!(
            "INSERT INTO {name} VALUES (1, '{{\"n\":\"James\"}}')"
        ))
        .unwrap();
    }
    drop(session);
    let dump = export_logical_sql_from_dir(dir.path()).unwrap();
    for connection in ["utf8mb4_bin", "utf8mb4_0900_ai_ci", "utf8mb4_general_ci"] {
        let mut copy = Session::new();
        copy.execute_one(&format!("SET NAMES utf8mb4 COLLATE {connection}"))
            .unwrap();
        import_logical_sql(&mut copy, &dump).unwrap();
        let mut insert = |name: &str| {
            let sql = format!("INSERT INTO {name} VALUES (2, '{{\"n\":\"james\"}}')");
            copy.execute_one(&sql).map(drop).map_err(|err| err.errno)
        };
        assert_eq!(insert("tells_case"), Ok(()), "{connection}");
        assert_eq!(insert("ignores_case"), Err(1062), "{connection}");
        let found = copy.execute_one("SELECT @@collation_connection").unwrap();
        assert!(format!("{found:?}").contains(connection), "{found:?}");
    }
}

/// Two indexes of one table can come from connections with different collations.
#[test]
fn a_dump_keeps_the_collation_of_each_index_of_a_table() {
    let dir = TempDir::new("dump_of_two_expression_indexes");
    let mut session = Session::open(dir.path()).unwrap();
    let mut run = |sql: &str| session.execute_one(sql).map(drop).unwrap();
    for (table, first, second) in [("a", "bin", "ci"), ("b", "ci", "bin")] {
        run(&format!(
            "CREATE TABLE {table}(id INT AUTO_INCREMENT PRIMARY KEY, j JSON)"
        ));
        for name in [first, second] {
            let collation = if name == "ci" { "0900_ai_ci" } else { "bin" };
            run(&format!("SET NAMES utf8mb4 COLLATE utf8mb4_{collation}"));
            run(&format!(
                "CREATE UNIQUE INDEX k_{name} ON {table}((CAST(j->>'$.{name}' AS CHAR(9))))"
            ));
        }
        run(&format!(
            "INSERT INTO {table}(j) VALUES ('{{\"bin\":\"x\",\"ci\":\"x\"}}'), \
             ('{{\"bin\":\"X\",\"ci\":\"y\"}}')"
        ));
    }
    drop(session);
    let dump = export_logical_sql_from_dir(dir.path()).unwrap();
    let mut copy = Session::new();
    import_logical_sql(&mut copy, &dump).unwrap();
    for table in ["a", "b"] {
        let mut insert = |bin: &str, ci: &str| {
            let sql =
                format!("INSERT INTO {table}(j) VALUES ('{{\"bin\":\"{bin}\",\"ci\":\"{ci}\"}}')");
            copy.execute_one(&sql).map(drop).map_err(|err| err.errno)
        };
        assert_eq!(insert("X", "z"), Err(1062), "{table}");
        assert_eq!(insert("z", "Y"), Err(1062), "{table}");
        assert_eq!(insert("Z", "z"), Ok(()), "{table}");
        assert_eq!(insert("z", "zz"), Ok(()), "{table}");
    }
}

/// A `TIME` that is read as a date is that time of today, so the key that a row got on one day is not
/// the value that a query computes on another. Such an index is not read. The rows expected here are
/// those of MySQL 8.4.10 without the indexes; with them it finds rows by the day they were written.
#[test]
fn indexes_that_read_a_time_as_a_date_are_not_read() {
    const EXPRESSIONS: [&str; 8] = [
        "CAST(tm AS DATETIME)",
        "CAST(LEAST(d, tm) AS DATETIME)",
        "CAST(COALESCE(tm, d) AS DATETIME)",
        "DATE(IF(id > 0, tm, d))",
        "tm + INTERVAL 1 DAY",
        "DATE(tm)",
        "TO_DAYS(tm)",
        "COALESCE(dt, tm)",
    ];
    let march_1 = "SET timestamp = 1709294400";
    let march_5 = "SET timestamp = 1709640000";
    let run = |client: &mut Client, on_disk: bool| {
        let mut columns = String::from("id INT PRIMARY KEY, d DATE, dt DATETIME, tm TIME, x INT");
        for (at, expression) in EXPRESSIONS.iter().enumerate() {
            write!(columns, ", KEY k{at} (({expression}))").unwrap();
        }
        let setup = [
            march_1.to_owned(),
            format!("CREATE TABLE t ({columns})"),
            "ALTER TABLE t ADD v DATETIME AS (CAST(tm AS DATETIME)) VIRTUAL, ADD KEY (v)"
                .to_owned(),
            "ALTER TABLE t ADD s DATETIME AS (tm) STORED, ADD KEY (s)".to_owned(),
            "INSERT INTO t (id, d, dt, tm, x) VALUES (1, '2027-01-06', NULL, '10:00:00', 0)"
                .to_owned(),
            march_5.to_owned(),
        ];
        for sql in setup {
            client.ok(&sql);
        }
        for (expression, value) in EXPRESSIONS.iter().zip([
            "2024-03-05 10:00:00",
            "2024-03-05 10:00:00",
            "2024-03-05 10:00:00",
            "2024-03-05",
            "2024-03-06 10:00:00",
            "2024-03-05",
            "739315",
            "2024-03-05 10:00:00",
        ]) {
            let sql = format!("SELECT id FROM t WHERE {expression} = '{value}'");
            assert_eq!(answer(client, &sql), ["= 1"], "{sql}");
        }
        let check = |client: &mut Client, sql: &str, expected: &[&str]| {
            assert_eq!(answer(client, sql), expected, "{sql}");
        };
        // Without a data directory a `VIRTUAL` column keeps the value that it was written with.
        if on_disk {
            check(
                client,
                "SELECT id FROM t WHERE v = '2024-03-05 10:00:00'",
                &["= 1"],
            );
            check(
                client,
                "SELECT id FROM t WHERE v = '2024-03-01 10:00:00'",
                &[],
            );
        }
        // A `STORED` column keeps the day on which it was written.
        client.ok("UPDATE t SET x = 1");
        check(
            client,
            "SELECT s FROM t WHERE s = '2024-03-01 10:00:00'",
            &["= 2024-03-01 10:00:00"],
        );
        // The entries of the row are found again on another day.
        client.ok("UPDATE t SET tm = '11:00:00'");
        check(
            client,
            "CHECK TABLE t",
            &["= appdb.t | check | status | OK"],
        );
        client.ok("DELETE FROM t");
        check(
            client,
            "CHECK TABLE t",
            &["= appdb.t | check | status | OK"],
        );
        // A unique index tells two rows apart, whatever the day. MySQL takes the second one.
        client.ok("CREATE TABLE u (tm TIME, UNIQUE KEY k ((CAST(tm AS DATETIME))))");
        client.ok(march_1);
        client.ok("INSERT INTO u VALUES ('10:00:00')");
        client.ok(march_5);
        let again = answer(client, "INSERT INTO u VALUES ('10:00:00')");
        assert!(again[0].starts_with("! 1062"), "{again:?}");
        for function in ["LEAST", "GREATEST"] {
            let ddl = format!(
                "CREATE TABLE unsafe_key (tm TIME, d DATETIME, g DATETIME AS ({function}(CAST(tm AS DATETIME),d)) VIRTUAL"
            );
            let result = answer(client, &format!("{ddl}, UNIQUE KEY k(g))"));
            assert!(result[0].starts_with("! 1235"), "{result:?}");
            client.ok(&format!("{ddl})"));
            client.ok(
                "INSERT INTO unsafe_key(tm,d) VALUES ('10:00','2023-01-01'),('11:00','2023-01-01')",
            );
            let result = answer(client, "ALTER TABLE unsafe_key ADD UNIQUE KEY k(g)");
            assert!(result[0].starts_with("! 1235"), "{result:?}");
            client.ok("DROP TABLE unsafe_key");
        }
        let nested = "CREATE TABLE nested_key (dt DATETIME, d DATETIME,
            v DATETIME AS (CAST(TIME(dt) AS DATETIME)) VIRTUAL,
            g DATETIME AS (LEAST(v,d)) VIRTUAL";
        let result = answer(client, &format!("{nested}, UNIQUE KEY k(g))"));
        assert!(result[0].starts_with("! 1235"), "{result:?}");
        client.ok(&format!("{nested}, KEY k(g))"));
        client.ok(march_1);
        client.ok("INSERT INTO nested_key(dt,d) VALUES ('2023-01-01 10:00','2024-03-03'),('2023-01-01 11:00','2024-03-03')");
        client.ok(march_5);
        if on_disk {
            check(
                client,
                "SELECT COUNT(*) FROM nested_key WHERE g='2024-03-03'",
                &["= 2"],
            );
            check(
                client,
                "CHECK TABLE nested_key",
                &["= appdb.nested_key | check | status | OK"],
            );
        }
        client.ok("DELETE FROM nested_key");
        check(
            client,
            "CHECK TABLE nested_key",
            &["= appdb.nested_key | check | status | OK"],
        );
        // Times alone stay times, and their index is read.
        client.ok("CREATE TABLE h (tm TIME, KEY k ((tm + INTERVAL 1 HOUR)))");
        client.ok("INSERT INTO h VALUES ('10:00:00')");
        client.ok(march_1);
        check(
            client,
            "SELECT tm FROM h WHERE tm + INTERVAL 1 HOUR = '11:00:00'",
            &["= 10:00:00"],
        );
        client.ok("UPDATE h SET tm = '12:00:00'");
        check(
            client,
            "CHECK TABLE h",
            &["= appdb.h | check | status | OK"],
        );
    };
    run(&mut connect(&start(None)), false);
    let dir = TempDir::new("times_as_dates");
    run(&mut connect(&start(Some(&dir))), true);
}
