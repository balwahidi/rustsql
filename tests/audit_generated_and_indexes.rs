//! Generated columns, functional and full-text indexes. The statements of some files in
//! `tests/data/answers` run over the wire, in memory and on disk, and every cell and error is compared
//! with what MySQL 8.4 answered. `tools/compare/record.cjs` writes these files.
#![forbid(unsafe_code)]

use std::fmt::Write as _;

use rustsql::{LoopbackServer, ServerConfig};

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
    clipped_generated_values
    fractions_in_indexes
    tables_from_generated_columns
}

#[test]
fn fractions_in_indexes_beside_a_time_zone() {
    let dir = TempDir::new("fractions_in_indexes_beside_a_time_zone");
    let mut client = connect(&start(Some(&dir)));
    for sql in [
        "CREATE TABLE t(id INT PRIMARY KEY, t2 TIMESTAMP(2) NULL, KEY(t2))",
        "INSERT INTO t VALUES (1,'2024-01-02 03:04:05.5'),(2,'2038-01-19 03:14:07.99')",
        "SET time_zone = '+05:30'",
    ] {
        client.ok(sql);
    }
    assert_eq!(
        answer(
            &mut client,
            "SELECT t2 FROM t WHERE t2 > '2000-01-01' ORDER BY t2"
        ),
        ["= 2024-01-02 08:34:05.50", "= 2038-01-19 08:44:07.99"]
    );
}
