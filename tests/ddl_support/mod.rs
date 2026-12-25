//! What the `audit_ddl_*` tests share.
#![allow(dead_code)] // Each test file uses some of these.

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

use rustsql::{Catalog, QueryOutput, Session, SessionConfig, SharedCatalog};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("rustsql_ddl_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// With `DDL_SQL_LOG=<file>` the statements go to that file too, to run them on MySQL.
fn log(sql: &str) {
    if let Some(path) = std::env::var_os("DDL_SQL_LOG") {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{sql}\n--;;").unwrap();
    }
}

pub fn run(s: &mut Session, sql: &str) -> QueryOutput {
    log(sql);
    s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The rows of a query, as text: `1,NULL;2,b`.
pub fn rows(s: &mut Session, sql: &str) -> String {
    match run(s, sql) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| {
                let row: Vec<String> = row.iter().map(ToString::to_string).collect();
                row.join(",")
            })
            .collect::<Vec<_>>()
            .join(";"),
        QueryOutput::Exec { .. } => panic!("{sql}: no rows"),
    }
}

pub fn affected(s: &mut Session, sql: &str) -> u64 {
    match run(s, sql) {
        QueryOutput::Exec { affected_rows, .. } => affected_rows,
        QueryOutput::Rows { .. } => panic!("{sql}: rows"),
    }
}

pub fn error(s: &mut Session, sql: &str) -> (u16, String) {
    log(sql);
    match s.execute_one(sql) {
        Ok(_) => panic!("{sql}: no error"),
        Err(e) => (e.errno, e.message),
    }
}

pub fn warnings(s: &mut Session) -> String {
    rows(s, "SHOW WARNINGS")
}

pub fn shared(dir: &TempDir) -> SharedCatalog {
    SharedCatalog::from_catalog(Catalog::open(dir.0.to_str().unwrap()).unwrap())
}

pub fn session(catalog: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), catalog.clone())
}

/// Runs a test on a server session, on a file that one session owns, and in memory.
pub fn on_each_backend(name: &str, test: impl Fn(&mut Session)) {
    let dir = TempDir::new(name);
    log("--backend 1");
    test(&mut session(&shared(&dir)));
    log("--backend 2");
    let dir = TempDir::new(&format!("{name}_owned"));
    test(&mut Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::open(dir.0.to_str().unwrap()).unwrap(),
    ));
    test(&mut Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::new(),
    ));
}

/// The keys and constraints of `SHOW CREATE TABLE`, a line each.
pub fn keys(s: &mut Session, table: &str) -> Vec<String> {
    let QueryOutput::Rows { rows, .. } = run(s, &format!("SHOW CREATE TABLE {table}")) else {
        panic!("no rows");
    };
    let definition = rows[0][1].to_string();
    let lines = definition
        .lines()
        .filter_map(|line| line.strip_prefix("  "));
    lines
        .filter(|line| !line.starts_with('`'))
        .map(|line| line.trim_end_matches(',').to_owned())
        .collect()
}
