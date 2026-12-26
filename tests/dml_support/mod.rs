//! Runs scripts of several sessions whose results are known from MySQL 8.4.
//!
//! ```text
//! A: SELECT id, v FROM t -> 1,10; 2,NULL
//! B: UPDATE t SET v = 1 -> 2
//! C? UPDATE t SET v = 2 -> waits
//! A: COMMIT
//! C. -> 1062 Duplicate entry '1' for key 't.v'
//! ```
//!
//! `?` runs a statement that may wait for a lock, and `.` ends one that does. A statement
//! that waits for a table rather than for rows `-> waits for the table`. A change gives the
//! number of affected rows as for a client with `CLIENT_FOUND_ROWS`, and warnings follow after `|`.
//! Its info text, if the script gives one, comes last after `#`. Without `->` any success will do.

#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, SqlError};

static SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_dml_{tag}_{}_{seq}",
            std::process::id()
        ));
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

pub fn session(sc: &SharedCatalog) -> Session {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        found_rows: true,
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(config, sc.clone());
    session
        .execute_one("SET SESSION innodb_lock_wait_timeout = 60")
        .unwrap();
    session
}

/// What the client sees of a statement, as one line.
pub fn shown(session: &Session, result: Result<QueryOutput, SqlError>) -> String {
    let errno = result.as_ref().err().map(|err| err.errno);
    let mut line = match result {
        Ok(QueryOutput::Rows { rows, .. }) => {
            let row = |row: &Vec<rustsql::Value>| {
                let values: Vec<String> = row.iter().map(ToString::to_string).collect();
                values.join(",")
            };
            rows.iter().map(row).collect::<Vec<_>>().join("; ")
        }
        Ok(QueryOutput::Exec { affected_rows, .. }) => affected_rows.to_string(),
        Err(err) => format!("{} {}", err.errno, err.message),
    };
    if session.reported_warnings() == 0 {
        return line;
    }
    // An error is among the warnings too.
    for warning in (session.last_warnings().iter()).filter(|w| Some(w.code) != errno) {
        line += &format!(" | {} {}", warning.code, warning.message);
    }
    line
}

struct Running {
    sql: String,
    thread: JoinHandle<(Session, String)>,
}

impl Running {
    fn start(mut session: Session, sql: &str) -> Self {
        let sql = sql.to_owned();
        let text = sql.clone();
        let thread = std::thread::spawn(move || {
            let result = session.execute_one(&text);
            let line = shown(&session, result);
            (session, line)
        });
        Self { sql, thread }
    }

    fn end(self) -> (Session, String) {
        let begun = Instant::now();
        while !self.thread.is_finished() {
            assert!(
                begun.elapsed() < Duration::from_secs(20),
                "{}\n  still waits",
                self.sql
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        self.thread.join().unwrap()
    }
}

/// Runs one script on a new catalog.
pub fn run_script(sc: &SharedCatalog, script: &str) {
    run_with(&mut || session(sc), Some(sc), script);
}

fn run_with(new_session: &mut dyn FnMut() -> Session, sc: Option<&SharedCatalog>, script: &str) {
    let mut sessions: HashMap<char, Session> = HashMap::new();
    let mut waiting: HashMap<char, Running> = HashMap::new();
    for line in script.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("--") {
            continue;
        }
        let mut chars = line.chars();
        let (Some(name), Some(kind)) = (chars.next(), chars.next()) else {
            panic!("{line}");
        };
        let text = chars.as_str().trim();
        let (sql, expected) = match text.rsplit_once("->") {
            Some((sql, expected)) => (sql.trim(), Some(expected.trim())),
            None => (text, None),
        };
        if kind == '.' {
            let running = waiting.remove(&name).expect("a statement waits");
            let sql = running.sql.clone();
            let (session, got) = running.end();
            assert_eq!(Some(got.as_str()), expected, "\n  end of {name}: {sql}");
            sessions.insert(name, session);
            continue;
        }
        let mut session = sessions.remove(&name).unwrap_or_else(&mut *new_session);
        if kind == ':' {
            let result = session.execute_one(sql);
            if let Err(err) = &result
                && expected.is_none()
            {
                panic!("{line}\n  -> {err}");
            }
            let mut got = shown(&session, result);
            if sql == "SHOW WARNINGS" {
                got.truncate(got.find(" | ").unwrap_or(got.len()));
            }
            if let Some(expected) = expected {
                if expected.contains(" # ") {
                    got += &format!(" # {}", session.last_info().unwrap_or("no info"));
                }
                assert_eq!(got.trim(), expected, "\n  {name}: {sql}");
            }
            sessions.insert(name, session);
            continue;
        }
        assert_eq!(kind, '?', "{line}");
        let sc = sc.expect("a session without a server does not wait");
        let waiters = sc.lock_metrics().active_waiters;
        let running = Running::start(session, sql);
        if expected == Some("waits for the table") {
            // The statement changes a definition: the metadata locks count such a wait.
            let begun = Instant::now();
            while sc.metadata_locks().waiting_ddl() == 0 {
                assert!(!running.thread.is_finished(), "{line}\n  does not wait");
                assert!(begun.elapsed() < Duration::from_secs(20), "{line}\n  hangs");
                std::thread::sleep(Duration::from_millis(1));
            }
            waiting.insert(name, running);
            continue;
        }
        let begun = Instant::now();
        while !running.thread.is_finished() && sc.lock_metrics().active_waiters <= waiters {
            assert!(begun.elapsed() < Duration::from_secs(20), "{line}\n  hangs");
            std::thread::sleep(Duration::from_millis(1));
        }
        if expected == Some("waits") {
            assert!(!running.thread.is_finished(), "{line}\n  does not wait");
            waiting.insert(name, running);
        } else {
            let (session, got) = running.end();
            assert_eq!(Some(got.as_str()), expected, "\n  {name}: {sql}");
            sessions.insert(name, session);
        }
    }
    assert!(waiting.is_empty(), "the script leaves a statement waiting");
}

/// Runs a script on a stored catalog and on one in memory.
pub fn check(tag: &str, script: &str) {
    let tmp = TempDir::new(tag);
    run_script(&SharedCatalog::open(&tmp.0).unwrap(), script);
    run_script(&SharedCatalog::new(), script);
}

/// Runs a script in which no session waits as `check` does, and then as one session that has the
/// database for itself.
pub fn check_everywhere(tag: &str, script: &str) {
    check(tag, script);
    let config = SessionConfig {
        database: Some("app".to_owned()),
        found_rows: true,
        ..SessionConfig::default()
    };
    let one = |script: &str| -> String {
        let lines = script
            .lines()
            .map(|line| line.trim().replacen("0:", "A:", 1));
        lines.collect::<Vec<_>>().join("\n")
    };
    let script = one(script);
    let tmp = TempDir::new(tag);
    drop(SharedCatalog::open(&tmp.0).unwrap());
    let mut stored = Some(Session::open_with_config(config.clone(), &tmp.0).unwrap());
    run_with(&mut || stored.take().unwrap(), None, &script);
    let mut in_memory = Some(Session::with_config(config));
    run_with(&mut || in_memory.take().unwrap(), None, &script);
}
