//! Audit regressions for data safety: a write-ahead log that is missing, belongs to another state
//! of the database, or was cut by a power failure.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{QueryOutput, Session};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_durability_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        panic!("{sql}\n  -> {err}");
    }
}

fn ids(session: &mut Session) -> Vec<String> {
    match session.execute_one("SELECT id FROM t ORDER BY id") {
        Ok(QueryOutput::Rows { rows, .. }) => rows.iter().map(|r| format!("{:?}", r[0])).collect(),
        other => panic!("{other:?}"),
    }
}

/// Moves everything committed so far to the database file and starts a new log.
fn checkpoint(dir: &Path) {
    let mut store = PersistentStore::open_with_config(dir, PersistentStoreConfig::default());
    store.as_mut().unwrap().checkpoint().unwrap();
}

/// Copies the database and its log as they are on disk now: what a kill at this moment leaves.
fn copy_as_killed(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for name in ["rustsql.db", "rustsql.wal"] {
        fs::copy(from.join(name), to.join(name)).unwrap();
    }
}

fn open_error(dir: &Path) -> String {
    match Session::open(dir) {
        Ok(_) => panic!("'{}' opened", dir.display()),
        Err(err) => err.to_string(),
    }
}

/// The commits since the last checkpoint are in the log alone, so a database without its log is
/// not whole.
#[test]
fn a_database_without_its_log_is_refused() {
    let tmp = TempDir::new("no_log");
    let live = tmp.join("live");
    {
        let mut session = Session::open(&live).unwrap();
        run(&mut session, "CREATE TABLE t (id INT PRIMARY KEY)");
        run(&mut session, "INSERT INTO t VALUES (1)");
    }
    checkpoint(&live);
    let killed = tmp.join("killed");
    {
        let mut session = Session::open(&live).unwrap();
        run(&mut session, "INSERT INTO t VALUES (2)");
        copy_as_killed(&live, &killed);
    }
    let before = fs::read(killed.join("rustsql.db")).unwrap();
    fs::remove_file(killed.join("rustsql.wal")).unwrap();
    let message = open_error(&killed);
    assert!(message.contains("rustsql.wal is missing"), "{message}");
    assert!(!killed.join("rustsql.wal").exists(), "nothing was written");
    assert_eq!(fs::read(killed.join("rustsql.db")).unwrap(), before);

    // An empty log is how the operator says that the later commits are given up.
    fs::write(killed.join("rustsql.wal"), b"").unwrap();
    assert_eq!(ids(&mut Session::open(&killed).unwrap()).len(), 1);

    // A crash while the directory was being created can leave a new database alone in it.
    let fresh = tmp.join("fresh");
    drop(Session::open(tmp.join("other")).unwrap());
    fs::create_dir_all(&fresh).unwrap();
    let page = rustsql::storage::format::Superblock::new_empty().encode_page();
    fs::write(fresh.join("rustsql.db"), page).unwrap();
    run(
        &mut Session::open(&fresh).unwrap(),
        "CREATE TABLE t (id INT PRIMARY KEY)",
    );
}

/// An older copy of the database beside a newer log lacks the checkpoints in between.
#[test]
fn a_log_that_starts_after_the_database_is_refused() {
    let tmp = TempDir::new("gap");
    let live = tmp.join("live");
    {
        let mut session = Session::open(&live).unwrap();
        run(&mut session, "CREATE TABLE t (id INT PRIMARY KEY)");
        run(&mut session, "INSERT INTO t VALUES (1)");
    }
    checkpoint(&live);
    let old = fs::read(live.join("rustsql.db")).unwrap();
    {
        let mut session = Session::open(&live).unwrap();
        run(&mut session, "INSERT INTO t VALUES (2)");
    }
    checkpoint(&live);
    let mixed = tmp.join("mixed");
    {
        let mut session = Session::open(&live).unwrap();
        run(&mut session, "INSERT INTO t VALUES (3)");
        copy_as_killed(&live, &mixed);
    }
    let whole = tmp.join("whole");
    copy_as_killed(&mixed, &whole);
    assert_eq!(ids(&mut Session::open(&whole).unwrap()).len(), 3);

    assert_eq!(
        old.len(),
        fs::read(mixed.join("rustsql.db")).unwrap().len(),
        "only the content gives the old copy away"
    );
    fs::write(mixed.join("rustsql.db"), &old).unwrap();
    let message = open_error(&mixed);
    assert!(message.contains("commits are missing"), "{message}");
    assert_eq!(fs::read(mixed.join("rustsql.db")).unwrap(), old);
}

/// `restore` into an existing directory prepares the files in a subdirectory of it. Cut there, it
/// leaves no database, and a start must not take the directory for a new one.
#[test]
fn an_interrupted_restore_is_not_opened_as_a_new_database() {
    let dir = TempDir::new("cut_restore");
    fs::create_dir(dir.join(".rustsql-restore-stage-1_1_0")).unwrap();
    for _ in 0..2 {
        let err = open_error(&dir.0);
        assert!(err.contains("interrupted restore"), "{err}");
    }
    assert!(!dir.join("rustsql.wal").exists());
}
