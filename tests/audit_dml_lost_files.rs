//! Audit regressions for data directories whose files do not belong together: an older copy of the
//! log or of the database, also with a WAL archive, and a lost file with the accounts.

use std::fs;
use std::path::Path;

use rustsql::storage::format::{PAGE_SIZE, stamp_page_checksum};
use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{Catalog, LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig};

mod dml_support;
#[path = "support/wire.rs"]
mod wire;

use dml_support::TempDir;
use wire::Login;

const DB: &str = "rustsql.db";
const LOG: &str = "rustsql.wal";
const ACCOUNTS: &str = "rustsql.auth";

fn open(dir: &Path, archive: Option<&Path>) -> Result<Session, String> {
    let config = PersistentStoreConfig {
        wal_archive_dir: archive.map(Path::to_owned),
        ..PersistentStoreConfig::default()
    };
    let catalog = Catalog::open_with_config(dir, config).map_err(|err| err.to_string())?;
    Ok(Session::with_owned_catalog(
        SessionConfig::default(),
        catalog,
    ))
}

fn insert(dir: &Path, archive: Option<&Path>, id: i32) {
    let mut session = open(dir, archive).unwrap();
    let sql = [
        "CREATE TABLE IF NOT EXISTS t (id INT PRIMARY KEY)".to_owned(),
        format!("INSERT INTO t VALUES ({id})"),
    ];
    for sql in sql {
        session.execute_one(&sql).unwrap();
    }
}

fn checkpoint(dir: &Path, archive: Option<&Path>) {
    let config = PersistentStoreConfig {
        wal_archive_dir: archive.map(Path::to_owned),
        ..PersistentStoreConfig::default()
    };
    let mut store = PersistentStore::open_with_config(dir, config).unwrap();
    store.checkpoint().unwrap();
}

fn rows(dir: &Path, archive: Option<&Path>) -> usize {
    let mut session = open(dir, archive).unwrap();
    match session.execute_one("SELECT id FROM t").unwrap() {
        QueryOutput::Rows { rows, .. } => rows.len(),
        other => panic!("{other:?}"),
    }
}

/// Opening fails with `part` in the message, and changes neither file.
#[track_caller]
fn refused(dir: &Path, archive: Option<&Path>, part: &str) {
    let files = || [DB, LOG].map(|name| fs::read(dir.join(name)).ok());
    let before = files();
    for _ in 0..2 {
        let message = open(dir, archive).expect_err("refused");
        assert!(message.contains(part), "{message}");
    }
    assert!(files() == before, "a file was changed");
}

/// Page 0 as a build leaves it that does not know the fields after the timeline.
fn forget_marks(dir: &Path) {
    let mut db = fs::read(dir.join(DB)).unwrap();
    let mut page = [0u8; PAGE_SIZE];
    page.copy_from_slice(&db[..PAGE_SIZE]);
    page[100..112].fill(0);
    stamp_page_checksum(&mut page);
    db[..PAGE_SIZE].copy_from_slice(&page);
    fs::write(dir.join(DB), db).unwrap();
}

/// The commits since the older log are lost, so it is refused, whether it has commits or is as a
/// checkpoint left it.
#[test]
fn an_older_log_is_refused() {
    let tmp = TempDir::new("old_log");
    let dir = tmp.0.as_path();
    insert(dir, None, 1);
    let with_commits = fs::read(dir.join(LOG)).unwrap();
    checkpoint(dir, None);
    let empty = fs::read(dir.join(LOG)).unwrap();
    insert(dir, None, 2);
    let current = fs::read(dir.join(LOG)).unwrap();
    checkpoint(dir, None);

    let part = "rustsql.wal is older than rustsql.db";
    let newest = fs::read(dir.join(LOG)).unwrap();
    for old in [&with_commits, &empty, &current] {
        fs::write(dir.join(LOG), old).unwrap();
        refused(dir, None, part);
    }
    fs::write(dir.join(LOG), &newest).unwrap();
    assert_eq!(rows(dir, None), 2);

    // A log with commits tells it even without the mark in the database.
    forget_marks(dir);
    fs::write(dir.join(LOG), &with_commits).unwrap();
    refused(dir, None, "before database checkpoint_lsn");
    fs::write(dir.join(LOG), &newest).unwrap();
    assert_eq!(rows(dir, None), 2);
}

/// An empty file gives the commits of the lost log up. The numbers go on after it.
#[test]
fn an_empty_log_starts_the_next_generation() {
    let tmp = TempDir::new("empty_log");
    let dir = tmp.0.as_path();
    for id in 1..4 {
        insert(dir, None, id);
        checkpoint(dir, None);
    }
    insert(dir, None, 4);
    fs::write(dir.join(LOG), b"").unwrap();
    assert_eq!(rows(dir, None), 3);
    assert_eq!(rows(dir, None), 3);
    insert(dir, None, 5);
    checkpoint(dir, None);
    assert_eq!(rows(dir, None), 4);
}

/// A crash after a checkpoint but before the new log leaves a log that reaches the checkpoint.
#[test]
fn the_log_that_was_just_checkpointed_is_fine() {
    let tmp = TempDir::new("late_crash");
    let dir = tmp.0.join("data");
    let archive = tmp.0.join("archive");
    insert(&dir, Some(&archive), 1);
    checkpoint(&dir, Some(&archive));
    insert(&dir, Some(&archive), 2);
    checkpoint(&dir, Some(&archive));
    // The archive has each log as it was when the next one replaced it.
    let mut segments: Vec<_> = fs::read_dir(&archive)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "wal"))
        .collect();
    segments.sort();
    fs::copy(segments.last().unwrap(), dir.join(LOG)).unwrap();
    assert_eq!(rows(&dir, Some(&archive)), 2);
    insert(&dir, Some(&archive), 3);
    checkpoint(&dir, Some(&archive));
    assert_eq!(rows(&dir, Some(&archive)), 3);

    fs::copy(&segments[0], dir.join(LOG)).unwrap();
    refused(&dir, Some(&archive), "rustsql.wal is older than rustsql.db");
}

/// The archive shows, too, that a log or a database is an older copy.
#[test]
fn files_older_than_the_archive_are_refused() {
    let tmp = TempDir::new("old_archive");
    let dir = tmp.0.join("data");
    let archive = tmp.0.join("archive");
    insert(&dir, Some(&archive), 1);
    checkpoint(&dir, Some(&archive));
    let old = [DB, LOG].map(|name| fs::read(dir.join(name)).unwrap());
    insert(&dir, Some(&archive), 2);
    checkpoint(&dir, Some(&archive));
    let new = [DB, LOG].map(|name| fs::read(dir.join(name)).unwrap());

    // Both files together are a whole database, but of an earlier time: its next commits would
    // get the numbers of those in the archive.
    fs::write(dir.join(DB), &old[0]).unwrap();
    fs::write(dir.join(LOG), &old[1]).unwrap();
    refused(
        &dir,
        Some(&archive),
        "rustsql.wal is older than its WAL archive",
    );
    // Without the log the numbers would go on from the archive.
    fs::write(dir.join(LOG), b"").unwrap();
    refused(
        &dir,
        Some(&archive),
        "rustsql.db is older than its WAL archive",
    );

    fs::write(dir.join(DB), &new[0]).unwrap();
    assert_eq!(rows(&dir, Some(&archive)), 2);
    insert(&dir, Some(&archive), 3);
    checkpoint(&dir, Some(&archive));
    assert_eq!(rows(&dir, Some(&archive)), 3);
}

fn server(dir: &Path, new_accounts: bool) -> Result<LoopbackServer, String> {
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(dir)
        .with_new_accounts(new_accounts);
    LoopbackServer::bind(config).map_err(|err| err.to_string())
}

fn can_log_in(server: &LoopbackServer, user: &str) -> bool {
    Login::new(user, "p").connect(server.port()).is_ok()
}

/// Without the file nobody but the administrator of the command line could log in, and a user
/// created again would get none of its old rights, or somebody else's name.
#[test]
fn a_database_whose_accounts_are_lost_is_refused() {
    let tmp = TempDir::new("no_accounts");
    let dir = tmp.0.join("data");
    let killed = tmp.0.join("killed");
    {
        let server = server(&dir, false).unwrap();
        let mut root = Login::new("root", "root").connect(server.port()).unwrap();
        root.ok("CREATE USER u IDENTIFIED BY 'p'");
        // What a kill leaves at this moment, without the accounts.
        fs::create_dir_all(&killed).unwrap();
        for name in [DB, LOG] {
            fs::copy(dir.join(name), killed.join(name)).unwrap();
        }
    }
    let accounts = fs::read(dir.join(ACCOUNTS)).unwrap();
    fs::remove_file(dir.join(ACCOUNTS)).unwrap();
    for dir in [&dir, &killed] {
        let message = server(dir, false).err().expect("refused");
        assert!(message.contains("rustsql.auth is missing"), "{message}");
        assert!(message.contains("--new-accounts"), "{message}");
        assert!(!dir.join(ACCOUNTS).exists());
    }

    fs::write(dir.join(ACCOUNTS), accounts).unwrap();
    assert!(can_log_in(&server(&dir, false).unwrap(), "u"));

    assert!(!can_log_in(&server(&killed, true).unwrap(), "u"));
    assert!(killed.join(ACCOUNTS).exists());
    assert!(!can_log_in(&server(&killed, false).unwrap(), "u"));
}

/// A database that was only opened without a server never had accounts, and one of an older build
/// does not say so. Both get their mark with the first start.
#[test]
fn databases_without_the_mark_start() {
    let tmp = TempDir::new("no_mark");
    let dir = tmp.0.as_path();
    insert(dir, None, 1);
    drop(server(dir, false).unwrap());

    checkpoint(dir, None);
    forget_marks(dir);
    drop(server(dir, false).unwrap());
    fs::remove_file(dir.join(ACCOUNTS)).unwrap();
    let message = server(dir, false).err().expect("refused");
    assert!(message.contains("rustsql.auth is missing"), "{message}");
    // Without a server there are no accounts to miss.
    assert_eq!(rows(dir, None), 1);
}

/// The first start leaves the mark before any checkpoint, and it outlives the replay of a log that
/// was written without it. It takes no log of its own, so an archive gets nothing from it.
#[test]
fn the_mark_is_there_from_the_first_start() {
    let tmp = TempDir::new("first_start");
    let dir = tmp.0.join("data");
    insert(&dir, None, 1);
    let log = fs::read(dir.join(LOG)).unwrap();
    let running = server(&dir, false).unwrap();
    let killed = tmp.0.join("killed");
    fs::create_dir_all(&killed).unwrap();
    fs::copy(dir.join(DB), killed.join(DB)).unwrap();
    fs::write(killed.join(LOG), &log).unwrap();
    drop(running);
    assert_eq!(rows(&killed, None), 1);
    for _ in 0..2 {
        let message = server(&killed, false).err().expect("refused");
        assert!(message.contains("rustsql.auth is missing"), "{message}");
    }
    assert_eq!(rows(&killed, None), 1);
}
