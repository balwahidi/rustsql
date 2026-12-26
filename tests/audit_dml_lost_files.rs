//! Audit regressions for data directories whose files do not belong together: an older copy of the
//! log or of the database, also with a WAL archive, and a lost file with the accounts.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use rustsql::storage::format::{PAGE_SIZE, stamp_page_checksum};
use rustsql::storage::{PersistentStore, PersistentStoreConfig};
use rustsql::{
    Catalog, LoopbackServer, PitrRestoreOptions, QueryOutput, ServerConfig, Session, SessionConfig,
    backup_data_dir_with_wal_archive, export_logical_sql_from_dir, promote_replica_offline,
    restore_backup_pitr, seed_replica_from_backup, verify_wal_archive_for,
};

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

/// The database and the log in `from`, and the settings of its archive, as a kill leaves them.
fn copy_files(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for name in [DB, LOG, "rustsql.archive.json"] {
        if from.join(name).exists() {
            fs::copy(from.join(name), to.join(name)).unwrap();
        }
    }
}

/// The archive gets a log only when that is complete, so it does not say whether a lost one had
/// commits, and the database opened without them. An empty log gives them up.
#[test]
fn a_missing_log_is_refused_with_an_archive_too() {
    let tmp = TempDir::new("no_log_archive");
    let dir = tmp.0.join("data");
    let archive = tmp.0.join("archive");
    let backup = tmp.0.join("backup");
    insert(&dir, Some(&archive), 1);
    let never_checkpointed = tmp.0.join("never_checkpointed");
    copy_files(&dir, &never_checkpointed);
    backup_data_dir_with_wal_archive(&dir, &backup, Some(&archive)).unwrap();
    let old_db = fs::read(dir.join(DB)).unwrap();
    insert(&dir, Some(&archive), 2);
    checkpoint(&dir, Some(&archive));
    // The archive has everything here, but only a log without commits proves it.
    let clean = tmp.0.join("clean");
    copy_files(&dir, &clean);
    // The archive is behind.
    insert(&dir, Some(&archive), 3);
    let killed = tmp.0.join("killed");
    copy_files(&dir, &killed);
    // The archive is ahead.
    let old = tmp.0.join("old");
    copy_files(&dir, &old);
    fs::write(old.join(DB), old_db).unwrap();

    for dir in [&never_checkpointed, &clean, &killed, &old] {
        fs::remove_file(dir.join(LOG)).unwrap();
        for part in [
            "rustsql.wal is missing",
            "--wal-archive",
            "create an empty rustsql.wal",
        ] {
            refused(dir, Some(&archive), part);
            // Its settings name the archive as well.
            refused(dir, None, part);
        }
        let message = export_logical_sql_from_dir(dir).unwrap_err().to_string();
        assert!(message.contains("rustsql.wal is missing"), "{message}");
        assert!(!dir.join(LOG).exists());
    }

    // What the message says: the backup and the archive have all but the lost log.
    let restored = tmp.0.join("restored");
    let latest = PitrRestoreOptions::latest();
    restore_backup_pitr(&backup, &archive, &restored, &latest).unwrap();
    assert_eq!(rows(&restored, None), 2);

    fs::write(old.join(LOG), b"").unwrap();
    refused(
        &old,
        Some(&archive),
        "rustsql.db is older than its WAL archive",
    );
    fs::write(killed.join(LOG), b"").unwrap();
    assert_eq!(rows(&killed, Some(&archive)), 2);
    insert(&killed, Some(&archive), 4);
    checkpoint(&killed, Some(&archive));
    assert_eq!(rows(&killed, Some(&archive)), 3);
    let report = verify_wal_archive_for(&archive, &killed).unwrap();
    assert!(report.verified);
    let restored = tmp.0.join("restored_again");
    restore_backup_pitr(&backup, &archive, &restored, &latest).unwrap();
    assert_eq!(rows(&restored, None), 3);
}

/// A crash can end the creation of a database before its log is there. Nothing is lost then.
#[test]
fn a_new_database_without_a_log_opens_with_an_archive() {
    let tmp = TempDir::new("new_archive");
    let dir = tmp.0.join("data");
    let archive = tmp.0.join("archive");
    fs::create_dir_all(&dir).unwrap();
    let page = rustsql::storage::format::Superblock::new_empty().encode_page();
    fs::write(dir.join(DB), page).unwrap();
    insert(&dir, Some(&archive), 1);
    checkpoint(&dir, Some(&archive));
    assert_eq!(rows(&dir, Some(&archive)), 1);
}

/// A replica without its log lacks commits that it confirmed. It must not become the primary like
/// that; given up, they come again from the primary.
#[test]
fn a_replica_without_its_log_is_refused() {
    let tmp = TempDir::new("no_log_replica");
    let [data, backup, replica] = ["data", "backup", "replica"].map(|name| tmp.0.join(name));
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(&data)
        .with_replication_port(0);
    let primary = LoopbackServer::bind(config).unwrap();
    let port = primary.replication_port().unwrap();
    let mut root = Login::new("root", "root").connect(primary.port()).unwrap();
    root.ok("CREATE TABLE app.t (id INT PRIMARY KEY)");
    root.ok("INSERT INTO app.t VALUES (1)");
    primary.hot_backup(&backup).unwrap();
    seed_replica_from_backup(&backup, &replica).unwrap();
    root.ok("INSERT INTO app.t VALUES (2)");

    let start = || {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&replica)
            .with_replica_of(format!("127.0.0.1:{port}"), "root", "root");
        LoopbackServer::bind(config).map_err(|err| err.to_string())
    };
    let catch_up = |count: &str| {
        let server = start().unwrap();
        let mut client = Login::new("root", "root").connect(server.port()).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while client.cell("SELECT COUNT(*) FROM app.t") != count {
            assert!(Instant::now() < end, "the replica does not catch up");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    catch_up("2");

    fs::remove_file(replica.join(LOG)).unwrap();
    let db = fs::read(replica.join(DB)).unwrap();
    for message in [
        start().err().expect("refused"),
        promote_replica_offline(&replica).unwrap_err().to_string(),
    ] {
        assert!(message.contains("rustsql.wal is missing"), "{message}");
        assert!(message.contains("replica-init"), "{message}");
    }
    assert!(!replica.join(LOG).exists());
    assert!(fs::read(replica.join(DB)).unwrap() == db, "it was changed");

    root.ok("INSERT INTO app.t VALUES (3)");
    fs::write(replica.join(LOG), b"").unwrap();
    catch_up("3");
}

/// A replica can have the commits that its primary gave up. It says so instead of going on with
/// other commits that have the same numbers.
#[test]
fn a_replica_notices_that_its_primary_gave_commits_up() {
    let tmp = TempDir::new("no_log_primary");
    let [data, backup, replica, killed] =
        ["data", "backup", "replica", "killed"].map(|name| tmp.0.join(name));
    let primary = |dir: &Path| {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(dir)
            .with_new_accounts(true)
            .with_replication_port(0);
        LoopbackServer::bind(config).unwrap()
    };
    let standby = |port: u16| {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&replica)
            .with_replica_of(format!("127.0.0.1:{port}"), "root", "root");
        LoopbackServer::bind(config).unwrap()
    };
    let wait = |what: &str, done: &mut dyn FnMut() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    {
        let server = primary(&data);
        let mut root = Login::new("root", "root").connect(server.port()).unwrap();
        root.ok("CREATE TABLE app.t (id INT PRIMARY KEY)");
    }
    checkpoint(&data, None);
    {
        let server = primary(&data);
        let mut root = Login::new("root", "root").connect(server.port()).unwrap();
        server.hot_backup(&backup).unwrap();
        seed_replica_from_backup(&backup, &replica).unwrap();
        root.ok("INSERT INTO app.t VALUES (1)");
        root.ok("INSERT INTO app.t VALUES (2)");
        let copy = standby(server.replication_port().unwrap());
        let mut client = Login::new("root", "root").connect(copy.port()).unwrap();
        wait("the replica catches up", &mut || {
            client.cell("SELECT COUNT(*) FROM app.t") == "2"
        });
        copy_files(&data, &killed);
    }

    fs::write(killed.join(LOG), b"").unwrap();
    let server = primary(&killed);
    let mut root = Login::new("root", "root").connect(server.port()).unwrap();
    assert_eq!(root.cell("SELECT COUNT(*) FROM app.t"), "0");
    for id in 10..16 {
        root.ok(&format!("INSERT INTO app.t VALUES ({id})"));
    }
    let copy = standby(server.replication_port().unwrap());
    wait("the replica reports it", &mut || {
        let status = copy.replica_controller().status();
        (status.last_error.as_ref()).is_some_and(|error| error.contains("HistoryDiverged"))
    });
    let mut client = Login::new("root", "root").connect(copy.port()).unwrap();
    assert_eq!(client.cell("SELECT GROUP_CONCAT(id) FROM app.t"), "1,2");
}

/// A database that was never checkpointed has all its commits in the log, so that it must not open
/// without one, with no accounts and no archive either. So must one that an older build made.
#[test]
fn a_missing_log_is_refused_before_the_first_checkpoint() {
    let tmp = TempDir::new("no_log_new");
    let [new, older] = ["new", "older"].map(|name| tmp.0.join(name));
    insert(&new, None, 1);
    insert(&older, None, 1);
    // Its creation left no mark; the next start does.
    forget_marks(&older);
    assert_eq!(rows(&older, None), 1);
    for dir in [&new, &older] {
        let log = fs::read(dir.join(LOG)).unwrap();
        fs::remove_file(dir.join(LOG)).unwrap();
        refused(dir, None, "rustsql.wal is missing");
        fs::write(dir.join(LOG), log).unwrap();
        assert_eq!(rows(dir, None), 1);
    }
}

/// What a crash while a database is created leaves has lost nothing.
#[test]
fn a_database_whose_creation_was_cut_short_opens() {
    let tmp = TempDir::new("cut_creation");
    let page = rustsql::storage::format::Superblock::new_empty().encode_page();
    for log in [None, Some(Vec::new())] {
        let dir = tmp.0.join(format!("{}", log.is_some()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(DB), page).unwrap();
        if let Some(log) = log {
            fs::write(dir.join(LOG), log).unwrap();
        }
        insert(&dir, None, 1);
        assert_eq!(rows(&dir, None), 1);
    }
}

/// The log after a checkpoint has no commit that would show the database to be an older copy. The
/// archive does.
#[test]
fn an_older_database_beside_a_new_log_is_refused_with_an_archive() {
    let tmp = TempDir::new("old_db_archive");
    let dir = tmp.0.join("data");
    let archive = tmp.0.join("archive");
    insert(&dir, Some(&archive), 1);
    checkpoint(&dir, Some(&archive));
    let old = fs::read(dir.join(DB)).unwrap();
    insert(&dir, Some(&archive), 2);
    checkpoint(&dir, Some(&archive));
    let new = fs::read(dir.join(DB)).unwrap();

    fs::write(dir.join(DB), old).unwrap();
    refused(
        &dir,
        Some(&archive),
        "rustsql.db is older than its WAL archive",
    );
    fs::write(dir.join(DB), new).unwrap();
    assert_eq!(rows(&dir, Some(&archive)), 2);
}

/// So does the history of the segments kept for replicas.
#[test]
fn an_older_database_is_refused_with_the_log_kept_for_replicas() {
    let tmp = TempDir::new("old_db_replwal");
    let dir = tmp.0.as_path();
    insert(dir, None, 1);
    rustsql::storage::replwal::enable(dir, 1 << 30).unwrap();
    checkpoint(dir, None);
    let old = [DB, LOG].map(|name| fs::read(dir.join(name)).unwrap());
    insert(dir, None, 2);
    checkpoint(dir, None);
    let new = [DB, LOG].map(|name| fs::read(dir.join(name)).unwrap());

    // Beside the log of now, and with its own log of then.
    for log in [&new[1], &old[1]] {
        fs::write(dir.join(DB), &old[0]).unwrap();
        fs::write(dir.join(LOG), log).unwrap();
        refused(dir, None, "older than rustsql.replwal");
    }
    fs::write(dir.join(DB), &new[0]).unwrap();
    fs::write(dir.join(LOG), &new[1]).unwrap();
    assert_eq!(rows(dir, None), 2);
}

/// A replica notes in its marker how far it got. An older database beside it lacks commits that
/// it confirmed, and would take its place with a promotion.
#[test]
fn a_replica_with_an_older_database_is_refused() {
    let tmp = TempDir::new("old_db_replica");
    let [data, backup, replica] = ["data", "backup", "replica"].map(|name| tmp.0.join(name));
    let primary = || {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&data)
            .with_replication_port(0);
        LoopbackServer::bind(config).unwrap()
    };
    let standby = |port: u16| {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&replica)
            .with_replica_of(format!("127.0.0.1:{port}"), "root", "root");
        LoopbackServer::bind(config).map_err(|err| err.to_string())
    };
    let wait = |done: &mut dyn FnMut() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "the replica does not catch up");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let caught_up = |server: &LoopbackServer| {
        let mut client = Login::new("root", "root").connect(server.port()).unwrap();
        wait(&mut || client.cell("SELECT COUNT(*) FROM app.t") == "2");
    };
    let seeded = {
        let server = primary();
        let mut root = Login::new("root", "root").connect(server.port()).unwrap();
        root.ok("CREATE TABLE app.t (id INT PRIMARY KEY)");
        server.hot_backup(&backup).unwrap();
        seed_replica_from_backup(&backup, &replica).unwrap();
        let seeded = fs::read(replica.join(DB)).unwrap();
        root.ok("INSERT INTO app.t VALUES (1)");
        root.ok("INSERT INTO app.t VALUES (2)");
        caught_up(&standby(server.replication_port().unwrap()).unwrap());
        seeded
    };
    checkpoint(&data, None);
    let server = primary();
    let port = server.replication_port().unwrap();
    {
        let copy = standby(port).unwrap();
        caught_up(&copy);
        // The replica follows the checkpoint and starts its next log.
        wait(&mut || fs::metadata(replica.join(LOG)).unwrap().len() == 32);
    }
    // As it is, it starts.
    caught_up(&standby(port).unwrap());

    fs::write(replica.join(DB), seeded).unwrap();
    for message in [
        standby(port).err().expect("refused"),
        promote_replica_offline(&replica).unwrap_err().to_string(),
    ] {
        assert!(message.contains("older than rustsql.standby"), "{message}");
        assert!(message.contains("replica-init"), "{message}");
    }
}

/// A replica has accounts of its own, and its first start makes the first one. Once it had them,
/// a start must not make them anew.
#[test]
fn a_replica_whose_accounts_are_lost_is_refused() {
    let tmp = TempDir::new("no_accounts_replica");
    let [data, backup, replica, promoted] =
        ["data", "backup", "replica", "promoted"].map(|name| tmp.0.join(name));
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(&data)
        .with_replication_port(0);
    let primary = LoopbackServer::bind(config).unwrap();
    let port = primary.replication_port().unwrap();
    primary.hot_backup(&backup).unwrap();
    seed_replica_from_backup(&backup, &replica).unwrap();

    let standby = |dir: &Path, new_accounts: bool| {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(dir)
            .with_new_accounts(new_accounts)
            .with_replica_of(format!("127.0.0.1:{port}"), "root", "root");
        LoopbackServer::bind(config).map_err(|err| err.to_string())
    };
    // Connected once, so that the marker was written again after the accounts were.
    {
        let server = standby(&replica, false).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while !server.replica_controller().status().connected {
            assert!(Instant::now() < end, "the replica does not connect");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    drop(standby(&replica, false).unwrap());

    fs::remove_file(replica.join(ACCOUNTS)).unwrap();
    copy_files(&replica, &promoted);
    fs::copy(
        replica.join("rustsql.standby"),
        promoted.join("rustsql.standby"),
    )
    .unwrap();
    let message = standby(&replica, false).err().expect("refused");
    assert!(message.contains("rustsql.auth is missing"), "{message}");
    assert!(!replica.join(ACCOUNTS).exists());
    drop(standby(&replica, true).unwrap());
    drop(standby(&replica, false).unwrap());

    // A promotion does not forget it either.
    promote_replica_offline(&promoted).unwrap();
    let message = server(&promoted, false).err().expect("refused");
    assert!(message.contains("rustsql.auth is missing"), "{message}");
}

/// An empty log in place of a lost one gives its commits up. The marker of a replica can still
/// name them, which must not keep the directory from opening, then or later.
#[test]
fn a_replica_opens_with_an_empty_log_in_place_of_a_lost_one() {
    let tmp = TempDir::new("empty_log_replica");
    let [data, backup, replica] = ["data", "backup", "replica"].map(|name| tmp.0.join(name));
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(&data)
        .with_replication_port(0);
    let primary = LoopbackServer::bind(config).unwrap();
    let port = primary.replication_port().unwrap();
    let mut root = Login::new("root", "root").connect(primary.port()).unwrap();
    root.ok("CREATE TABLE app.t (id INT PRIMARY KEY)");
    primary.hot_backup(&backup).unwrap();
    seed_replica_from_backup(&backup, &replica).unwrap();
    root.ok("INSERT INTO app.t VALUES (1)");

    let standby = |port: u16| {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&replica)
            .with_replica_of(format!("127.0.0.1:{port}"), "root", "root");
        LoopbackServer::bind(config).map_err(|err| err.to_string())
    };
    // The second start notes in the marker how far the replica has got.
    for _ in 0..2 {
        let server = standby(port).unwrap();
        let mut client = Login::new("root", "root").connect(server.port()).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while client.cell("SELECT COUNT(*) FROM app.t") != "1"
            || !server.replica_controller().status().connected
        {
            assert!(Instant::now() < end, "the replica does not catch up");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fs::write(replica.join(LOG), b"").unwrap();
    // No primary answers.
    for _ in 0..2 {
        drop(standby(1).unwrap());
    }
}
