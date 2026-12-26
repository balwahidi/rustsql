//! A power failure around the first start of a database.
#![cfg(unix)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustsql::Session;
use rustsql::storage::disk::{self, DiskObserver, Op};

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("rustsql_first_start_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// The directories that were made and synced, in order.
#[derive(Default)]
struct Directories(Mutex<Vec<(&'static str, PathBuf)>>);

impl DiskObserver for Directories {
    fn after(&self, _: u64, op: &Op<'_>, ok: bool) {
        let what = match op {
            Op::Mkdir { path } => ("mkdir", path.to_path_buf()),
            Op::SyncDir { path } => ("sync", path.to_path_buf()),
            _ => return,
        };
        if ok {
            self.0.lock().unwrap().push(what);
        }
    }
}

fn directories(root: &Path, data_dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let seen = Arc::new(Directories::default());
    let watching = disk::observe(root, seen.clone()).unwrap();
    drop(Session::open(data_dir).unwrap());
    drop(watching);
    let seen = seen.0.lock().unwrap();
    seen.clone()
}

/// A directory is lost with all that is in it unless the directory above was synced after it was
/// made.
#[test]
fn the_name_of_a_new_data_directory_is_synced() -> io::Result<()> {
    let root = scratch("name");

    let data = root.join("a/b");
    let seen = directories(&root, &data);
    for (dir, parent) in [(root.join("a"), root.clone()), (data, root.join("a"))] {
        let made = seen
            .iter()
            .position(|(what, path)| *what == "mkdir" && *path == dir)
            .expect("it was made");
        assert!(
            seen[made..].contains(&("sync", parent.clone())),
            "{} was not synced after {} was made: {seen:?}",
            parent.display(),
            dir.display()
        );
    }

    // Made by hand just before: nobody else has synced its name.
    let empty = root.join("by_hand");
    std::fs::create_dir(&empty)?;
    let seen = directories(&root, &empty);
    assert!(seen.contains(&("sync", root.clone())), "{seen:?}");

    std::fs::remove_dir_all(root)
}

/// What a power failure can leave of the first write of Page 0, beside the empty log.
fn half_made() -> Vec<(&'static str, Vec<u8>)> {
    let root = scratch("source");
    drop(Session::open(&root).unwrap());
    let page = std::fs::read(root.join("rustsql.db")).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    let mut without_magic = page[..4096].to_vec();
    without_magic[32..40].fill(0);
    vec![
        ("zeros", vec![0; 8192]),
        ("some_zeros", vec![0; 4096]),
        ("half", page[..4096].to_vec()),
        ("first_bytes", page[..36].to_vec()),
        ("half_without_magic", without_magic),
    ]
}

fn directory(name: &str, database: &[u8]) -> PathBuf {
    let dir = scratch(name);
    std::fs::write(dir.join("rustsql.db"), database).unwrap();
    std::fs::write(dir.join("rustsql.wal"), []).unwrap();
    dir
}

#[test]
fn a_database_whose_first_page_was_cut_is_made_again() {
    for (name, page) in half_made() {
        let dir = directory(name, &page);
        let mut session =
            Session::open(&dir).unwrap_or_else(|err| panic!("{name} does not open: {err}"));
        for sql in [
            "CREATE TABLE t (id INT PRIMARY KEY)",
            "INSERT INTO t VALUES (1)",
        ] {
            session.execute_one(sql).unwrap();
        }
        drop(session);
        Session::open(&dir)
            .unwrap()
            .execute_one("SELECT * FROM t")
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Only a database that cannot hold anything is replaced.
#[test]
fn a_damaged_database_that_was_in_use_is_left_alone() {
    let root = scratch("used");
    let mut session = Session::open(&root).unwrap();
    session
        .execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
        .unwrap();
    session.execute_one("INSERT INTO t VALUES (1)").unwrap();
    drop(session);
    let log = std::fs::read(root.join("rustsql.wal")).unwrap();
    let page = std::fs::read(root.join("rustsql.db")).unwrap();
    std::fs::remove_dir_all(root).unwrap();

    let refused = |name: &str, database: &[u8], beside: Option<(&str, &[u8])>| {
        let dir = directory(name, database);
        if let Some((file, content)) = beside {
            std::fs::write(dir.join(file), content).unwrap();
        }
        assert!(Session::open(&dir).is_err(), "{name} opened");
        assert_eq!(
            std::fs::read(dir.join("rustsql.db")).unwrap(),
            database,
            "{name}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    };
    // Zeros where there may have been anything, but the log or the accounts say it was in use.
    refused(
        "with_a_log",
        &vec![0; 4096],
        Some(("rustsql.wal", &log[..32])),
    );
    refused(
        "with_accounts",
        &vec![0; 8192],
        Some(("rustsql.auth", b"x")),
    );
    // More than the first write can leave.
    refused("two_pages", &vec![0; 16384], None);
    let mut many = page[..4096].to_vec();
    many[48..52].copy_from_slice(&7u32.to_le_bytes());
    refused("that_counts_more_pages", &many, None);
    // Not a database of this server.
    refused("another_file", &[b'x'; 100], None);
}
