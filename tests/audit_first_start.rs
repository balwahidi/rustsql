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

