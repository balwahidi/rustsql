//! Restores of `root/backup` into other directories below `root`.

use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};

use rustsql::catalog::SharedCatalog;
use rustsql::{PersistentStoreConfig, PitrRestoreOptions, Session};

use crate::harness::{Ledger, Normal, State, Workload};
use crate::sql::{self, DATA_DIR, run};
use crate::workloads::session;

// Restores, with and without a WAL archive, into new directories and into empty ones.

pub const RESTORE: Workload = Workload {
    name: "restore",
    setup: restore_setup,
    run: restore,
    recover: restore_recover,
    go_on: restore_go_on,
    // The source names its WAL archive by an absolute path.
    in_place: true,
    normal: Normal {
        images: 3,
        random: 4,
        second: 1,
    },
};

/// The directory to restore into, whether it is there before, and whether the archive is used.
const TARGETS: [(&str, bool, bool); 4] = [
    ("new", false, false),
    ("empty", true, false),
    ("new_archive", false, true),
    ("empty_archive", true, true),
];
const WHOLE: &str = "whole";

fn archived(root: &Path) -> SharedCatalog {
    let config = PersistentStoreConfig {
        wal_archive_dir: Some(root.join("arch")),
        ..PersistentStoreConfig::default()
    };
    let catalog =
        rustsql::Catalog::open_with_config(root.join(DATA_DIR), config).expect("open the database");
    SharedCatalog::from_catalog(catalog)
}

/// What a restored database holds, as one text.
fn held(dir: &Path) -> Result<String, String> {
    let mut session = Session::open(dir).map_err(|err| err.to_string())?;
    let mut state = sql::state(&mut session, true)?;
    state.retain(|key, _| key != "table pl_probe" && !key.starts_with("pl_probe/"));
    Ok(format!("{state:?}"))
}

fn restore_setup(root: &Path) {
    fs::create_dir(root.join("arch")).expect("the archive");
    let catalog = archived(root);
    let mut session = session(&catalog);
    run(
        &mut session,
        "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(100) NOT NULL, KEY v_idx (v))",
    );
    run(&mut session, "INSERT INTO t VALUES (1, 'one'), (2, 'two')");
    drop((session, catalog));
    rustsql::backup_data_dir_with_wal_archive(
        root.join(DATA_DIR),
        root.join("backup"),
        Some(&root.join("arch")),
    )
    .expect("the backup");
    let restored = root.join("plain");
    rustsql::restore_backup(root.join("backup"), &restored).expect("restore");
    fs::write(root.join("held_plain"), held(&restored).expect("read")).expect("note");
    fs::remove_dir_all(restored).expect("remove");

    let catalog = archived(root);
    let mut session = crate::workloads::session(&catalog);
    run(&mut session, "INSERT INTO t VALUES (3, 'after the backup')");
    run(&mut session, "DELETE FROM t WHERE id = 1");
    catalog.checkpoint().expect("checkpoint");
    drop((session, catalog));
    let restored = root.join("latest");
    latest(root, &restored).expect("restore with the archive");
    fs::write(root.join("held_archive"), held(&restored).expect("read")).expect("note");
    fs::remove_dir_all(restored).expect("remove");
    for (name, exists, _) in TARGETS {
        if exists {
            fs::create_dir(root.join(name)).expect("an empty directory");
        }
    }
    assert_ne!(
        fs::read(root.join("held_plain")).expect("read"),
        fs::read(root.join("held_archive")).expect("read"),
        "the archive adds nothing"
    );
}

fn latest(root: &Path, target: &Path) -> Result<(), String> {
    rustsql::restore_backup_pitr(
        root.join("backup"),
        root.join("arch"),
        target,
        &PitrRestoreOptions::latest(),
    )
    .map(|_| ())
    .map_err(|err| err.to_string())
}

fn restore_to(root: &Path, target: &Path, with_archive: bool) -> Result<(), String> {
    match with_archive {
        true => latest(root, target),
        false => rustsql::restore_backup(root.join("backup"), target)
            .map(|_| ())
            .map_err(|err| err.to_string()),
    }
}

fn restore(root: &Path, ledger: &Ledger, _seed: u64) {
    for (name, _, with_archive) in TARGETS {
        let step = ledger.begin();
        restore_to(root, &root.join(name), with_archive).expect("restore");
        ledger.confirm(
            step,
            vec![(format!("target {name}"), Some(WHOLE.to_owned()))],
        );
    }
}

/// The bytes of the backup and of the archive.
fn sources(root: &Path) -> Result<String, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in ["backup", "arch"] {
        for entry in fs::read_dir(root.join(dir)).map_err(|err| format!("{dir}: {err}"))? {
            files.push(entry.map_err(|err| err.to_string())?.path());
        }
    }
    files.sort();
    let mut hasher = DefaultHasher::new();
    for file in files {
        file.file_name().hash(&mut hasher);
        fs::read(&file)
            .map_err(|err| err.to_string())?
            .hash(&mut hasher);
    }
    Ok(format!("{:x}", hasher.finish()))
}

/// Nothing was restored there: it is as before, but for the lock file.
fn untouched(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut entries| {
        entries.all(|entry| entry.is_ok_and(|entry| entry.file_name() == "rustsql.lock"))
    })
}

/// The backup and the archive, and the targets that are whole. A target that holds something
/// else must be refused: it may not open with a part, or as a new database.
fn restore_recover(root: &Path) -> Result<State, String> {
    let mut state = State::new();
    state.insert("sources".to_owned(), sources(root)?);
    for (name, _, with_archive) in TARGETS {
        let dir = root.join(name);
        if untouched(&dir) {
            continue;
        }
        let Ok(session) = Session::open(&dir) else {
            continue;
        };
        let want = match with_archive {
            true => "held_archive",
            false => "held_plain",
        };
        let want = fs::read_to_string(root.join(want)).map_err(|err| err.to_string())?;
        drop(session);
        let found = held(&dir)?;
        if found != want {
            return Err(format!(
                "{name} opens, but not with what was restored into it: {found}"
            ));
        }
        rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check {name}: {err}"))?;
        state.insert(format!("target {name}"), WHOLE.to_owned());
    }
    Ok(state)
}

/// A whole target takes a write. One target that is not whole is restored into again: that either
/// makes it whole or is refused, and then the restore into another directory works.
fn restore_go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    for (name, _, _) in TARGETS {
        if found.contains_key(&format!("target {name}")) {
            let mut session = Session::open(root.join(name)).map_err(|err| err.to_string())?;
            for sql in [
                "CREATE TABLE IF NOT EXISTS pl_probe (id INT PRIMARY KEY AUTO_INCREMENT)",
                "INSERT INTO pl_probe VALUES (NULL)",
            ] {
                session.execute_one(sql).map_err(|err| err.to_string())?;
            }
        }
    }
    let Some((name, _, with_archive)) = TARGETS
        .into_iter()
        .find(|(name, ..)| !found.contains_key(&format!("target {name}")))
    else {
        return Ok(());
    };
    let want = match with_archive {
        true => "held_archive",
        false => "held_plain",
    };
    let want = fs::read_to_string(root.join(want)).map_err(|err| err.to_string())?;
    let step = ledger.begin();
    let mut dir = root.join(name);
    if restore_to(root, &dir, with_archive).is_ok() {
        ledger.confirm(
            step,
            vec![(format!("target {name}"), Some(WHOLE.to_owned()))],
        );
    } else {
        ledger.confirm(step, Vec::new());
        dir = root.join("again");
        if dir.exists() {
            rustsql::storage::disk::remove_dir_all(&dir).map_err(|err| err.to_string())?;
        }
        restore_to(root, &dir, with_archive)
            .map_err(|err| format!("restore into another directory: {err}"))?;
    }
    let found = held(&dir)?;
    if found != want {
        return Err(format!("restored again for {name}, it holds {found}"));
    }
    Ok(())
}
