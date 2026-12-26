//! Commits and checkpoints of a database with a WAL archive, a backup among them, and pruning.
//! A restore from a backup and the archive alone must give every commit that a checkpoint had
//! archived.

use std::fs;
use std::path::Path;

use rustsql::catalog::SharedCatalog;
use rustsql::{PersistentStoreConfig, PitrRestoreOptions, Session};

use crate::harness::{AT_LEAST, Ledger, Normal, State, Workload};
use crate::sql::{self, DATA_DIR, row_fact, row_key, run};
use crate::workloads::{session, text};

pub const ARCHIVE: Workload = Workload {
    name: "archive",
    setup,
    run: archive,
    recover,
    go_on,
    // The database names its archive by an absolute path.
    in_place: true,
    normal: Normal {
        images: 3,
        random: 6,
        second: 1,
    },
};

/// Rows that are there before the recording, and that each phase of it adds.
const FIRST: u64 = 3;
const EACH: u64 = 3;
/// Checkpoints of the recording, each after a phase of rows.
const PHASES: u64 = 4;

fn archived(root: &Path) -> SharedCatalog {
    let config = PersistentStoreConfig {
        wal_archive_dir: Some(root.join("arch")),
        ..PersistentStoreConfig::default()
    };
    let catalog =
        rustsql::Catalog::open_with_config(root.join(DATA_DIR), config).expect("open the database");
    SharedCatalog::from_catalog(catalog)
}

fn row(id: u64) -> (String, String) {
    (id.to_string(), text(id, 200 + (id as usize % 5) * 900))
}

fn insert(session: &mut Session, id: u64) {
    let (id, v) = row(id);
    run(session, &format!("INSERT INTO a VALUES ({id}, '{v}')"));
}

fn insert_step(session: &mut Session, ledger: &Ledger, id: u64) {
    let step = ledger.begin();
    insert(session, id);
    let (id, v) = row(id);
    ledger.confirm(
        step,
        vec![(row_key("a", &[&id]), Some(row_fact(&[&id, &v])))],
    );
}

/// The fact that a backup and the archive hold the rows of the first `phase` phases.
fn covered(phase: u64) -> (String, Option<String>) {
    (
        format!("{AT_LEAST}archived {phase}"),
        Some("yes".to_owned()),
    )
}

fn setup(root: &Path) {
    fs::create_dir(root.join("arch")).expect("the archive");
    let catalog = archived(root);
    let mut session = session(&catalog);
    run(
        &mut session,
        "CREATE TABLE a (id INT PRIMARY KEY, v VARCHAR(5000) NOT NULL, KEY v_idx (v(20)))",
    );
    for id in 1..=FIRST {
        insert(&mut session, id);
    }
    drop((session, catalog));
    rustsql::backup_data_dir_with_wal_archive(
        root.join(DATA_DIR),
        root.join("base0"),
        Some(&root.join("arch")),
    )
    .expect("the first backup");
}

fn archive(root: &Path, ledger: &Ledger, _seed: u64) {
    // Confirmed only when a checkpoint returns, but the archive may hold them before.
    let phases: Vec<usize> = (0..PHASES).map(|_| ledger.begin()).collect();
    let catalog = archived(root);
    let mut writer = session(&catalog);
    let mut id = FIRST;
    let mut base_lsn = 0;
    for phase in 1..=PHASES {
        for _ in 0..EACH {
            id += 1;
            insert_step(&mut writer, ledger, id);
        }
        catalog.checkpoint().expect("checkpoint");
        ledger.confirm(phases[phase as usize - 1], vec![covered(phase)]);
        match phase {
            2 => {
                let report = rustsql::hot_backup_shared_catalog(
                    &catalog,
                    None,
                    root.join("base1"),
                    None,
                    None,
                )
                .expect("the second backup");
                base_lsn = report.manifest.backup_lsn.expect("its LSN");
            }
            3 => {
                let pruned = rustsql::prune_wal_archive_dir(root.join("arch"), base_lsn)
                    .expect("prune the archive");
                assert!(!pruned.removed_generations.is_empty(), "nothing was pruned");
            }
            _ => {}
        }
    }
}

/// The number of rows that the latest backup which restores gives with the archive.
fn from_the_archive(root: &Path) -> Result<u64, String> {
    let target = root.parent().expect("beside the disk").join("restored");
    let mut errors = Vec::new();
    for base in ["base1", "base0"] {
        let _ = fs::remove_dir_all(&target);
        let restored = rustsql::restore_backup_pitr(
            root.join(base),
            root.join("arch"),
            &target,
            &PitrRestoreOptions::latest(),
        );
        if let Err(err) = restored {
            errors.push(format!("{base}: {err}"));
            continue;
        }
        let found = sql::state(&mut sql::open(&target)?, true)?;
        let _ = fs::remove_dir_all(&target);
        let rows = found.keys().filter(|key| key.starts_with("a/")).count() as u64;
        for id in 1..=rows {
            let (id, v) = row(id);
            if found.get(&row_key("a", &[&id])) != Some(&row_fact(&[&id, &v])) {
                return Err(format!(
                    "{base} and the archive give {rows} rows, but not row {id}"
                ));
            }
        }
        return Ok(rows);
    }
    Err(format!(
        "no restore with the archive: {}",
        errors.join("; ")
    ))
}

fn coverage(state: &mut State, rows: u64) {
    for phase in (1..=PHASES).filter(|phase| FIRST + phase * EACH <= rows) {
        let (key, value) = covered(phase);
        state.extend(value.map(|value| (key, value)));
    }
}

fn recover(root: &Path) -> Result<State, String> {
    // First without the database, as after the loss of its disk.
    let restored = from_the_archive(root)?;
    let mut state = sql::recover(root)?;
    let rows = state.keys().filter(|key| key.starts_with("a/")).count() as u64;
    if restored > rows {
        return Err(format!(
            "the archive gives {restored} rows, the database has {rows}"
        ));
    }
    rustsql::verify_wal_archive_for(root.join("arch"), root.join(DATA_DIR))
        .and_then(|report| match report.verified {
            true => Ok(()),
            false => Err(rustsql::SqlError::storage(format!("{report:?}"))),
        })
        .map_err(|err| format!("archive-verify: {err}"))?;
    coverage(&mut state, restored);
    Ok(state)
}

/// The database takes a commit and archives it, and then a restore has all of them.
fn go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let rows = found.keys().filter(|key| key.starts_with("a/")).count() as u64;
    let catalog = archived(root);
    insert_step(&mut session(&catalog), ledger, rows + 1);
    let steps: Vec<usize> = (0..PHASES).map(|_| ledger.begin()).collect();
    catalog.checkpoint().map_err(|err| err.to_string())?;
    drop(catalog);
    let restored = from_the_archive(root)?;
    if restored != rows + 1 {
        return Err(format!(
            "after a checkpoint the archive gives {restored} rows of {}",
            rows + 1
        ));
    }
    for (phase, step) in (1..=PHASES).zip(steps) {
        let held = FIRST + phase * EACH <= restored;
        ledger.confirm(step, held.then(|| covered(phase)).into_iter().collect());
    }
    Ok(())
}
