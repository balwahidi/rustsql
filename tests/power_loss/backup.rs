//! Backups of the database of `root/db` into `root/bk*`.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::Session;
use rustsql::catalog::SharedCatalog;

use crate::harness::{Ledger, Normal, State, Workload};
use crate::sql::{self, DATA_DIR, row_fact, row_key, run};
use crate::workloads::{open, prepare, session};

// Online backups while another session commits, and an offline one.

pub const BACKUP: Workload = Workload {
    name: "backup",
    setup: backup_setup,
    run: backup,
    recover: backup_recover,
    go_on: backup_go_on,
    in_place: false,
    normal: Normal {
        images: 3,
        random: 6,
        second: 1,
    },
};

/// The backups and, in each name, how many rows were committed before it began.
const ONLINE: &str = "bk_online";
const INTO_EMPTY: &str = "bk_empty-3";
const OFFLINE: &str = "bk_offline";
const GOOD: &str = "good";

fn backup_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE g (id INT PRIMARY KEY, v VARCHAR(200) NOT NULL, KEY v_idx (v))",
            "INSERT INTO g VALUES (1, 'row 1'), (2, 'row 2'), (3, 'row 3')",
        ],
    );
    fs::create_dir(root.join(INTO_EMPTY)).expect("an empty directory for a backup");
}

/// Inserts the next row and counts it once it is confirmed.
fn insert(session: &mut Session, ledger: &Ledger, rows: &AtomicU64) {
    let id = rows.load(Ordering::Acquire) + 1;
    let (id_text, v) = (id.to_string(), format!("row {id}"));
    let step = ledger.begin();
    run(session, &format!("INSERT INTO g VALUES ({id}, '{v}')"));
    ledger.confirm(
        step,
        vec![(row_key("g", &[&id_text]), Some(row_fact(&[&id_text, &v])))],
    );
    rows.store(id, Ordering::Release);
}

/// A step that makes the backup `name`.
fn backup_step(ledger: &Ledger, name: &str, make: impl FnOnce()) {
    let step = ledger.begin();
    make();
    ledger.confirm(
        step,
        vec![(format!("backup {name}"), Some(GOOD.to_owned()))],
    );
}

fn online(catalog: &SharedCatalog, root: &Path, ledger: &Ledger, name: &str) {
    let mut session = session(catalog).with_backup_dir(root.to_path_buf());
    let target = root.join(name);
    backup_step(ledger, name, || {
        run(
            &mut session,
            &format!("BACKUP DATABASE TO '{}'", target.display()),
        );
    });
}

fn backup(root: &Path, ledger: &Ledger, _seed: u64) {
    let rows = AtomicU64::new(3);
    let catalog = open(root);
    let mut writer = session(&catalog);
    insert(&mut writer, ledger, &rows);
    online(&catalog, root, ledger, INTO_EMPTY);
    std::thread::scope(|scope| {
        let (catalog, rows) = (&catalog, &rows);
        let commits = scope.spawn(move || {
            let mut writer = session(catalog);
            for _ in 0..6 {
                insert(&mut writer, ledger, rows);
            }
        });
        let name = format!("{ONLINE}-{}", rows.load(Ordering::Acquire));
        online(catalog, root, ledger, &name);
        commits.join().expect("the other session");
    });
    drop(writer);
    drop(catalog);

    let name = format!("{OFFLINE}-{}", rows.load(Ordering::Acquire));
    backup_step(ledger, &name, || {
        rustsql::backup_data_dir(root.join(DATA_DIR), root.join(&name)).expect("offline backup");
    });
    let catalog = open(root);
    let mut writer = session(&catalog);
    insert(&mut writer, ledger, &rows);
}

/// What the backup restores to: rows `1..=n`, or why it does not restore at all.
fn restored_rows(root: &Path, name: &str) -> Result<u64, Result<String, String>> {
    let target = root.parent().expect("beside the disk").join("restored");
    let _ = fs::remove_dir_all(&target);
    rustsql::restore_backup(root.join(name), &target).map_err(|err| Ok(err.to_string()))?;
    let wrong = |err: String| Err(format!("the backup {name} restores, but {err}"));
    let found = Session::open(&target)
        .map_err(|err| err.to_string())
        .and_then(|mut session| sql::state(&mut session, true))
        .map_err(wrong)?;
    let rows = found.keys().filter(|key| key.starts_with("g/")).count() as u64;
    if (1..=rows).any(|id| !found.contains_key(&row_key("g", &[&id.to_string()]))) {
        return Err(wrong(format!("its rows are not the first {rows}")));
    }
    let _ = fs::remove_dir_all(&target);
    Ok(rows)
}

/// The source, and the backups that are good. One that does not verify is unfinished.
fn backup_recover(root: &Path) -> Result<State, String> {
    let mut state = sql::recover(root)?;
    let mut names: Vec<String> = fs::read_dir(root)
        .map_err(|err| err.to_string())?
        .filter_map(|entry| Some(entry.ok()?.file_name().to_str()?.to_owned()))
        .filter(|name| name.starts_with("bk_"))
        .collect();
    names.sort();
    for name in names {
        match restored_rows(root, &name) {
            Ok(rows) => {
                let least: u64 = name
                    .rsplit('-')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .expect("a name that says how many rows");
                if rows < least {
                    return Err(format!(
                        "the backup {name} restores {rows} rows, {least} were committed before it"
                    ));
                }
                state.insert(format!("backup {name}"), GOOD.to_owned());
            }
            Err(Ok(_unfinished)) => {}
            Err(Err(wrong)) => return Err(wrong),
        }
    }
    Ok(state)
}

fn backup_go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let mut source = found.clone();
    source.retain(|key, _| !key.starts_with("backup "));
    sql::go_on(root, ledger, &source)
}
