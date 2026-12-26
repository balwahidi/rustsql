//! The workloads. See the comment of `harness.rs` on how to add one.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustsql::catalog::SharedCatalog;
use rustsql::{Session, SessionConfig};

use crate::disk_model::Rng;
use crate::harness::{Ledger, Normal, Workload};
use crate::sql::{self, DATA_DIR, Steps, row_fact, row_key, run};

/// A workload of SQL on the data directory `root/db`.
pub const fn sql_workload(
    name: &'static str,
    setup: fn(&Path),
    work: fn(&Path, &Ledger, u64),
) -> Workload {
    Workload {
        name,
        setup,
        run: work,
        recover: sql::recover,
        go_on: sql::go_on,
        in_place: false,
        normal: Normal {
            images: 4,
            random: 10,
            second: 3,
        },
    }
}

pub fn session(catalog: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), catalog.clone())
}

pub fn open(root: &Path) -> SharedCatalog {
    SharedCatalog::open(root.join(DATA_DIR)).expect("open the database")
}

/// Creates the database with what these statements make, before the recording.
pub fn prepare(root: &Path, statements: &[&str]) {
    let catalog = open(root);
    let mut session = session(&catalog);
    for sql in statements {
        run(&mut session, sql);
    }
}

/// A text of `len` bytes in which each part says where it belongs, so that a mix of old and new
/// shows.
pub fn text(tag: u64, len: usize) -> String {
    let mut text = String::with_capacity(len + 16);
    let mut part = 0;
    while text.len() < len {
        text.push_str(&format!("{tag}.{part};"));
        part += 1;
    }
    text.truncate(len);
    text
}

// Single autocommit statements, small and large rows, with a secondary index.

pub const AUTOCOMMIT: Workload = sql_workload("autocommit", autocommit_setup, autocommit);

fn autocommit_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, k INT NOT NULL, v LONGTEXT NOT NULL, KEY k_idx (k))",
            "INSERT INTO t VALUES (1, 10, 'one'), (2, 20, 'two'), (3, 30, 'three')",
        ],
    );
}

fn autocommit(root: &Path, ledger: &Ledger, seed: u64) {
    let catalog = open(root);
    let mut steps = Steps::new(session(&catalog), ledger);
    let mut rng = Rng(seed);
    let mut next = 4;
    for step in 0..20 {
        let old = 1 + rng.below(next - 1);
        let k = rng.below(1000);
        // Every third value needs overflow pages.
        let len = match step % 3 {
            0 => 9_000 + rng.below(30_000),
            _ => 1 + rng.below(200),
        };
        let v = text(step, len);
        let sql = match step % 5 {
            0 | 1 => {
                next += 1;
                format!("INSERT INTO t VALUES ({}, {k}, '{v}')", next - 1)
            }
            2 => format!("UPDATE t SET k = {k}, v = '{v}' WHERE id >= {old} LIMIT 2"),
            3 => format!("DELETE FROM t WHERE id = {old}"),
            _ => format!("REPLACE INTO t VALUES ({old}, {k}, '{v}')"),
        };
        steps.step(&[sql]);
    }
    steps.step(&[
        "BEGIN",
        "INSERT INTO t VALUES (100, 1, 'rolled back')",
        "DELETE FROM t WHERE id < 10",
        "ROLLBACK",
    ]);
    steps.step(&["INSERT INTO t VALUES (101, 2, 'last')"]);
}

// Many sessions that commit at once, so that one sync covers several commits.

pub const GROUP_COMMIT: Workload = sql_workload("group_commit", group_commit_setup, group_commit);

const THREADS: u64 = 8;

fn group_commit_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE g (id INT PRIMARY KEY, th INT NOT NULL, v VARCHAR(2000) NOT NULL, KEY th_idx (th))",
        ],
    );
}

fn group_commit(root: &Path, ledger: &Ledger, seed: u64) {
    let catalog = open(root);
    ledger.slow_syncs(Duration::from_millis(3));
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let catalog = &catalog;
            scope.spawn(move || committer(catalog, ledger, thread, 6, seed));
        }
    });
}

/// Commits `transactions` transactions of one to three rows of its own to `g`.
pub fn committer(
    catalog: &SharedCatalog,
    ledger: &Ledger,
    thread: u64,
    transactions: u64,
    seed: u64,
) {
    let mut session = session(catalog);
    let mut rng = Rng(seed ^ (thread << 32));
    let mut own: Vec<u64> = Vec::new();
    let mut next = thread * 1000;
    for n in 0..transactions {
        let mut change = Vec::new();
        let mut inserted = Vec::new();
        let mut statements = vec!["BEGIN".to_owned()];
        for _ in 0..1 + rng.below(3) {
            next += 1;
            let most = if rng.below(4) == 0 { 1500 } else { 60 };
            let len = 1 + rng.below(most);
            let v = text(next, len);
            statements.push(format!("INSERT INTO g VALUES ({next}, {thread}, '{v}')"));
            change.push(put(next, thread, &v));
            inserted.push(next);
        }
        if !own.is_empty() && rng.below(2) == 0 {
            let id = own[rng.below(own.len())];
            let v = text(id + n, 30);
            statements.push(format!("UPDATE g SET v = '{v}' WHERE id = {id}"));
            change.push(put(id, thread, &v));
        }
        let rollback = rng.below(6) == 0;
        if rollback {
            change.clear();
        } else {
            own.extend(inserted);
        }
        statements.push(if rollback { "ROLLBACK" } else { "COMMIT" }.to_owned());
        let step = ledger.begin();
        for sql in &statements {
            run(&mut session, sql);
        }
        ledger.confirm(step, change);
    }
}

fn put(id: u64, thread: u64, v: &str) -> (String, Option<String>) {
    let (id, thread) = (id.to_string(), thread.to_string());
    (row_key("g", &[&id]), Some(row_fact(&[&id, &thread, v])))
}

// One transaction of several megabytes.

pub const LARGE_TRANSACTION: Workload = sql_workload("large_transaction", large_setup, large);

fn large_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE big (id INT PRIMARY KEY, k INT NOT NULL, v LONGTEXT NOT NULL, KEY k_idx (k))",
            "INSERT INTO big VALUES (1, 1, 'first'), (2, 2, 'second')",
        ],
    );
}

fn large(root: &Path, ledger: &Ledger, seed: u64) {
    let catalog = open(root);
    let mut steps = Steps::new(session(&catalog), ledger);
    steps.step(&["INSERT INTO big VALUES (3, 3, 'before')"]);
    let mut statements = vec!["BEGIN".to_owned()];
    for chunk in 0..16 {
        let rows: Vec<String> = (0..10)
            .map(|i| 100 + chunk * 10 + i)
            .map(|id| format!("({id}, {}, '{}')", id % 17, text(seed + id, 20_000)))
            .collect();
        statements.push(format!("INSERT INTO big VALUES {}", rows.join(", ")));
    }
    statements
        .push("UPDATE big SET k = k + 100, v = 'short now' WHERE id BETWEEN 120 AND 139".into());
    statements.push("DELETE FROM big WHERE id IN (1, 100, 101, 102, 103)".into());
    statements.push("COMMIT".into());
    steps.step(&statements);
    steps.step(&["UPDATE big SET v = 'after' WHERE id = 3"]);
}

// Checkpoints between and during commits, each with a new log.

pub const CHECKPOINT: Workload = sql_workload("checkpoint", checkpoint_setup, checkpoint);

fn checkpoint_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE c (id INT PRIMARY KEY, k INT NOT NULL, v VARCHAR(5000) NOT NULL, KEY k_idx (k))",
            "CREATE TABLE g (id INT PRIMARY KEY, th INT NOT NULL, v VARCHAR(2000) NOT NULL, KEY th_idx (th))",
        ],
    );
}

/// Enough rows of this size that more than 64 pages are dirty, which makes a checkpoint write
/// pages before it takes the lock.
fn many_rows(first: u64, count: u64, tag: u64) -> String {
    let rows: Vec<String> = (first..first + count)
        // Just more than a row holds itself, so that each takes a page of its own.
        .map(|id| format!("({id}, {}, '{}')", id % 13, text(tag + id, 2100)))
        .collect();
    format!("REPLACE INTO c VALUES {}", rows.join(", "))
}

fn checkpoint(root: &Path, ledger: &Ledger, seed: u64) {
    let catalog = open(root);
    let mut steps = Steps::new(session(&catalog), ledger);
    steps.step(&[many_rows(1, 72, seed)]);
    steps.step(&["DELETE FROM c WHERE id % 9 = 0"]);
    catalog.checkpoint().expect("checkpoint");
    steps.step(&["INSERT INTO c VALUES (500, 1, 'after a checkpoint')"]);
    steps.step(&[many_rows(30, 72, seed + 1)]);
    drop(steps);

    // Commits go on while checkpoints run.
    ledger.slow_syncs(Duration::from_millis(1));
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (catalog, done) = (&catalog, &done);
        for thread in 0..2 {
            scope.spawn(move || {
                let mut round = 0;
                while !done.load(Ordering::Acquire) && round < 12 {
                    committer(catalog, ledger, thread + round * 10, 1, seed);
                    round += 1;
                }
            });
        }
        for _ in 0..2 {
            catalog.checkpoint().expect("checkpoint");
        }
        done.store(true, Ordering::Release);
    });
    ledger.slow_syncs(Duration::ZERO);

    let mut steps = Steps::new(session(&catalog), ledger);
    steps.step(&["UPDATE c SET v = 'small' WHERE id < 20"]);
    catalog.checkpoint().expect("checkpoint");
    steps.step(&["INSERT INTO c VALUES (501, 2, 'after the last checkpoint')"]);
}

// The first creation of a database directory.

pub const CREATION: Workload = sql_workload("creation", |_| {}, creation);

fn creation(root: &Path, ledger: &Ledger, _seed: u64) {
    let catalog = open(root);
    let mut steps = Steps::new(session(&catalog), ledger);
    steps.step(&["CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(100) NOT NULL, KEY v_idx (v))"]);
    steps.step(&["INSERT INTO t VALUES (1, 'the first row')"]);
    catalog.checkpoint().expect("checkpoint");
    steps.step(&["INSERT INTO t VALUES (2, 'the second row')"]);
}
