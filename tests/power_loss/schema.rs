//! Workloads that change the schema, and one that loads many rows at once.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rustsql::runtime_config::RuntimeConfig;
use rustsql::{ServerConfig, Session};

use crate::harness::{Ledger, Normal, State, Workload};
use crate::sql::{self, DATA_DIR, Steps, row_fact, row_key, rows, run};
use crate::workloads::{committer, open, prepare, session, sql_workload, text};

// Creating, renaming, emptying and dropping what a schema is made of, with rows in between.

pub const DDL: Workload = Workload {
    name: "ddl",
    setup: ddl_setup,
    run: ddl,
    recover: ddl_recover,
    go_on: ddl_go_on,
    in_place: false,
    normal: Normal {
        images: 3,
        random: 6,
        second: 2,
    },
};

fn ddl_setup(root: &Path) {
    prepare(
        root,
        &[
            "CREATE TABLE keep (id INT PRIMARY KEY, v VARCHAR(50), KEY v_idx (v))",
            "INSERT INTO keep VALUES (1, 'one'), (2, 'two')",
        ],
    );
}

/// What [`sql::state`] says of the current database, and behind `name:` of each other one.
fn all_databases(session: &mut Session, checked: bool) -> Result<State, String> {
    let current = rows(session, "SELECT DATABASE()")?.1[0][0].clone();
    let mut state = sql::state(session, checked)?;
    for row in rows(session, "SHOW DATABASES")?.1 {
        let name = &row[0];
        let system = ["information_schema", "mysql", "performance_schema", "sys"];
        if system.contains(&name.as_str()) || *name == current {
            continue;
        }
        state.insert(format!("{name}: database"), String::new());
        run(session, &format!("USE `{name}`"));
        let found = sql::state(session, checked);
        run(session, &format!("USE `{current}`"));
        for (key, value) in found? {
            state.insert(format!("{name}: {key}"), value);
        }
    }
    Ok(state)
}

fn ddl_read(session: &mut Session) -> Result<State, String> {
    all_databases(session, false)
}

fn ddl_recover(root: &Path) -> Result<State, String> {
    let dir = root.join(DATA_DIR);
    let found = all_databases(&mut sql::open(&dir)?, true)?;
    rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check: {err}"))?;
    Ok(found)
}

fn ddl_go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let current = found
        .iter()
        .filter(|(key, _)| !key.contains(": "))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    sql::go_on(root, ledger, &current)
}

fn ddl(root: &Path, ledger: &Ledger, _seed: u64) {
    let catalog = open(root);
    let mut steps = Steps::reading(session(&catalog), ledger, ddl_read);
    let mut step = |sql: &str| steps.step(&[sql]);
    step("CREATE TABLE a (id INT PRIMARY KEY, n INT NOT NULL, s VARCHAR(100), KEY s_idx (s))");
    step("INSERT INTO a VALUES (1, 10, 'x'), (2, 20, 'y'), (3, 30, 'z')");
    step("CREATE INDEX a_n ON a (n)");
    step("CREATE DATABASE d2");
    step("CREATE TABLE d2.b (id INT PRIMARY KEY, t VARCHAR(20), KEY t_idx (t))");
    step("INSERT INTO d2.b VALUES (1, 'in d2'), (2, 'also')");
    catalog.checkpoint().expect("checkpoint");
    step("CREATE VIEW va AS SELECT id, n FROM a WHERE n > 0");
    step(
        "CREATE TRIGGER tr AFTER INSERT ON a FOR EACH ROW INSERT INTO keep VALUES (NEW.id + 100, NEW.s)",
    );
    step("INSERT INTO a VALUES (4, 40, 'fires')");
    step("DROP INDEX a_n ON a");
    step("RENAME TABLE a TO a2");
    step("RENAME TABLE a2 TO swap, keep TO a2, swap TO keep2");
    step("RENAME TABLE a2 TO keep, keep2 TO a2");
    step("TRUNCATE TABLE a2");
    catalog.checkpoint().expect("checkpoint");
    step("INSERT INTO a2 VALUES (5, 50, 'after truncate')");
    step("DROP TRIGGER tr");
    step("DROP VIEW va");
    step("DROP TABLE a2");
    step("CREATE TABLE a2 (id INT PRIMARY KEY, v VARCHAR(10), KEY v_idx (v))");
    step("INSERT INTO a2 VALUES (1, 'new')");
    step("DROP DATABASE d2");
    step("INSERT INTO a2 VALUES (2, 'last')");
}

// `ALTER TABLE` that copies the table and that does not, alone and beside the commits of another
// session.

pub const ALTER: Workload = sql_workload("alter", alter_setup, alter);

fn alter_setup(root: &Path) {
    let parents: Vec<String> = (1..=60)
        .map(|id| format!("({id}, '{}', {})", text(id, 150), id % 7))
        .collect();
    let children: Vec<String> = (1..=40)
        .map(|id| format!("({id}, {})", 1 + id % 30))
        .collect();
    prepare(
        root,
        &[
            "CREATE TABLE p (id INT PRIMARY KEY, name VARCHAR(200) NOT NULL, n INT NOT NULL, KEY n_idx (n))",
            "CREATE TABLE c (id INT PRIMARY KEY, pid INT NOT NULL, FOREIGN KEY (pid) REFERENCES p (id))",
            "CREATE TABLE g (id INT PRIMARY KEY, th INT NOT NULL, v VARCHAR(2000) NOT NULL, KEY th_idx (th))",
            &format!("INSERT INTO p VALUES {}", parents.join(", ")),
            &format!("INSERT INTO c VALUES {}", children.join(", ")),
        ],
    );
}

/// All but the table of the other session.
fn not_g(session: &mut Session) -> Result<State, String> {
    let mut state = sql::state(session, false)?;
    state.retain(|key, _| key != "table g" && !key.starts_with("g/"));
    Ok(state)
}

fn alter(root: &Path, ledger: &Ledger, seed: u64) {
    let catalog = open(root);
    let done = AtomicBool::new(false);
    let mut steps = Steps::reading(session(&catalog), ledger, not_g);
    // In place, then by a copy.
    steps.step(&["ALTER TABLE p ADD COLUMN x INT DEFAULT 5"]);
    steps.step(&["ALTER TABLE p MODIFY n BIGINT NOT NULL"]);
    std::thread::scope(|scope| {
        let (catalog, done) = (&catalog, &done);
        scope.spawn(move || {
            let mut round = 0;
            while !done.load(Ordering::Acquire) && round < 8 {
                committer(catalog, ledger, round, 1, seed);
                round += 1;
            }
        });
        steps.step(&["ALTER TABLE c ADD COLUMN note VARCHAR(10), ALGORITHM=COPY"]);
        steps.step(&["ALTER TABLE p ADD INDEX name_idx (name)"]);
        catalog.checkpoint().expect("checkpoint");
        steps.step(&["ALTER TABLE p CHANGE name title VARCHAR(250) NOT NULL"]);
        done.store(true, Ordering::Release);
    });
    steps.step(&["INSERT INTO p VALUES (100, 'after', 1, 2)"]);
    steps.step(&["INSERT INTO c VALUES (100, 100, 'after')"]);
}

// `LOAD DATA` of some thousand rows, with checkpoints and commits of another session meanwhile.

pub const LOAD_DATA: Workload = Workload {
    name: "load_data",
    setup: load_setup,
    run: load,
    recover: sql::recover,
    go_on: sql::go_on,
    in_place: false,
    normal: Normal {
        images: 3,
        random: 4,
        second: 1,
    },
};

const LOADED: u64 = 3000;

fn load_setup(root: &Path) {
    let files = root.join("files");
    std::fs::create_dir(&files).expect("the directory of the file");
    let mut file = String::new();
    for id in 1..=LOADED {
        let _ = writeln!(file, "{id}\t{}\trow {id}", id % 101);
    }
    std::fs::write(files.join("rows.tsv"), file).expect("the file");
    prepare(
        root,
        &[
            "CREATE TABLE l (id INT PRIMARY KEY, k INT NOT NULL, v VARCHAR(100) NOT NULL, KEY k_idx (k))",
            "CREATE TABLE s (id INT PRIMARY KEY, v VARCHAR(20) NOT NULL)",
        ],
    );
}

fn load(root: &Path, ledger: &Ledger, _seed: u64) {
    let catalog = open(root);
    let config = ServerConfig::new(0, "root", "root", "test")
        .with_data_dir(root.join(DATA_DIR))
        .with_secure_file_priv(root.join("files"));
    let runtime = RuntimeConfig::from_server_config(&config, None, None).expect("the settings");
    let mut loading = session(&catalog).with_runtime_config(runtime);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (catalog, done) = (&catalog, &done);
        scope.spawn(move || {
            let mut other = session(catalog);
            let mut id = 0;
            while id < 3 || (!done.load(Ordering::Acquire) && id < 8) {
                id += 1;
                let step = ledger.begin();
                run(
                    &mut other,
                    &format!("INSERT INTO s VALUES ({id}, 'beside')"),
                );
                let id_text = id.to_string();
                ledger.confirm(
                    step,
                    vec![(
                        row_key("s", &[&id_text]),
                        Some(row_fact(&[&id_text, "beside"])),
                    )],
                );
                catalog.checkpoint().expect("checkpoint");
            }
        });
        let step = ledger.begin();
        let file = root.join("files").join("rows.tsv");
        run(
            &mut loading,
            &format!("LOAD DATA INFILE '{}' INTO TABLE l", file.display()),
        );
        let change = (1..=LOADED)
            .map(|id| {
                let (id, k) = (id.to_string(), (id % 101).to_string());
                let v = format!("row {id}");
                (row_key("l", &[&id]), Some(row_fact(&[&id, &k, &v])))
            })
            .collect();
        ledger.confirm(step, change);
        done.store(true, Ordering::Release);
    });
    catalog.checkpoint().expect("checkpoint");
}
