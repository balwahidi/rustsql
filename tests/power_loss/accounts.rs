//! The files beside the database that hold accounts and settings, `rustsql.auth`,
//! `rustsql.auto.cnf` and `rustsql.archive.json`: written by the first start of a server, by
//! statements and by the command that ends archiving.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::Path;

use rustsql::auth::AccountStore;
use rustsql::runtime_config::RuntimeConfig;
use rustsql::{LoopbackServer, ServerConfig, Session, SessionConfig};

use crate::harness::{Ledger, Normal, State, Workload, difference};
use crate::sql::{self, DATA_DIR, run};

pub const ACCOUNTS: Workload = Workload {
    name: "accounts",
    setup,
    run: accounts,
    recover,
    go_on,
    // The database names its WAL archive by an absolute path.
    in_place: true,
    normal: Normal {
        images: 3,
        random: 6,
        second: 2,
    },
};

/// The files, each the name of a fact.
const FILES: [&str; 3] = ["accounts", "auto.cnf", "archive.json"];

fn hash(bytes: &[u8]) -> String {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

fn server_config(dir: &Path) -> ServerConfig {
    ServerConfig::new(0, "root", "pw", "app").with_data_dir(dir)
}

/// What the files say. One that is there has to be whole.
fn files(dir: &Path) -> Result<State, String> {
    let mut state = State::new();
    let auth = dir.join("rustsql.auth");
    if auth.exists() {
        let store =
            AccountStore::open_existing(&auth).map_err(|err| format!("rustsql.auth: {err}"))?;
        let encoded = store.encode_as_version(store.format_version());
        state.insert("accounts".to_owned(), hash(&encoded));
    }
    if let Ok(settings) = fs::read(dir.join("rustsql.auto.cnf")) {
        RuntimeConfig::from_server_config(&server_config(dir), None, None)
            .map_err(|err| format!("rustsql.auto.cnf: {err}"))?;
        state.insert("auto.cnf".to_owned(), hash(&settings));
    }
    if let Some(archive) = rustsql::load_persisted_wal_archive_config(dir)
        .map_err(|err| format!("rustsql.archive.json: {err}"))?
    {
        state.insert(
            "archive.json".to_owned(),
            archive.archive_dir.display().to_string(),
        );
    }
    Ok(state)
}

/// Does `work` as one step for each file, since a start writes them one by one.
fn step_by_file(
    dir: &Path,
    ledger: &Ledger,
    work: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let before = files(dir)?;
    let steps = FILES.map(|_| ledger.begin());
    work()?;
    let change = difference(&before, &files(dir)?);
    for (file, step) in FILES.into_iter().zip(steps) {
        let of_file = change.iter().filter(|(name, _)| name == file);
        ledger.confirm(step, of_file.cloned().collect());
    }
    Ok(())
}

fn start(config: ServerConfig) -> Result<LoopbackServer, String> {
    LoopbackServer::bind(config).map_err(|err| format!("the server does not start: {err}"))
}

/// A session of the server, without a user of its own.
fn admin(server: &LoopbackServer) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), server.catalog().clone())
        .with_account_store(server.accounts().clone())
        .with_runtime_config(server.runtime_config().clone())
}

fn setup(root: &Path) {
    fs::create_dir(root.join("arch")).expect("the archive");
}

fn accounts(root: &Path, ledger: &Ledger, _seed: u64) {
    let dir = root.join(DATA_DIR);
    let mut server = None;
    step_by_file(&dir, ledger, || {
        server = Some(start(
            server_config(&dir).with_wal_archive_dir(root.join("arch")),
        )?);
        Ok(())
    })
    .expect("the first start");
    let mut server = server.expect("a server");
    let mut session = admin(&server);
    for sql in [
        "CREATE TABLE app.t (id INT PRIMARY KEY)",
        "CREATE USER 'alice'@'%' IDENTIFIED BY 'first'",
        "GRANT SELECT ON app.* TO 'alice'@'%'",
        "CREATE USER 'bob'@'localhost' IDENTIFIED BY 'other'",
        "ALTER USER 'alice'@'%' IDENTIFIED BY 'second'",
        "SET PERSIST max_connections = 42",
        "GRANT SUPER ON *.* TO 'root'@'127.0.0.1'",
        "DROP USER 'bob'@'localhost'",
        "SET PERSIST long_query_time = 2",
        "RESET PERSIST long_query_time",
        "INSERT INTO app.t VALUES (1)",
    ] {
        step_by_file(&dir, ledger, || {
            run(&mut session, sql);
            Ok(())
        })
        .expect("a statement");
    }
    drop(session);
    server.shutdown();
    drop(server);
    step_by_file(&dir, ledger, || {
        rustsql::disable_wal_archiving(&dir, false)
            .map(|_| ())
            .map_err(|err| err.to_string())
    })
    .expect("archiving ends");
    let mut server = start(server_config(&dir)).expect("the second start");
    step_by_file(&dir, ledger, || {
        run(&mut admin(&server), "DROP USER 'alice'@'%'");
        Ok(())
    })
    .expect("the last statement");
    server.shutdown();
}

fn recover(root: &Path) -> Result<State, String> {
    let dir = root.join(DATA_DIR);
    let state = files(&dir)?;
    if dir.join("rustsql.db").exists() {
        sql::state(&mut sql::open(&dir)?, true)?;
        rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check: {err}"))?;
    }
    Ok(state)
}

/// The server starts, takes another account, and after another start has it.
fn go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let dir = root.join(DATA_DIR);
    let mut config = server_config(&dir);
    // The command line that it had: without the archive once archiving has ended.
    if found.contains_key("archive.json") || !dir.join("rustsql.db").exists() {
        config = config.with_wal_archive_dir(root.join("arch"));
    }
    let mut server = None;
    step_by_file(&dir, ledger, || {
        server = Some(start(config.clone())?);
        Ok(())
    })?;
    let mut server = server.expect("a server");
    // A recovery that was cut may have made it already; the new password is a change then.
    for sql in [
        "CREATE USER IF NOT EXISTS 'pl_probe'@'%' IDENTIFIED BY 'probe'",
        "ALTER USER 'pl_probe'@'%' IDENTIFIED BY 'another'",
    ] {
        step_by_file(&dir, ledger, || {
            admin(&server)
                .execute_one(sql)
                .map(|_| ())
                .map_err(|err| err.to_string())
        })?;
    }
    let want = files(&dir)?;
    server.shutdown();
    drop(server);
    start(config)?.shutdown();
    let have = files(&dir)?;
    if have != want {
        return Err(format!(
            "after another start: {:?}",
            difference(&want, &have)
        ));
    }
    Ok(())
}
