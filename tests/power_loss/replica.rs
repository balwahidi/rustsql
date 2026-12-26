//! A replica in `root/db`, cut while it applies the commits and checkpoints of its primary, and
//! while it is promoted. The primary is a server beside `root`, which is not recorded.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustsql::catalog::SharedCatalog;
use rustsql::runtime_config::RuntimeConfig;
use rustsql::storage::standby::is_standby_dir;
use rustsql::{
    Catalog, LoopbackServer, PersistentStoreConfig, ReplicaConfig, ReplicaController, ServerConfig,
    Session, SessionConfig,
};

use crate::harness::{AT_LEAST, Ledger, Normal, State, Workload, difference};
use crate::sql::{self, DATA_DIR, run};
use crate::workloads::{session, sql_workload, text};

fn standby_catalog(dir: &Path) -> Result<SharedCatalog, String> {
    let config = PersistentStoreConfig {
        standby_mode: true,
        ..PersistentStoreConfig::default()
    };
    Catalog::open_with_config(dir, config)
        .map(SharedCatalog::from_catalog)
        .map_err(|err| format!("the replica does not open: {err}"))
}

fn primary_server(dir: &Path) -> LoopbackServer {
    let config = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(dir)
        .with_replication_port(0)
        // Enough to send a replica what it has missed, from any point of the workload.
        .with_wal_keep_bytes(64 << 20);
    let server = LoopbackServer::bind(config).expect("the primary");
    let mut session = session(server.catalog()).with_account_store(server.accounts().clone());
    run(&mut session, "GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    server
}

/// A session on the primary, in its database.
fn on_primary(primary: &LoopbackServer) -> Session {
    let mut session =
        Session::with_shared_catalog(SessionConfig::default(), primary.catalog().clone());
    run(&mut session, "USE app");
    session
}

fn replica_config(dir: &Path, primary: &LoopbackServer) -> ServerConfig {
    let port = primary.replication_port().expect("a replication port");
    ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(dir)
        .with_replica_of(format!("127.0.0.1:{port}"), "root", "pw")
}

fn lsn(catalog: &SharedCatalog) -> u64 {
    catalog.wal_coordinator().expect("a log").synced_lsn()
}

fn wait_for(replica: &ReplicaController, position: u64) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let status = replica.status();
        if status.connected && status.applied_lsn >= position {
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(10) {
            return Err(format!(
                "the replica does not get to LSN {position}: {status:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What the current database holds.
fn facts(catalog: &SharedCatalog, checked: bool) -> Result<State, String> {
    let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
    session
        .execute_one("USE app")
        .map_err(|err| err.to_string())?;
    sql::state(&mut session, checked)
}

/// A replica in `dir` that has all of what these statements made on a primary in `beside`, and
/// the primary.
fn attached(dir: &Path, beside: &Path, statements: &[&str]) -> LoopbackServer {
    let primary = primary_server(&beside.join("primary"));
    let mut session = on_primary(&primary);
    for sql in statements {
        run(&mut session, sql);
    }
    let backup = beside.join("seed");
    rustsql::hot_backup_shared_catalog(primary.catalog(), None, &backup, None, None)
        .expect("a backup of the primary");
    rustsql::seed_replica_from_backup(&backup, dir).expect("seed the replica");
    let mut replica = LoopbackServer::bind(replica_config(dir, &primary)).expect("the replica");
    wait_for(replica.replica_controller(), lsn(primary.catalog())).expect("caught up");
    replica.shutdown();
    primary
}

// The primary commits and takes checkpoints; the replica applies them.

pub const APPLY: Workload = Workload {
    name: "replica",
    setup: apply_setup,
    run: apply,
    recover: apply_recover,
    go_on: apply_go_on,
    in_place: false,
    normal: Normal {
        images: 3,
        random: 8,
        second: 1,
    },
};

struct Primary {
    server: LoopbackServer,
    /// The position and the facts of the primary after each of its commits.
    history: Vec<(u64, State)>,
}

static PRIMARY: Mutex<Option<Primary>> = Mutex::new(None);

fn primary<T>(with: impl FnOnce(&mut Primary) -> T) -> T {
    let mut primary = PRIMARY.lock().unwrap_or_else(PoisonError::into_inner);
    with(primary.as_mut().expect("a primary"))
}

/// Stops the primary of [`APPLY`].
pub fn stop_primary() {
    PRIMARY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
}

/// The fact that the replica has the first `commits` commits of its primary. The facts of the
/// workload say nothing else: which rows there are is checked against the primary's.
fn has(commits: usize) -> (String, Option<String>) {
    (
        format!("{AT_LEAST}commit {commits:02}"),
        Some("applied".to_owned()),
    )
}

fn has_all(commits: usize) -> State {
    (1..=commits)
        .filter_map(|n| has(n).1.map(|value| (has(n).0, value)))
        .collect()
}

fn apply_setup(root: &Path) {
    let server = attached(
        &root.join(DATA_DIR),
        root.parent().expect("beside the disk"),
        &[
            "CREATE TABLE r (id INT PRIMARY KEY, k INT NOT NULL, v VARCHAR(3000) NOT NULL, KEY k_idx (k))",
            "INSERT INTO r VALUES (1, 1, 'one'), (2, 2, 'two')",
        ],
    );
    let state = facts(server.catalog(), false).expect("read the primary");
    let history = vec![(lsn(server.catalog()), state)];
    *PRIMARY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Primary { server, history });
}

/// Does `sql` on the primary and notes what it holds then.
fn commit_on_primary(sql: &str) -> (u64, usize) {
    primary(|primary| {
        run(&mut on_primary(&primary.server), sql);
        let position = lsn(primary.server.catalog());
        let state = facts(primary.server.catalog(), false).expect("read the primary");
        primary.history.push((position, state));
        (position, primary.history.len() - 1)
    })
}

fn apply(root: &Path, ledger: &Ledger, seed: u64) {
    let config = primary(|p| replica_config(&root.join(DATA_DIR), &p.server));
    let mut replica = LoopbackServer::bind(config).expect("the replica");
    let commit = |sql: &str| {
        let step = ledger.begin();
        let (position, commit) = commit_on_primary(sql);
        wait_for(replica.replica_controller(), position).expect("caught up");
        ledger.confirm(step, vec![has(commit)]);
    };
    let checkpoint = || primary(|p| p.server.catalog().checkpoint().expect("checkpoint"));
    for id in 3..8 {
        let v = text(seed + id, 100 + (id as usize % 3) * 1200);
        commit(&format!("INSERT INTO r VALUES ({id}, {id}, '{v}')"));
    }
    checkpoint();
    commit("UPDATE r SET k = k + 100 WHERE id < 6");
    commit("DELETE FROM r WHERE id = 4");
    checkpoint();
    commit("ALTER TABLE r ADD COLUMN note VARCHAR(10) DEFAULT 'n'");
    commit("CREATE TABLE s (id INT PRIMARY KEY, v VARCHAR(20), KEY v_idx (v))");
    commit("INSERT INTO s VALUES (1, 'in s'), (2, 'also')");
    checkpoint();
    commit("INSERT INTO r VALUES (20, 20, 'last', 'x')");
    replica.shutdown();
}

/// The commit of the primary whose facts `found` are, and no earlier than `position` of the
/// replica: from there on it asks its primary for more.
fn commit_of(history: &[(u64, State)], found: &State, position: u64) -> Result<usize, String> {
    let claimed = history.iter().rposition(|(lsn, _)| *lsn <= position);
    let holds = history.iter().rposition(|(_, state)| state == found);
    match (claimed, holds) {
        (_, None) => Err("it holds what the primary never held".to_owned()),
        (Some(claimed), Some(holds)) if holds < claimed => Err(format!(
            "it asks for what comes after LSN {position}, which is commit {claimed}, but holds commit {holds}"
        )),
        (_, Some(holds)) => Ok(holds),
    }
}

fn apply_recover(root: &Path) -> Result<State, String> {
    let dir = root.join(DATA_DIR);
    if !is_standby_dir(&dir).map_err(|err| err.to_string())? {
        return Err("it is no replica any more".to_owned());
    }
    let catalog = standby_catalog(&dir)?;
    let position = lsn(&catalog);
    let found = facts(&catalog, true)?;
    drop(catalog);
    rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check: {err}"))?;
    let commits = primary(|p| commit_of(&p.history, &found, position))?;
    Ok(has_all(commits))
}

/// Catching up takes a quarter of a second, mostly to stop the replica, so the normal run does
/// it only for some of the disks: the recorded recoveries, each number of commits that a disk
/// holds, and one in sixteen of the others.
fn catches_up(ledger: &Ledger, commits: usize) -> bool {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    static OTHERS: AtomicU64 = AtomicU64::new(0);
    ledger.is_recorded()
        || std::env::var_os("RUSTSQL_POWER_LOSS_CUTS").is_some()
        || SEEN.fetch_or(1 << commits, Ordering::Relaxed) & (1 << commits) == 0
        || OTHERS.fetch_add(1, Ordering::Relaxed).is_multiple_of(16)
}

/// The replica takes up the work again and gets to where its primary is.
fn apply_go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let (port, wanted, end) = primary(|p| {
        let port = p.server.replication_port().expect("a replication port");
        let (end, wanted) = p.history.last().expect("a history").clone();
        (port, wanted, end)
    });
    let commits = primary(|p| p.history.len() - 1);
    if !catches_up(ledger, found.len()) {
        return Ok(());
    }
    let step = ledger.begin();
    // What a server does, without one: that takes long to stop.
    let (replica, catalog) = controller(&root.join(DATA_DIR), &format!("127.0.0.1:{port}"))?;
    replica.start().map_err(|err| format!("no start: {err}"))?;
    wait_for(&replica, end)?;
    let now = facts(&catalog, true)?;
    replica.stop();
    if now != wanted {
        return Err(format!(
            "after it has caught up from {} commits: {:?}",
            found.len(),
            difference(&wanted, &now)
        ));
    }
    ledger.confirm(step, (found.len() + 1..=commits).map(has).collect());
    Ok(())
}

// Promotion, by the command and on a running replica.

pub const PROMOTE_OFFLINE: Workload = Workload {
    name: "promote_offline",
    setup: promote_setup,
    run: promote_offline,
    recover: promote_recover,
    go_on: promote_go_on,
    ..sql_workload("", promote_setup, promote_offline)
};

pub const PROMOTE_ONLINE: Workload = Workload {
    name: "promote_online",
    run: promote_online,
    ..PROMOTE_OFFLINE
};

const PROMOTED: &str = "promoted";

fn promote_setup(root: &Path) {
    let beside = root.parent().expect("beside the disk");
    let primary = attached(
        &root.join(DATA_DIR),
        beside,
        &[
            "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(100) NOT NULL, KEY v_idx (v))",
            "INSERT INTO t VALUES (1, 'one'), (2, 'two')",
        ],
    );
    let config = replica_config(&root.join(DATA_DIR), &primary);
    let mut replica = LoopbackServer::bind(config).expect("the replica");
    // Applied, but not checkpointed: a promotion has to keep it.
    run(
        &mut on_primary(&primary),
        "INSERT INTO t VALUES (3, 'applied')",
    );
    wait_for(replica.replica_controller(), lsn(primary.catalog())).expect("caught up");
    // A setting that the promotion has to take out of its file.
    let mut admin = session(replica.catalog())
        .with_account_store(replica.accounts().clone())
        .with_runtime_config(replica.runtime_config().clone());
    run(&mut admin, "SET PERSIST super_read_only = ON");
    replica.shutdown();
    fs::remove_dir_all(beside.join("primary")).ok();
}

fn promote_step(
    ledger: &Ledger,
    promote: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let step = ledger.begin();
    promote()?;
    ledger.confirm(step, vec![(PROMOTED.to_owned(), Some("yes".to_owned()))]);
    Ok(())
}

fn offline(dir: &Path) -> Result<(), String> {
    rustsql::promote_replica_offline(dir)
        .map(|_| ())
        .map_err(|err| format!("the promotion: {err}"))
}

/// Rows written to the promoted database, as steps.
fn write_on(dir: &Path, ledger: &Ledger, id: u64) -> Result<(), String> {
    let mut steps = sql::Steps::new(sql::open(dir)?, ledger);
    steps.step(&[format!("INSERT INTO t VALUES ({id}, 'written after')")]);
    Ok(())
}

fn promote_offline(root: &Path, ledger: &Ledger, _seed: u64) {
    let dir = root.join(DATA_DIR);
    promote_step(ledger, || offline(&dir)).expect("promote");
    write_on(&dir, ledger, 10).expect("write");
}

/// The controller of a replica of the primary at `primary`, as the server has it.
fn controller(
    dir: &Path,
    primary: &str,
) -> Result<(Arc<ReplicaController>, SharedCatalog), String> {
    let catalog = standby_catalog(dir)?;
    let config = ServerConfig::new(0, "root", "pw", "app").with_data_dir(dir);
    let runtime =
        RuntimeConfig::from_server_config(&config, None, None).map_err(|err| err.to_string())?;
    let primary = ReplicaConfig::new(primary, "root", "pw");
    let controller = ReplicaController::standby(primary, catalog.clone(), runtime);
    Ok((controller, catalog))
}

fn promote_online(root: &Path, ledger: &Ledger, _seed: u64) {
    let dir = root.join(DATA_DIR);
    // The primary is gone: port 1 has no server.
    let (controller, catalog) = controller(&dir, "127.0.0.1:1").expect("the replica");
    promote_step(ledger, || {
        controller
            .promote()
            .map(|_| ())
            .map_err(|err| format!("the promotion: {err}"))
    })
    .expect("promote");
    let mut steps = sql::Steps::new(
        Session::with_shared_catalog(SessionConfig::default(), catalog.clone()),
        ledger,
    );
    steps.step(&["INSERT INTO t VALUES (10, 'written after')"]);
    drop((steps, controller, catalog));
    write_on(&dir, ledger, 11).expect("write after a restart");
}

/// Either still a replica, or promoted; both with all that it had applied.
fn promote_recover(root: &Path) -> Result<State, String> {
    let dir = root.join(DATA_DIR);
    let state = if is_standby_dir(&dir).map_err(|err| err.to_string())? {
        let catalog = standby_catalog(&dir)?;
        let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
        sql::state(&mut session, true)?
    } else {
        let mut state = sql::state(&mut sql::open(&dir)?, true)?;
        state.insert(PROMOTED.to_owned(), "yes".to_owned());
        state
    };
    rustsql::integrity_check(&dir).map_err(|err| format!("rustsql check: {err}"))?;
    Ok(state)
}

fn promote_go_on(root: &Path, ledger: &Ledger, found: &State) -> Result<(), String> {
    let dir = root.join(DATA_DIR);
    let mut held = found.clone();
    if held.remove(PROMOTED).is_none() {
        // It can be opened as a replica, which recover has done, and be promoted again.
        promote_step(ledger, || offline(&dir))?;
    }
    sql::go_on(root, ledger, &held)
}
