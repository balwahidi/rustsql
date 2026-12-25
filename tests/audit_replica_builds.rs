//! A replica of another build than its primary says so, keeps the data that it has, and follows
//! the primary once both fit.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::{LoopbackServer, ServerConfig, seed_replica_from_backup};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, TempDir};

/// Where the first message of a primary has its formats: after its magic word, the version of the
/// protocol, a nonce, the timeline, and a generation and a position of the log.
const PROTOCOL: usize = 8;
const CATALOG_SECTIONS: usize = 8 + 2 + 20 + 16 + 8 + 8 + 4;
const INDEX_KEY_REVISION: usize = CATALOG_SECTIONS + 2;

const FITS: u8 = 0;
const NEWER_PROTOCOL: u8 = 1;
const NEWER_CATALOG: u8 = 2;
const OTHER_INDEX_KEYS: u8 = 3;

/// Listens before the primary, and makes it look like another build. Returns the port.
fn play_other_builds(primary: u16, build: Arc<AtomicU8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for replica in listener.incoming() {
            let mut replica = replica.unwrap();
            let mut primary = TcpStream::connect(("127.0.0.1", primary)).unwrap();
            let mut header = [0; 5];
            primary.read_exact(&mut header).unwrap();
            let length = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
            let mut hello = vec![0; length as usize];
            primary.read_exact(&mut hello).unwrap();
            match build.load(Ordering::SeqCst) {
                NEWER_PROTOCOL => hello[PROTOCOL] += 1,
                NEWER_CATALOG => hello[CATALOG_SECTIONS + 1] |= 0x40,
                OTHER_INDEX_KEYS => hello[INDEX_KEY_REVISION] += 1,
                _ => {}
            }
            replica.write_all(&header).unwrap();
            replica.write_all(&hello).unwrap();
            for (mut from, mut to) in [
                (replica.try_clone().unwrap(), primary.try_clone().unwrap()),
                (primary, replica),
            ] {
                thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    port
}

/// Whether the replica is connected, whether it still tries, and its last error.
fn status(client: &mut Client) -> (bool, bool, String) {
    let Reply::Rows { columns, rows } = client.ok("SHOW REPLICA STATUS") else {
        panic!("no rows");
    };
    let get = |name: &str| {
        let position = (columns.iter()).position(|c| c.name.eq_ignore_ascii_case(name));
        let position = position.unwrap_or_else(|| panic!("no {name} in {columns:?}"));
        rows[0][position].clone().unwrap_or_default()
    };
    (
        get("Connected") == "YES",
        get("Replica_Running") == "ON",
        get("Last_Error"),
    )
}

fn wait_for(client: &mut Client, what: &str, is_there: impl Fn(&(bool, bool, String)) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = status(client);
        if is_there(&status) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}: {status:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_replica_has_its_own_accounts() {
    let dir = TempDir::new("replica_accounts");
    let [primary_dir, seed, replica_dir] =
        ["primary", "seed", "replica"].map(|n| dir.path().join(n));
    let config = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&primary_dir)
        .with_replication_port(0);
    let primary = LoopbackServer::bind(config).unwrap();
    let mut admin = Login::new("root", "pw")
        .db("app")
        .connect(primary.port())
        .unwrap();
    admin.ok("CREATE TABLE t (id INT PRIMARY KEY)");
    admin.ok("CREATE USER 'reader'@'%' IDENTIFIED BY 'of the primary'");
    admin.ok("GRANT SELECT ON app.* TO 'reader'@'%'");
    primary.hot_backup(&seed).unwrap();
    seed_replica_from_backup(&seed, &replica_dir).unwrap();
    let port = primary.replication_port().unwrap();
    let config = ServerConfig::new(0, "keeper", "own", "app")
        .with_data_dir(&replica_dir)
        .with_replica_of(format!("127.0.0.1:{port}"), "root", "pw");
    let replica = LoopbackServer::bind(config).unwrap();
    for (user, password) in [("root", "pw"), ("reader", "of the primary")] {
        assert!(
            Login::new(user, password).connect(replica.port()).is_err(),
            "{user}"
        );
    }
    let mut keeper = Login::new("keeper", "own")
        .db("app")
        .connect(replica.port())
        .unwrap();
    wait_for(&mut keeper, "the primary", |(connected, ..)| *connected);
    keeper.ok("CREATE USER 'reader'@'%' IDENTIFIED BY 'of the replica'");
    keeper.ok("GRANT SELECT ON app.* TO 'reader'@'%'");
    let login = Login::new("reader", "of the replica").db("app");
    assert_eq!(
        login
            .connect(replica.port())
            .unwrap()
            .cell("SELECT COUNT(*) FROM t"),
        "0"
    );
}

#[test]
fn a_replica_of_another_build_says_which_side_to_upgrade_and_goes_on_later() {
    let dir = TempDir::new("replica_builds");
    let [primary_dir, seed, replica_dir] =
        ["primary", "seed", "replica"].map(|n| dir.path().join(n));
    let config = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&primary_dir)
        .with_replication_port(0);
    let primary = LoopbackServer::bind(config).unwrap();
    let mut writer = Login::new("root", "pw")
        .db("app")
        .connect(primary.port())
        .unwrap();
    writer.ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(9), KEY k ((UPPER(v))))");
    writer.ok("INSERT INTO t VALUES (1, 'a')");
    primary.hot_backup(&seed).unwrap();
    seed_replica_from_backup(&seed, &replica_dir).unwrap();
    writer.ok("INSERT INTO t VALUES (2, 'b')");

    let build = Arc::new(AtomicU8::new(NEWER_PROTOCOL));
    let port = play_other_builds(primary.replication_port().unwrap(), build.clone());
    let config = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&replica_dir)
        .with_replica_of(format!("127.0.0.1:{port}"), "root", "pw");
    let replica = LoopbackServer::bind(config).unwrap();
    let mut reader = Login::new("root", "pw")
        .db("app")
        .connect(replica.port())
        .unwrap();
    for (other, parts) in [
        (
            NEWER_PROTOCOL,
            ["different builds of RustSQL", "upgrade the replica"],
        ),
        (
            NEWER_CATALOG,
            [
                "table definitions that this replica does not know",
                "upgrade the replica",
            ],
        ),
        (
            OTHER_INDEX_KEYS,
            ["indexes on expressions", "upgrade the replica"],
        ),
    ] {
        build.store(other, Ordering::SeqCst);
        wait_for(&mut reader, parts[0], |(connected, running, error)| {
            !connected && *running && parts.iter().all(|part| error.contains(part))
        });
        assert_eq!(reader.cell("SELECT GROUP_CONCAT(id) FROM t"), "1");
    }
    build.store(FITS, Ordering::SeqCst);
    wait_for(&mut reader, "the upgrade", |(connected, _, error)| {
        *connected && error.is_empty()
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while reader.cell("SELECT COUNT(*) FROM t WHERE UPPER(v) = 'B'") != "1" {
        assert!(Instant::now() < deadline, "the row does not arrive");
        thread::sleep(Duration::from_millis(20));
    }
}
