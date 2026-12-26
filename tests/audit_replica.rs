//! Audit regressions for read replicas: a replica never silently differs from its primary, and
//! ordinary operations (writable start, attach, promote, offline backup, falling behind) cannot
//! break either side. Every server here is a real `rustsql serve` process that is killed, not shut
//! down, so each restart is also a crash restart.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, compute_caching_sha2_scramble, read_lenenc_int, read_packet,
    write_packet,
};
use rustsql::storage::wal::{WAL_FILE_NAME, WAL_HEADER_SIZE, WalHeader};

const BIN: &str = env!("CARGO_BIN_EXE_rustsql");
/// Far longer than anything here takes on a machine that works.
const HANG: Duration = Duration::from_secs(60);
const PW: &str = "pw";
const GRANT_SUPER: &str = "GRANT SUPER ON *.* TO 'root'@'127.0.0.1'";

// ============================================================================
// Temporary directories, wire client, server processes
// ============================================================================

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_replica_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 temp path")
}

type Rows = Vec<Vec<Option<String>>>;

struct Client(TcpStream);

impl Client {
    fn connect(port: u16) -> std::io::Result<Self> {
        let bad = |what: &str| std::io::Error::other(what.to_owned());
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        let (_, greeting) = read_packet(&mut stream, 1 << 24)
            .map_err(|e| bad(&format!("{e:?}")))?
            .ok_or_else(|| bad("eof before greeting"))?;
        let nul = greeting[1..].iter().position(|&b| b == 0).unwrap();
        let mut pos = 1 + nul + 1 + 4;
        let mut nonce = greeting[pos..pos + 8].to_vec();
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce.extend_from_slice(&greeting[pos..pos + 12]);
        let scramble = compute_caching_sha2_scramble(PW, &nonce[..20].try_into().unwrap());
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        let mut packet = Vec::new();
        packet.extend_from_slice(&caps.to_le_bytes());
        packet.extend_from_slice(&(1u32 << 24).to_le_bytes());
        packet.push(45);
        packet.extend_from_slice(&[0u8; 23]);
        packet.extend_from_slice(b"root\0");
        packet.push(scramble.len() as u8);
        packet.extend_from_slice(&scramble);
        packet.extend_from_slice(b"app\0");
        packet.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        packet.push(0);
        write_packet(&mut stream, 1, &packet).map_err(|e| bad(&format!("{e:?}")))?;
        loop {
            let (_, reply) = read_packet(&mut stream, 1 << 24)
                .map_err(|e| bad(&format!("{e:?}")))?
                .ok_or_else(|| bad("eof during authentication"))?;
            match reply.first() {
                Some(0x00) => return Ok(Self(stream)),
                Some(0x01) => continue,
                _ => return Err(bad("authentication failed")),
            }
        }
    }

    /// `Err((0, _))` means the connection itself failed (the server was killed).
    fn query(&mut self, sql: &str) -> Result<(Vec<String>, Rows), (u16, String)> {
        let lost = |what: String| (0u16, what);
        let mut request = vec![COM_QUERY];
        request.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &request).map_err(|e| lost(e.to_string()))?;
        let mut next = || -> Result<Vec<u8>, (u16, String)> {
            Ok(read_packet(&mut self.0, 1 << 24)
                .map_err(|e| lost(format!("{e:?}")))?
                .ok_or_else(|| lost("eof".to_owned()))?
                .1)
        };
        let error = |packet: &[u8]| {
            (
                u16::from_le_bytes([packet[1], packet[2]]),
                String::from_utf8_lossy(&packet[9..]).into_owned(),
            )
        };
        let first = next()?;
        match first[0] {
            0x00 => Ok((Vec::new(), Vec::new())),
            0xFF => Err(error(&first)),
            _ => {
                let mut pos = 0;
                let count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut columns = Vec::new();
                for _ in 0..count {
                    let packet = next()?;
                    let mut p = 0;
                    for field in 0..5 {
                        let len = read_lenenc_int(&packet, &mut p).unwrap() as usize;
                        if field == 4 {
                            columns.push(String::from_utf8_lossy(&packet[p..p + len]).into_owned());
                        }
                        p += len;
                    }
                }
                let mut rows = Vec::new();
                loop {
                    let packet = next()?;
                    if packet[0] == 0xFE && packet.len() < 9 {
                        return Ok((columns, rows));
                    }
                    if packet[0] == 0xFF {
                        return Err(error(&packet));
                    }
                    let mut p = 0;
                    let mut row = Vec::new();
                    for _ in 0..count {
                        if packet[p] == 0xFB {
                            row.push(None);
                            p += 1;
                        } else {
                            let len = read_lenenc_int(&packet, &mut p).unwrap() as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&packet[p..p + len]).into_owned(),
                            ));
                            p += len;
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }
}

struct Node {
    child: Child,
    port: u16,
    stderr: PathBuf,
    _stdout: ChildStdout,
}

impl Node {
    /// Starts `rustsql serve` on an ephemeral SQL port. `Err` carries the process's stderr when it
    /// exits without reporting ready.
    fn try_spawn(dir: &Path, extra: &[String]) -> Result<Self, String> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let stderr = dir.with_file_name(format!("server-{seq}.err"));
        let mut child = Command::new(BIN)
            .args([
                "serve",
                "--port",
                "0",
                "--user",
                "root",
                "--database",
                "app",
            ])
            .args(["--data-dir", path_str(dir)])
            .args(extra)
            .env("RUSTSQL_PASSWORD", PW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .expect("spawn rustsql serve");
        let stdout = child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = sender.send((line, reader.into_inner()));
        });
        let Ok((line, stdout)) = receiver.recv_timeout(Duration::from_secs(120)) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("server never reported ready".to_owned());
        };
        let port = line
            .split_once("\"port\":")
            .and_then(|(_, rest)| rest.split([',', '}']).next())
            .and_then(|port| port.parse().ok());
        match port {
            Some(port) => Ok(Self {
                child,
                port,
                stderr,
                _stdout: stdout,
            }),
            None => {
                let _ = child.wait();
                Err(fs::read_to_string(&stderr).unwrap_or_default())
            }
        }
    }

    fn client(&self) -> Client {
        Client::connect(self.port).expect("connect to server")
    }

    fn run(&self, sql: &str) -> Rows {
        match self.client().query(sql) {
            Ok((_, rows)) => rows,
            Err((errno, message)) => panic!("'{sql}' failed ({errno}): {message}"),
        }
    }

    fn replica_status(&self) -> BTreeMap<String, Option<String>> {
        let (columns, mut rows) = self
            .client()
            .query("SHOW REPLICA STATUS")
            .expect("SHOW REPLICA STATUS");
        columns.into_iter().zip(rows.remove(0)).collect()
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap_or_default()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A replication port that survives restarts: below the ephemeral range, where no outgoing
/// connection (the reconnecting replica's included) can take it while the primary is down.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + (std::process::id() % 500) as u16 * 20;
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

struct Cluster {
    root: TempDir,
    primary_dir: PathBuf,
    replica_dir: PathBuf,
    replication_port: u16,
    primary_extra: Vec<String>,
    primary: Option<Node>,
    replica: Option<Node>,
    markers: u64,
}

impl Cluster {
    /// A primary with one table, seeded into a replica through the documented hot backup.
    fn new(tag: &str, primary_extra: &[&str]) -> Self {
        let root = TempDir::new(tag);
        let replication_port = free_port();
        let mut cluster = Self {
            primary_dir: root.join("primary"),
            replica_dir: root.join("replica"),
            replication_port,
            primary_extra: primary_extra.iter().map(|s| (*s).to_owned()).collect(),
            primary: None,
            replica: None,
            markers: 0,
            root,
        };
        cluster.start_primary();
        let primary = cluster.primary();
        primary.run(GRANT_SUPER);
        primary.run("CREATE TABLE t (id BIGINT PRIMARY KEY, v VARCHAR(4000))");
        primary.run("CREATE TABLE sync_marker (id BIGINT PRIMARY KEY)");
        primary.run("INSERT INTO t VALUES (1, 'seed')");
        primary.run("BACKUP DATABASE TO 'seed'");
        rustsql_ok(&[
            "replica-init",
            "--backup-dir",
            path_str(&cluster.root.join("backups").join("seed")),
            "--target-dir",
            path_str(&cluster.replica_dir),
        ]);
        cluster
    }

    fn primary_args(&self) -> Vec<String> {
        let backups = self.root.join("backups");
        let mut args = vec![
            "--replication-port".to_owned(),
            self.replication_port.to_string(),
            "--backup-dir".to_owned(),
            path_str(&backups).to_owned(),
        ];
        args.extend(self.primary_extra.iter().cloned());
        args
    }

    fn replica_args(&self) -> Vec<String> {
        vec![
            "--replica-of".to_owned(),
            format!("127.0.0.1:{}", self.replication_port),
        ]
    }

    fn start_primary(&mut self) {
        let args = self.primary_args();
        self.primary = Some(Node::try_spawn(&self.primary_dir, &args).expect("start primary"));
    }

    fn start_replica(&mut self) {
        let args = self.replica_args();
        self.replica = Some(Node::try_spawn(&self.replica_dir, &args).expect("start replica"));
    }

    fn primary(&self) -> &Node {
        self.primary.as_ref().expect("primary running")
    }

    fn replica(&self) -> &Node {
        self.replica.as_ref().expect("replica running")
    }

    fn kill_primary(&mut self) {
        self.primary = None;
    }

    fn kill_replica(&mut self) {
        self.replica = None;
    }

    /// Writes a marker on the primary and waits for the replica to show it. Replication is
    /// serial, so everything committed before the marker has then been applied. How long that
    /// takes depends on the machine, so only a replica that stands still fails.
    fn wait_for_sync(&mut self) {
        self.markers += 1;
        let marker = self.markers;
        self.primary()
            .run(&format!("INSERT INTO sync_marker VALUES ({marker})"));
        let sql = format!("SELECT COUNT(*) FROM sync_marker WHERE id = {marker}");
        let started = Instant::now();
        let mut client = self.replica().client();
        let (mut applied, mut advanced) = (None, started);
        loop {
            if let Ok((_, rows)) = client.query(&sql)
                && rows[0][0].as_deref() == Some("1")
            {
                return;
            }
            let status = self.replica().replica_status();
            if applied != status["Applied_LSN"] {
                (applied, advanced) = (status["Applied_LSN"].clone(), Instant::now());
            }
            assert!(
                advanced.elapsed() < HANG && status["Replica_Running"].as_deref() != Some("OFF"),
                "replica did not catch up after {:?}: {status:?}\nreplica log:\n{}",
                started.elapsed(),
                self.replica().log()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits for the replica to stop with an error and returns its status.
    fn wait_for_replica_error(&self) -> BTreeMap<String, Option<String>> {
        let started = Instant::now();
        loop {
            let status = self.replica().replica_status();
            if status["Replica_Running"].as_deref() == Some("OFF") && status["Last_Error"].is_some()
            {
                return status;
            }
            assert!(
                started.elapsed() < HANG,
                "replica kept running instead of refusing: {status:?}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Kills both servers and requires identical logical dumps of the two directories.
    fn assert_identical_dumps(&mut self) {
        self.kill_replica();
        self.kill_primary();
        let primary = dump(&self.primary_dir);
        let replica = dump(&self.replica_dir);
        if primary != replica {
            let first = primary
                .lines()
                .zip(replica.lines())
                .find(|(a, b)| a != b)
                .map(|(a, b)| format!("primary: {a:.200}\nreplica: {b:.200}"));
            panic!(
                "replica differs from primary ({} vs {} lines)\n{}",
                primary.lines().count(),
                replica.lines().count(),
                first.unwrap_or_default()
            );
        }
    }

    /// Commits more than one automatic checkpoint's worth (64 MiB) of WAL on the primary.
    fn write_past_a_checkpoint(&self) {
        let before = wal_generation(&self.primary_dir);
        let mut client = self.primary().client();
        let mut run = |sql: &str| {
            client.query(sql).expect("bulk write");
        };
        run("CREATE TABLE bulk (id BIGINT PRIMARY KEY, v VARCHAR(4000))");
        run(&format!(
            "INSERT INTO bulk VALUES (0, '{}')",
            "x".repeat(3500)
        ));
        let mut rows = 1u64;
        while wal_generation(&self.primary_dir) == before {
            // Copy up to 512 rows per statement; new pages are logged as full images.
            run(&format!(
                "INSERT INTO bulk SELECT id + {rows}, v FROM bulk WHERE id < 512"
            ));
            rows += rows.min(512);
            assert!(rows < 100_000, "primary never checkpointed");
        }
    }
}

fn rustsql(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().expect("run rustsql")
}

fn rustsql_ok(args: &[&str]) -> String {
    let output = rustsql(args);
    assert!(
        output.status.success(),
        "rustsql {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn dump(dir: &Path) -> String {
    rustsql_ok(&["dump", "--data-dir", path_str(dir)])
}

fn wal_generation(dir: &Path) -> u64 {
    let mut header = [0u8; WAL_HEADER_SIZE];
    let mut file = fs::File::open(dir.join(WAL_FILE_NAME)).expect("open WAL");
    // The header is rewritten while the generation is recycled; treat a short read as unchanged.
    if std::io::Read::read_exact(&mut file, &mut header).is_err() {
        return 0;
    }
    WalHeader::decode_and_verify(&header).map_or(0, |h| h.wal_generation)
}

/// Every file below `dir`, by relative name.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(base, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(base).unwrap().to_path_buf(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(dir, dir, &mut out);
    out
}

fn assert_data_files_unchanged(before: &BTreeMap<PathBuf, Vec<u8>>, dir: &Path) {
    let after = snapshot(dir);
    for name in ["rustsql.db", "rustsql.wal", "rustsql.auth"] {
        let name = PathBuf::from(name);
        assert!(
            before.get(&name) == after.get(&name),
            "{} changed in {}",
            name.display(),
            dir.display()
        );
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for (name, bytes) in snapshot(from) {
        let path = to.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

// ============================================================================
// A standby directory never becomes writable by accident
// ============================================================================

#[test]
fn standby_directory_refuses_a_writable_start() {
    let mut cluster = Cluster::new("writable", &[]);

    // Freshly seeded, never attached.
    let assert_refused = |dir: &Path| {
        let before = snapshot(dir);
        let error = match Node::try_spawn(dir, &[]) {
            Ok(node) => {
                node.run("INSERT INTO t VALUES (500, 'local')");
                panic!("a standby directory started writable and took a write");
            }
            Err(error) => error,
        };
        assert!(
            error.contains("--replica-of") && error.contains("replica-promote"),
            "unhelpful refusal: {error}"
        );
        let mut pipe = Command::new(BIN)
            .args(["--data-dir", path_str(dir)])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = pipe
            .stdin
            .take()
            .unwrap()
            .write_all(b"INSERT INTO t VALUES (501, 'local');\n");
        assert!(!pipe.wait_with_output().unwrap().status.success());
        assert_data_files_unchanged(&before, dir);
    };
    assert_refused(&cluster.replica_dir);

    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.kill_replica();
    assert_refused(&cluster.replica_dir);

    cluster.start_replica();
    cluster.primary().run("INSERT INTO t VALUES (2, 'after')");
    cluster.wait_for_sync();
    cluster.assert_identical_dumps();
}

/// The primary is rolled back to an older copy of its own directory (same timeline) and writes a
/// different history. The replica must refuse to continue from it.
fn refuses_rewritten_history(tag: &str, rows_before: u64, rows_after: u64) {
    let mut cluster = Cluster::new(tag, &[]);
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.kill_replica();
    cluster.kill_primary();
    let older = cluster.root.join("older-primary");
    copy_dir(&cluster.primary_dir, &older);

    cluster.start_primary();
    cluster.start_replica();
    for id in 0..rows_before {
        cluster
            .primary()
            .run(&format!("INSERT INTO t VALUES ({}, 'first')", 100 + id));
    }
    cluster.wait_for_sync();
    cluster.kill_replica();
    cluster.kill_primary();

    fs::remove_dir_all(&cluster.primary_dir).unwrap();
    copy_dir(&older, &cluster.primary_dir);
    cluster.start_primary();
    // The same number of single-row commits gives the same LSNs with different contents.
    for id in 0..rows_after {
        cluster
            .primary()
            .run(&format!("INSERT INTO t VALUES ({}, 'other')", 200 + id));
    }
    cluster.start_replica();
    let status = cluster.wait_for_replica_error();
    let error = status["Last_Error"].clone().unwrap();
    assert!(error.contains("diverged"), "unclear error: {error}");
    assert_ne!(status["Lag_LSN"].as_deref(), Some("0"), "{status:?}");
    let rows = cluster
        .replica()
        .run("SELECT COUNT(*) FROM t WHERE v = 'other'");
    assert_eq!(
        rows[0][0].as_deref(),
        Some("0"),
        "foreign rows were applied"
    );
}

#[test]
fn replica_refuses_a_primary_with_a_longer_different_history() {
    refuses_rewritten_history("diverged_longer", 5, 40);
}

#[test]
fn replica_refuses_a_primary_behind_its_own_position() {
    refuses_rewritten_history("diverged_shorter", 40, 5);
}

#[test]
fn online_promotion_leaves_an_ordinary_writable_directory() {
    let mut cluster = Cluster::new("promote_online", &[]);
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.replica().run("PROMOTE REPLICA");
    cluster.kill_replica();

    let promoted = Node::try_spawn(&cluster.replica_dir, &[]).expect("promoted starts writable");
    promoted.run("INSERT INTO t VALUES (2, 'on the new primary')");
    drop(promoted);
    let again = rustsql(&[
        "replica-promote",
        "--data-dir",
        path_str(&cluster.replica_dir),
    ]);
    assert!(!again.status.success(), "promoted a directory twice");
}

/// A replica directory set up by an earlier version has no marker. With its primary gone it can
/// still be promoted: serve it with `--replica-of` and promote online.
#[test]
fn unmarked_replica_of_a_dead_primary_can_still_be_promoted() {
    let mut cluster = Cluster::new("unmarked", &[]);
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.kill_replica();
    cluster.kill_primary();
    fs::remove_file(cluster.replica_dir.join("rustsql.standby")).unwrap();

    let refused = rustsql(&[
        "replica-promote",
        "--data-dir",
        path_str(&cluster.replica_dir),
    ]);
    assert!(!refused.status.success());
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(message.contains("PROMOTE REPLICA"), "{message}");

    cluster.start_replica();
    cluster.replica().run("PROMOTE REPLICA");
    cluster
        .replica()
        .run("INSERT INTO t VALUES (2, 'on the new primary')");
}

// ============================================================================
// replica-promote and offline backup cannot break anything
// ============================================================================

#[test]
fn replica_promote_refuses_a_primary_and_changes_nothing() {
    let root = TempDir::new("promote_primary");
    let dir = root.join("primary");
    let archive = root.join("archive");
    let extra = vec![
        "--wal-archive-dir".to_owned(),
        path_str(&archive).to_owned(),
    ];
    let primary = Node::try_spawn(&dir, &extra).expect("start primary");
    primary.run("CREATE TABLE t (id INT PRIMARY KEY)");
    primary.run("INSERT INTO t VALUES (1), (2)");
    drop(primary);

    let before = snapshot(&dir);
    let archived = snapshot(&archive);
    let output = rustsql(&["replica-promote", "--data-dir", path_str(&dir)]);
    assert!(!output.status.success(), "replica-promote ran on a primary");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("not a replica"), "unclear error: {error}");
    assert!(snapshot(&dir) == before, "primary directory changed");
    assert!(snapshot(&archive) == archived, "WAL archive changed");

    let primary = Node::try_spawn(&dir, &extra).expect("primary still starts");
    primary.run("INSERT INTO t VALUES (3)");
    assert_eq!(
        primary.run("SELECT COUNT(*) FROM t")[0][0].as_deref(),
        Some("3")
    );
    drop(primary);
    rustsql_ok(&["archive-verify", "--wal-archive", path_str(&archive)]);

    let missing = root.join("nothing-here");
    let output = rustsql(&["replica-promote", "--data-dir", path_str(&missing)]);
    assert!(!output.status.success());
    assert!(!missing.exists(), "replica-promote created a directory");
}

#[test]
fn offline_backup_leaves_a_standby_and_its_primary_usable() {
    let mut cluster = Cluster::new("offline_backup", &[]);
    cluster.start_replica();
    for id in 0..20 {
        cluster
            .primary()
            .run(&format!("INSERT INTO t VALUES ({}, 'x')", 10 + id));
    }
    cluster.wait_for_sync();

    for (node, name, next_id) in [
        ("replica", "of-replica", 1000),
        ("primary", "of-primary", 2000),
    ] {
        let dir = if node == "replica" {
            cluster.kill_replica();
            cluster.replica_dir.clone()
        } else {
            cluster.kill_primary();
            cluster.primary_dir.clone()
        };
        let expected = dump(&dir);
        let before = snapshot(&dir);
        let backup = cluster.root.join(name);
        rustsql_ok(&[
            "backup",
            "--data-dir",
            path_str(&dir),
            "--output",
            path_str(&backup),
        ]);
        assert_data_files_unchanged(&before, &dir);
        rustsql_ok(&["verify", "--backup-dir", path_str(&backup)]);
        let restored = cluster.root.join(&format!("restored-{name}"));
        rustsql_ok(&[
            "restore",
            "--backup-dir",
            path_str(&backup),
            "--target-dir",
            path_str(&restored),
        ]);
        assert_eq!(dump(&restored), expected, "backup of the {node}");

        if node == "replica" {
            cluster.start_replica();
        } else {
            cluster.start_primary();
        }
        cluster
            .primary()
            .run(&format!("INSERT INTO t VALUES ({next_id}, 'y')"));
        cluster.wait_for_sync();
    }
    cluster.assert_identical_dumps();
}

/// The primary is killed, so the backup has to replay its WAL into the copy.
#[test]
fn replica_seeded_from_an_offline_backup_of_a_killed_primary_follows_it() {
    let mut cluster = Cluster::new("offline_seed", &[]);
    cluster
        .primary()
        .run("INSERT INTO t VALUES (2, 'in the wal')");
    cluster.kill_primary();
    let backup = cluster.root.join("offline");
    rustsql_ok(&[
        "backup",
        "--data-dir",
        path_str(&cluster.primary_dir),
        "--output",
        path_str(&backup),
    ]);
    cluster.replica_dir = cluster.root.join("offline-replica");
    rustsql_ok(&[
        "replica-init",
        "--backup-dir",
        path_str(&backup),
        "--target-dir",
        path_str(&cluster.replica_dir),
    ]);
    cluster.start_primary();
    cluster.start_replica();
    cluster
        .primary()
        .run("INSERT INTO t VALUES (3, 'after the seed')");
    cluster.wait_for_sync();
    cluster.assert_identical_dumps();
}

// ============================================================================
// Falling behind
// ============================================================================

#[test]
fn replica_that_missed_a_checkpoint_catches_up_after_a_primary_restart() {
    let mut cluster = Cluster::new("behind", &[]);
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.kill_replica();

    cluster.write_past_a_checkpoint();
    cluster
        .primary()
        .run("UPDATE t SET v = 'last' WHERE id = 1");
    cluster.kill_primary();
    cluster.start_primary();
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.assert_identical_dumps();
}

#[test]
fn exceeded_wal_retention_is_reported_not_shown_as_zero_lag() {
    let mut cluster = Cluster::new("retention_limit", &["--wal-keep-bytes", "0"]);
    cluster.start_replica();
    cluster.wait_for_sync();
    cluster.kill_replica();

    cluster.write_past_a_checkpoint();
    cluster.start_replica();
    let status = cluster.wait_for_replica_error();
    let error = status["Last_Error"].clone().unwrap();
    assert!(
        error.contains("reseed") && error.contains("--wal-keep-bytes"),
        "unclear error: {error}"
    );
    assert_ne!(status["Lag_LSN"].as_deref(), Some("0"), "{status:?}");
    assert!(
        cluster.replica().log().contains("reseed"),
        "replica log is silent"
    );
    assert!(
        cluster.primary().log().contains("reseed"),
        "primary log is silent"
    );
}

// ============================================================================
// Documented procedure
// ============================================================================

#[test]
fn documented_hot_backup_procedure_works_for_the_startup_account() {
    let recovery = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/RECOVERY.md"))
        .expect("read RECOVERY.md")
        .replace("\r\n", "\n");
    let section = recovery
        .split_once("### Online Hot Backups")
        .expect("section")
        .1;
    let sql = section
        .split_once("```sql\n")
        .expect("SQL block")
        .1
        .split_once("```")
        .expect("end of SQL block")
        .0;
    let sql: String = sql
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");

    let root = TempDir::new("documented");
    let dir = root.join("data");
    let backups = root.join("backups");
    let node = Node::try_spawn(
        &dir,
        &["--backup-dir".to_owned(), path_str(&backups).to_owned()],
    )
    .expect("start server");
    for statement in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        node.run(statement);
    }
    assert_eq!(fs::read_dir(&backups).unwrap().count(), 1);
}

// ============================================================================
// Concurrent writes with random restarts
// ============================================================================

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

/// One committed-or-rolled-back unit of work. Errors are expected while servers restart.
fn write_once(client: &mut Client, writer: u64, step: u64) -> Result<(), (u16, String)> {
    let id = writer * 10_000_000 + step;
    match writer {
        // DDL and schema-dependent rows.
        0 => {
            client.query(&format!(
                "CREATE TABLE d{step} (id INT PRIMARY KEY AUTO_INCREMENT, a VARCHAR(40))"
            ))?;
            client.query(&format!("INSERT INTO d{step} (a) VALUES ('one'), ('two')"))?;
            client.query(&format!(
                "ALTER TABLE d{step} ADD COLUMN b INT DEFAULT {step}"
            ))?;
            client.query(&format!("CREATE INDEX ix_a ON d{step} (a)"))?;
            if step > 3 {
                client.query(&format!("DROP TABLE IF EXISTS d{}", step - 3))?;
            }
        }
        // Large rows, so pages are allocated and freed.
        1 => {
            let rows: Vec<String> = (0..8)
                .map(|n| format!("({}, REPEAT('b', {}))", id * 10 + n, 200 + step % 3000))
                .collect();
            client.query(&format!("INSERT INTO t VALUES {}", rows.join(",")))?;
            if step > 4 {
                let low = (writer * 10_000_000 + step - 4) * 10;
                client.query(&format!(
                    "DELETE FROM t WHERE id BETWEEN {low} AND {}",
                    low + 9
                ))?;
            }
        }
        _ => {
            client.query("BEGIN")?;
            client.query(&format!("INSERT INTO t VALUES ({id}, 'w{writer}')"))?;
            client.query(&format!(
                "UPDATE t SET v = 'u{step}' WHERE id = {}",
                writer * 10_000_000 + step / 2
            ))?;
            if step.is_multiple_of(5) {
                client.query(&format!(
                    "DELETE FROM t WHERE id = {}",
                    writer * 10_000_000 + step / 3
                ))?;
            }
            client.query(if step.is_multiple_of(11) {
                "ROLLBACK"
            } else {
                "COMMIT"
            })?;
        }
    }
    Ok(())
}

#[test]
fn replica_matches_primary_under_concurrent_writes_and_random_restarts() {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        | 1;
    println!("random seed: {seed}");
    let mut random = Random(seed);
    let mut cluster = Cluster::new("chaos", &[]);
    cluster.start_replica();
    cluster.wait_for_sync();

    let port = Arc::new(AtomicU16::new(cluster.primary().port));
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..8)
        .map(|writer| {
            let (port, stop, done) = (port.clone(), stop.clone(), done.clone());
            thread::spawn(move || {
                let mut step = 0;
                while !stop.load(Ordering::Relaxed) {
                    let Ok(mut client) = Client::connect(port.load(Ordering::Relaxed)) else {
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    while !stop.load(Ordering::Relaxed) {
                        step += 1;
                        match write_once(&mut client, writer, step) {
                            Ok(()) => {
                                done.fetch_add(1, Ordering::Relaxed);
                            }
                            Err((0, _)) => break,
                            Err(_) => {
                                let _ = client.query("ROLLBACK");
                            }
                        }
                    }
                }
            })
        })
        .collect();

    let started = Instant::now();
    let mut restarts = 0;
    // At least 20 s of restarts, and longer where a busy machine gets little done in them.
    while started.elapsed() < Duration::from_secs(20)
        || (done.load(Ordering::Relaxed) <= 100 && started.elapsed() < 10 * HANG)
    {
        thread::sleep(Duration::from_millis(500 + random.below(2_500)));
        let which = random.below(3);
        if which != 1 {
            cluster.kill_replica();
        }
        if which != 0 {
            cluster.kill_primary();
        }
        thread::sleep(Duration::from_millis(random.below(1_500)));
        if which != 0 {
            cluster.start_primary();
            port.store(cluster.primary().port, Ordering::Relaxed);
        }
        if which != 1 {
            cluster.start_replica();
        }
        restarts += 1;
    }
    thread::sleep(Duration::from_secs(2));
    stop.store(true, Ordering::Relaxed);
    for writer in writers {
        writer.join().unwrap();
    }
    let committed = done.load(Ordering::Relaxed);
    println!("{committed} units of work, {restarts} restarts");
    assert!(committed > 100, "writers made no progress");

    cluster.wait_for_sync();
    cluster.assert_identical_dumps();
}
