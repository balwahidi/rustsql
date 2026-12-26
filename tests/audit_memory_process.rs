//! The memory of a server process with small limits, against what it may need for them
//! (docs/HANDOFF.md, "Memory").
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::thread;

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, TempDir};

const MIB: u64 = 1 << 20;
const QUERY: u64 = 8 * MIB;
const TOTAL: u64 = 16 * MIB;
const UNDO: u64 = 8 * MIB;
const TRANSACTION: u64 = 16 * MIB;
/// The program, the catalog and the buffers of the log.
const FIXED: u64 = 40 * MIB;
const PAGE_CACHE: u64 = 4096 * 8192;
const CONNECTIONS: u64 = 16;

struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start(dir: &TempDir) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustsql"))
            .args(["serve", "--port", "0", "--user", "app", "--database", "app"])
            .arg("--data-dir")
            .arg(&dir.0)
            .args(["--max-query-memory-bytes", &QUERY.to_string()])
            .args(["--max-total-query-memory-bytes", &TOTAL.to_string()])
            .args(["--max-undo-bytes", &UNDO.to_string()])
            .args(["--max-transaction-bytes", &TRANSACTION.to_string()])
            .env("RUSTSQL_PASSWORD", "secret")
            // What glibc keeps back depends on the number of its arenas, and so on the cores.
            .env("MALLOC_ARENA_MAX", "2")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let after = ready.split("\"port\":").nth(1).expect("the ready line");
        let port = after
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        Self { child, port }
    }

    fn client(&self) -> Client {
        Login::new("app", "secret")
            .db("app")
            .connect(self.port)
            .unwrap()
    }

    /// The most memory that the process has held.
    fn peak(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kib * 1024
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs `sql` in every client at once. Each gets its result or one of `errors`.
fn together(clients: &mut [Client], errors: &[u16], sql: impl Fn(usize) -> String + Sync) {
    thread::scope(|scope| {
        for (i, client) in clients.iter_mut().enumerate() {
            let sql = &sql;
            scope.spawn(move || {
                let sql = sql(i);
                let mut reply = client.query(&sql);
                if let Reply::Err(err) = &mut reply {
                    let start: String = sql.chars().take(80).collect();
                    assert!(errors.contains(&err.0), "{start}: {err:?}");
                }
            });
        }
    });
}

#[test]
fn the_process_stays_within_its_memory_limits() {
    let dir = TempDir::new("memory_process");
    let server = Server::start(&dir);
    let mut setup = server.client();
    // 40 MB, more than the page cache holds.
    setup.ok("CREATE TABLE n (i INT PRIMARY KEY)");
    setup.ok("INSERT INTO n WITH RECURSIVE r (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM r WHERE i < 200) SELECT i FROM r");
    setup.ok("CREATE TABLE t (i INT PRIMARY KEY, b VARCHAR(2000))");
    for part in 0..10 {
        let (from, to) = (part * 10 + 1, part * 10 + 10);
        setup.ok(&format!("INSERT INTO t SELECT (a.i - 1) * 200 + b.i, REPEAT('x', 2000) FROM n a, n b WHERE a.i BETWEEN {from} AND {to}"));
    }
    let mut clients: Vec<Client> = (1..CONNECTIONS).map(|_| server.client()).collect();

    // A statement of 8 MB of short literals, whose tree would take 2 GB.
    let mut long = "INSERT INTO n VALUES (1)".to_owned();
    long.push_str(&",(1)".repeat(2_000_000));
    let Reply::Err(err) = setup.query(&long) else {
        panic!("the statement ran");
    };
    assert_eq!(err.0, 1038, "{}", err.2);
    // Statements of 12 MB each.
    let packet = format!("SELECT LENGTH('{}')", "a".repeat(12 << 20));
    together(&mut clients[..8], &[1038], |_| packet.clone());
    together(&mut clients, &[1038], |_| {
        "SELECT i, b FROM t ORDER BY b, i DESC".to_owned()
    });
    together(&mut clients, &[1038, 1114], |_| {
        "CREATE TEMPORARY TABLE copy AS SELECT * FROM t WHERE i <= 2000".to_owned()
    });
    together(&mut clients, &[1038, 1114], |_| {
        "DROP TEMPORARY TABLE IF EXISTS copy".to_owned()
    });
    // Large transactions, each on its own rows.
    together(&mut clients, &[], |_| "BEGIN".to_owned());
    together(&mut clients, &[1038, 1197], |i| {
        let from = i * 1000 + 1;
        let to = from + 999;
        format!("UPDATE t SET b = REPEAT('y', 2000) WHERE i BETWEEN {from} AND {to}")
    });
    together(&mut clients, &[1038, 1197], |_| "COMMIT".to_owned());

    assert_eq!(setup.cell("SELECT COUNT(*) FROM t"), "20000");
    // Undo and the pages of running reads, the queries, and the changes of one transaction four
    // times: write buffers, pages and log of what waits, and the pages of the one that commits.
    let formula = FIXED + PAGE_CACHE + 2 * UNDO + TOTAL + 4 * TRANSACTION + CONNECTIONS * MIB;
    let peak = server.peak();
    println!("peak {} MiB, formula {} MiB", peak / MIB, formula / MIB);
    // Twice the formula: not flaky, and far below what any of these would take without its limit.
    assert!(peak < 2 * formula, "{} MiB", peak / MIB);
}
