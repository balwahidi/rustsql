//! What queries may hold in memory: the limit of one query, that of the server, and results that
//! wait on disk.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rustsql::memory::MemoryLimits;
use rustsql::protocol::{CLIENT_DEPRECATE_EOF, COM_QUERY};
use rustsql::runtime_config::RuntimeConfig;
use rustsql::storage::format::StorageError;
use rustsql::storage::pager::FilePageStore;
use rustsql::storage::wal::{FileWalStore, WAL_HEADER_SIZE, WalStore};
use rustsql::{
    Catalog, LoopbackServer, PersistentStore, PersistentStoreConfig, ServerConfig, Session,
    SessionConfig, SharedCatalog,
};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, TempDir};

const MIB: u64 = 1 << 20;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_RESET: u8 = 0x1A;

fn config() -> ServerConfig {
    ServerConfig::new(0, "root", "root", "app").with_memory_limits(MemoryLimits {
        query: 8 * MIB,
        total: 20 * MIB,
    })
}

fn root(server: &LoopbackServer) -> Client {
    Login::new("root", "root")
        .db("app")
        .connect(server.port())
        .unwrap()
}

/// `n` with the numbers from 1 to 64, and `big` with 20 rows of 500 KB.
fn fill(client: &mut Client) {
    client.ok("CREATE TABLE n (i INT PRIMARY KEY)");
    client.ok("INSERT INTO n WITH RECURSIVE r (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM r WHERE i < 64) SELECT i FROM r");
    client.ok("CREATE TABLE big (i INT PRIMARY KEY, b LONGTEXT)");
    client.ok("INSERT INTO big SELECT i, REPEAT('x', 500000) FROM n WHERE i <= 14");
    client.ok("INSERT INTO big SELECT i, REPEAT('x', 500000) FROM n WHERE i BETWEEN 15 AND 20");
}

const TOO_MUCH: &str =
    "Out of sort memory; the query needs more than its memory limit of 8388608 bytes";

#[test]
fn no_query_holds_more_than_its_limit() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut client = root(&server);
    fill(&mut client);
    client.ok("SET group_concat_max_len = 100000000");
    let mb = "REPEAT('a', 1000000)";
    let ten = |f: &str| format!("{f}({})", [mb; 10].join(", "));
    let queries = [
        format!("SELECT {}", [mb; 10].join(", ")),
        format!("SELECT LENGTH({})", ten("CONCAT")),
        format!("SELECT {} = 'x'", ten("GREATEST")),
        format!("SELECT LENGTH({})", ten("CONCAT_WS")),
        format!("SELECT JSON_LENGTH({})", ten("JSON_ARRAY")),
        format!("SELECT {mb} FROM n ORDER BY i DESC"),
        format!("SELECT i, {mb} x FROM n ORDER BY x"),
        format!("SELECT DISTINCT CONCAT(i, {mb}) FROM n"),
        format!("SELECT MAX(x) FROM (SELECT CONCAT(i, {mb}) x FROM n) q"),
        format!("WITH q AS (SELECT CONCAT(i, {mb}) x FROM n) SELECT COUNT(*) FROM q a, q b"),
        format!("SELECT JSON_LENGTH(JSON_ARRAYAGG({mb})) FROM n"),
        format!("SELECT JSON_LENGTH(JSON_OBJECTAGG(i, {mb})) FROM n"),
        format!("SELECT GROUP_CONCAT({mb} ORDER BY i DESC) FROM n"),
        format!("SELECT GROUP_CONCAT(DISTINCT i, {mb}) FROM n"),
        format!("SELECT MAX(CONCAT(i, {mb})) FROM n GROUP BY i"),
        format!("SELECT ANY_VALUE({mb}) FROM n GROUP BY i"),
        format!("SELECT COUNT(DISTINCT CONCAT(i, {mb})) FROM n"),
        format!("SELECT SUM(LENGTH(l)) FROM (SELECT LAG({mb}) OVER (ORDER BY i) l FROM n) q"),
        "SELECT a.b, b.b FROM big a JOIN big b ORDER BY a.b, b.b, a.i".to_owned(),
        "SELECT i, b FROM big UNION SELECT i + 100, b FROM big".to_owned(),
        "SELECT i, b FROM big INTERSECT SELECT i, b FROM big".to_owned(),
        "SELECT (SELECT GROUP_CONCAT(b ORDER BY i DESC) FROM big) = 'x'".to_owned(),
        "SELECT @n := i, b FROM big ORDER BY i DESC".to_owned(),
        "SELECT b FROM big FOR UPDATE".to_owned(),
        format!("INSERT INTO big SELECT i + 100, {mb} FROM n"),
        format!(
            "SET {}",
            (0..10)
                .map(|i| format!("@v{i} = {mb}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!(
            "SELECT {}",
            (0..10)
                .map(|i| format!("@w{i} := {mb}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];
    for sql in &queries {
        client.denied(sql, 1038, TOO_MUCH);
        if sql.contains(":=") {
            // The variables that were set before the error stay.
            for i in 0..10 {
                client.ok(&format!("SET @w{i} = NULL"));
            }
        }
        // Nothing of the failed query is still counted.
        let rest = "SELECT LENGTH(CONCAT(REPEAT('a', 3000000), 'b'))";
        assert_eq!(client.cell(rest), "3000001", "after {sql}");
    }
    assert_eq!(client.cell("SELECT COUNT(*) FROM big"), "20");
}

/// A prepared statement counts like any other one, and so does a table that is read in a
/// transaction with changes of its own.
#[test]
fn the_limit_holds_in_transactions() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut client = root(&server);
    fill(&mut client);
    client.ok("BEGIN");
    client.ok("UPDATE big SET b = CONCAT(b, 'y') WHERE i = 1");
    client.denied("SELECT i, b FROM big ORDER BY b, i DESC", 1038, TOO_MUCH);
    client.denied("SELECT i, b, @n := 1 FROM big", 1038, TOO_MUCH);
    // The transaction goes on.
    assert_eq!(
        client.cell("SELECT LENGTH(b) FROM big WHERE i = 1"),
        "500001"
    );
    client.ok("ROLLBACK");
    assert_eq!(
        client.cell("SELECT LENGTH(b) FROM big WHERE i = 1"),
        "500000"
    );
}

/// Results without a limit of their own: rows that are in order leave while the query runs, and
/// wait on disk if the client is slow.
#[test]
fn a_result_can_be_larger_than_the_memory_of_a_query() {
    let dir = TempDir::new("memory");
    let (cert, key) = dir.tls_files();
    let server = LoopbackServer::bind(config().with_tls_files(cert, key)).unwrap();
    let mut setup = root(&server);
    fill(&mut setup);
    let sql = "SELECT i, REPEAT(CHAR(64 + i % 30), 1000000) FROM n";
    for tls in [false, true] {
        let mut login = Login::new("root", "root").db("app");
        if tls {
            login = login.tls();
        }
        let mut client = login.connect(server.port()).unwrap();
        for pause in [0, 700] {
            client.command(COM_QUERY, sql.as_bytes());
            std::thread::sleep(Duration::from_millis(pause));
            let (Reply::Rows { rows, .. }, false) = client.reply() else {
                panic!("no rows");
            };
            assert_eq!(rows.len(), 64);
            for (i, row) in rows.iter().enumerate() {
                let i = i + 1;
                assert_eq!(row[0].as_deref(), Some(i.to_string().as_str()));
                let text = row[1].as_deref().unwrap();
                let letter = (64 + i % 30) as u8;
                assert!(text.len() == 1_000_000 && text.bytes().all(|b| b == letter));
            }
        }
    }
}

#[test]
fn what_waits_on_disk_has_a_limit() {
    let dir = TempDir::new("disk");
    let (cert, key) = dir.tls_files();
    let config = config()
        .with_max_spill_bytes(4 * MIB)
        .with_tls_files(cert, key);
    let server = LoopbackServer::bind(config).unwrap();
    // Nothing is sent early over TLS.
    let login = Login::new("root", "root").db("app").tls();
    let mut client = login.connect(server.port()).unwrap();
    fill(&mut client);
    let sql = "SELECT REPEAT('a', 1000000) FROM n WHERE i <= ";
    let Reply::Rows { rows, .. } = client.query(&format!("{sql} 5")) else {
        panic!("no rows");
    };
    assert_eq!(rows.len(), 5);
    let Reply::Err(err) = client.query(&format!("{sql} 20")) else {
        panic!("no error");
    };
    assert_eq!(err.0, 1038);
    assert!(err.2.contains("spill budget of 4194304 bytes"), "{}", err.2);
}

/// What the sessions hold together is limited too, and is free again when they end.
#[test]
fn the_server_has_a_limit() {
    let server = LoopbackServer::bind(config()).unwrap();
    let hold = |client: &mut Client| {
        for name in ["a", "b", "c", "d", "e", "f"] {
            client.ok(&format!("SET @{name} = REPEAT('x', 1000000)"));
        }
    };
    let mut clients: Vec<Client> = (0..3).map(|_| root(&server)).collect();
    clients.iter_mut().for_each(hold);
    let mut other = root(&server);
    let sql = "SELECT LENGTH(CONCAT(REPEAT('a', 2000000), REPEAT('b', 2000000)))";
    other.denied(
        sql,
        1038,
        "Out of sort memory; all queries together need more than the server's memory limit of \
         20971520 bytes",
    );
    // A small query is no problem.
    assert_eq!(other.cell("SELECT 1 + 1"), "2");
    drop(clients.pop());
    let freed = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        matches!(other.query(sql), Reply::Rows { .. })
    });
    assert!(freed, "the variables of a closed session still count");
}

/// The pages that running reads see are kept up to a limit. A read that would need more fails,
/// writers and the connection go on, and a read within the limit sees one moment.
#[test]
fn the_pages_kept_for_running_reads_have_a_limit() {
    let dir = TempDir::new("pages");
    let server = LoopbackServer::bind(
        ServerConfig::new(0, "root", "root", "app")
            .with_memory_limits(MemoryLimits {
                query: 8 * MIB,
                total: 8 * MIB,
            })
            .with_max_undo_bytes(MIB as usize)
            .with_data_dir(&dir.0),
    )
    .unwrap();
    let mut writer = root(&server);
    writer.ok("SET cte_max_recursion_depth = 2000");
    writer.ok("CREATE TABLE p (i INT PRIMARY KEY, v INT, pad VARCHAR(2000))");
    writer.ok("INSERT INTO p WITH RECURSIVE r (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM r WHERE i < 2000) SELECT i, 0, REPEAT('p', 1500) FROM r");
    // One read sleeps while the writer changes `rows` rows, then reads on.
    let read_during = |writer: &mut Client, rows: u32| {
        let mut reader = root(&server);
        let sql = "SELECT COUNT(*), MIN(v), MAX(v) FROM p WHERE i <> 10 OR SLEEP(1.5) = 0";
        reader.command(COM_QUERY, sql.as_bytes());
        std::thread::sleep(Duration::from_millis(500));
        writer.ok(&format!("UPDATE p SET v = v + 1 WHERE i <= {rows}"));
        let reply = reader.reply().0;
        assert_eq!(reader.cell("SELECT 1"), "1");
        reply
    };
    // About 1.6 MiB of pages change: within the limit, a quarter of that of all queries.
    let Reply::Rows { rows, .. } = read_during(&mut writer, 1000) else {
        panic!("no rows");
    };
    let row: Vec<_> = rows[0].iter().map(|c| c.clone().unwrap()).collect();
    assert_eq!(row, ["2000", "0", "0"]);
    // The table takes about 3.2 MiB, and all of it changes.
    let Reply::Err(err) = read_during(&mut writer, 2000) else {
        panic!("no error");
    };
    assert_eq!(err.0, 1412, "{}", err.2);
    assert_eq!(writer.cell("SELECT SUM(v) FROM p"), "3000");
}

/// The tree of a statement takes many times the memory of its text, and counts for the query.
#[test]
fn a_long_statement_counts_for_its_query() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut client = root(&server);
    client.ok("CREATE TABLE l (v INT)");
    // Four tokens for each row: 8 MiB take about 65,000 tokens.
    let insert = |rows: usize| format!("INSERT INTO l VALUES {}(1)", "(1),".repeat(rows - 1));
    client.denied(&insert(30_000), 1038, TOO_MUCH);
    let list = format!("SELECT 1 IN ({}1)", "0,".repeat(50_000));
    client.denied(&list, 1038, TOO_MUCH);
    client.command(COM_STMT_PREPARE, list.as_bytes());
    let Reply::Err(err) = client.reply().0 else {
        panic!("no error");
    };
    assert_eq!((err.0, err.2.as_str()), (1038, TOO_MUCH));
    client.ok(&insert(10_000));
    assert_eq!(client.cell("SELECT SUM(v) FROM l"), "10000");
    // Nothing of them is still counted.
    let rest = "SELECT LENGTH(CONCAT(REPEAT('a', 3000000), 'b'))";
    assert_eq!(client.cell(rest), "3000001");
}

/// Reads the answer to a preparation with one parameter and one column.
fn prepared(client: &mut Client) -> u32 {
    let ok = client.recv();
    assert_eq!((ok[0], ok[5], ok[7]), (0, 1, 1));
    // The definitions of the parameter and of the column, each with its end unless the client
    // does without.
    let packets = 2 + 2 * usize::from(client.caps & CLIENT_DEPRECATE_EOF == 0);
    for _ in 0..packets {
        client.recv();
    }
    u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]])
}

/// Large packets and long data count for the server. What does not fit is read and thrown away,
/// and the connection goes on.
#[test]
fn large_packets_count_for_the_server() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut client = root(&server);
    const NO_MEMORY: &str = "Out of sort memory; all queries together need more than the server's \
                             memory limit of 20971520 bytes";
    let length = |mib: usize| format!("SELECT LENGTH('{}')", "x".repeat(mib * MIB as usize));
    // Twice its size counts, for the text and for what is copied of it. 17 MiB arrive in two
    // packets.
    for mib in [12, 17] {
        client.denied(&length(mib), 1038, NO_MEMORY);
        assert_eq!(client.cell("SELECT 1"), "1", "after {mib} MiB");
    }
    let size = 3 * MIB as usize;
    for _ in 0..8 {
        assert_eq!(client.cell(&length(3)), size.to_string());
    }

    // The same for a value that is sent ahead of an execution.
    client.command(COM_STMT_PREPARE, b"SELECT LENGTH(?)");
    let id = prepared(&mut client);
    let piece = vec![b'x'; 2 * MIB as usize];
    let long_data = |client: &mut Client, pieces: usize| {
        for _ in 0..pieces {
            let mut body = id.to_le_bytes().to_vec();
            body.extend([0, 0]);
            body.extend(&piece);
            client.command(COM_STMT_SEND_LONG_DATA, &body);
        }
    };
    let mut execute = id.to_le_bytes().to_vec();
    // No cursor, one execution, not null, new types: a string, which is not in this packet.
    execute.extend([0, 1, 0, 0, 0, 0, 1, 253, 0]);
    // Under 20 MiB, 3 pieces count 12 MiB, and 4 more for the packet at hand; 6 count 24.
    long_data(&mut client, 6);
    client.command(COM_STMT_EXECUTE, &execute);
    let Reply::Err(err) = client.reply().0 else {
        panic!("no error");
    };
    assert_eq!((err.0, err.2.as_str()), (1038, NO_MEMORY));
    client.command(COM_STMT_RESET, &id.to_le_bytes());
    assert!(matches!(client.reply().0, Reply::Ok { .. }));
    // Nothing of it is still counted, again and again.
    for _ in 0..3 {
        long_data(&mut client, 3);
        client.command(COM_STMT_EXECUTE, &execute);
        let column_count = client.recv();
        assert_eq!(column_count, [1]);
        // The definition of the column, its end if the client wants one, and the row. A binary
        // row begins with 0, the end of the rows with 0xFE.
        client.recv();
        while client.recv()[0] != 0xFE {}
        if client.caps & CLIENT_DEPRECATE_EOF == 0 {
            while client.recv()[0] != 0xFE {}
        }
    }
    assert_eq!(client.cell(&length(8)), (8 * MIB).to_string());
}

/// The temporary tables of all sessions share what the server may hold.
#[test]
fn temporary_tables_count_for_the_server() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut setup = root(&server);
    fill(&mut setup);
    let create = "CREATE TEMPORARY TABLE t AS SELECT * FROM big WHERE i <= 8";
    // 4 MB of rows, which count one and a half times, so three sessions fit into 20 MiB.
    let mut sessions: Vec<Client> = (0..3).map(|_| root(&server)).collect();
    for client in &mut sessions {
        client.ok(create);
    }
    let mut fourth = root(&server);
    let smaller = "CREATE TEMPORARY TABLE t AS SELECT * FROM big WHERE i <= 5";
    fourth.denied(smaller, 1114, "The table 't' is full");
    // The table is not there, and the session goes on.
    let Reply::Err(err) = fourth.query("SELECT COUNT(*) FROM t") else {
        panic!("the table is there");
    };
    assert_eq!(err.0, 1146);
    // A table that grows refuses the next write. Its rows come in one at a time, and count long
    // before 4,096 of them are there.
    fourth.ok("CREATE TEMPORARY TABLE t (i INT AUTO_INCREMENT PRIMARY KEY, b LONGTEXT)");
    let insert = format!("INSERT INTO t (b) VALUES ('{}')", "x".repeat(200_000));
    let mut rows = 0;
    let err = loop {
        match fourth.query(&insert) {
            Reply::Err(err) => break err,
            _ => rows += 1,
        }
        assert!(rows < 100, "nothing stopped the table");
    };
    assert_eq!((err.0, err.2.as_str()), (1114, "The table 't' is full"));
    assert_eq!(fourth.cell("SELECT COUNT(*) FROM t"), rows.to_string());
    // What another session frees can be used.
    sessions[0].ok("DROP TEMPORARY TABLE t");
    sessions[1].ok("DROP TEMPORARY TABLE t");
    fourth.ok(&insert);
    drop(sessions);
    drop(fourth);
    // Nothing is counted any more when the sessions are gone: one session can take what three had.
    let mut client = root(&server);
    client.ok("CREATE TEMPORARY TABLE u LIKE big");
    for i in 1..=18 {
        std::thread::sleep(Duration::from_millis(if i == 1 { 500 } else { 0 }));
        client.ok(&format!("INSERT INTO u SELECT * FROM big WHERE i = {i}"));
    }
    client.ok("DROP TEMPORARY TABLE u");
    let all = "SELECT LENGTH(CONCAT(REPEAT('a', 3000000), 'b'))";
    assert_eq!(client.cell(all), "3000001");
}

/// A log whose syncs wait for as long as the test holds them.
struct HeldWal(FileWalStore, Arc<AtomicBool>);

impl HeldWal {
    fn wait(&self) {
        while self.1.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl WalStore for HeldWal {
    fn len(&self) -> Result<u64, StorageError> {
        self.0.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0.read_at(offset, buf)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        self.0.append(bytes)
    }
    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.wait();
        self.0.sync_data()
    }
    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.wait();
        self.0.sync_all()
    }
    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.0.truncate(new_len)
    }
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.0.reset(header)
    }
}

/// A database whose log can be held.
fn held_database(dir: &TempDir) -> (SharedCatalog, Arc<AtomicBool>) {
    let held = Arc::new(AtomicBool::new(false));
    let pages = FilePageStore::open(&dir.0).unwrap();
    let log = HeldWal(FileWalStore::open(&dir.0).unwrap(), Arc::clone(&held));
    let (store, _) = PersistentStore::open_with_stores(
        Box::new(pages),
        Box::new(log),
        PersistentStoreConfig::default(),
    )
    .unwrap();
    let shared = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
    (shared, held)
}

fn session(shared: &SharedCatalog) -> Session {
    Session::with_shared_catalog(SessionConfig::default(), shared.clone())
}

/// A table `t` of `rows` rows, four of them to a page, with eight indexes.
fn wide_table(shared: &SharedCatalog, rows: usize) -> Session {
    let mut setup = session(shared);
    let columns: Vec<String> = (1..=8).map(|k| format!("k{k} INT, KEY (k{k})")).collect();
    let create = format!(
        "CREATE TABLE t (i INT PRIMARY KEY, b VARCHAR(2000), {})",
        columns.join(", ")
    );
    setup.execute_one(&create).unwrap();
    for i in 0..rows {
        let k = (i * 7919) % rows;
        let row = format!(
            "INSERT INTO t VALUES ({i}, REPEAT('a', 1900), {})",
            [k; 8].map(|k| k.to_string()).join(", ")
        );
        setup.execute_one(&row).unwrap();
    }
    setup
}

/// Commits that wait for their log keep their pages, so that only so many of them wait there.
/// Small ones are handed to whoever has the catalog, and look again under its lock.
#[test]
fn commits_wait_when_the_unpublished_ones_hold_too_much() {
    const WRITERS: usize = 12;
    let dir = TempDir::new("unpublished_pages");
    let (shared, held) = held_database(&dir);
    let mut setup = wide_table(&shared, 240);
    shared.set_max_transaction_bytes(1 << 20);
    let mut writers: Vec<Session> = (0..WRITERS).map(|_| session(&shared)).collect();
    for (w, writer) in writers.iter_mut().enumerate() {
        writer.execute_one("BEGIN").unwrap();
        let rows: Vec<String> = (0..20).map(|j| (w + WRITERS * j).to_string()).collect();
        let changes: Vec<String> = (1..=8).map(|k| format!("k{k} = k{k} + 100")).collect();
        let update = format!(
            "UPDATE t SET {} WHERE i IN ({})",
            changes.join(", "),
            rows.join(", ")
        );
        writer.execute_one(&update).unwrap();
    }
    held.store(true, Ordering::Release);
    // All of them are on their way before the first is staged.
    let catalog = shared.lock();
    let writers: Vec<_> = writers
        .into_iter()
        .map(|mut writer| thread::spawn(move || writer.execute_one("COMMIT").map(|_| ())))
        .collect();
    thread::sleep(Duration::from_millis(500));
    drop(catalog);
    thread::sleep(Duration::from_millis(500));
    // Each changes more than 25 pages, and 128 may wait.
    let staged = shared.mvcc_metrics().staged_commits;
    assert!((1..=6).contains(&staged), "{staged} commits are staged");
    held.store(false, Ordering::Release);
    for writer in writers {
        writer.join().unwrap().unwrap();
    }
    assert_eq!(shared.mvcc_metrics().staged_commits, 0);
    let count = setup
        .execute_one("SELECT COUNT(*) FROM t WHERE k1 >= 100")
        .unwrap();
    assert!(format!("{count:?}").contains("240"), "{count:?}");
}

/// So do updates of one row, which are handed to the log in a way of their own.
#[test]
fn single_row_updates_wait_for_room_too() {
    const WRITERS: usize = 24;
    let dir = TempDir::new("unpublished_point_updates");
    let (shared, held) = held_database(&dir);
    let _setup = wide_table(&shared, 8 * WRITERS);
    shared.set_max_transaction_bytes(8 * 8192);
    held.store(true, Ordering::Release);
    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let mut writer = session(&shared);
            thread::spawn(move || {
                let update = format!("UPDATE t SET b = REPEAT('b', 1900) WHERE i = {}", w * 8);
                writer.execute_one(&update).map(|_| ())
            })
        })
        .collect();
    thread::sleep(Duration::from_millis(1000));
    // Each changes a page, and 8 may wait.
    let staged = shared.mvcc_metrics().staged_commits;
    assert!((1..=9).contains(&staged), "{staged} commits are staged");
    held.store(false, Ordering::Release);
    for writer in writers {
        writer.join().unwrap().unwrap();
    }
}

/// And bulk loads, which hold the checkpoint gate while they write their pages.
#[test]
fn a_bulk_load_waits_for_room() {
    let dir = TempDir::new("unpublished_bulk_load");
    let files = TempDir::new("unpublished_bulk_load_files");
    std::fs::create_dir_all(&files.0).unwrap();
    let (shared, held) = held_database(&dir);
    let mut setup = wide_table(&shared, 240);
    setup
        .execute_one("CREATE TABLE c (i INT PRIMARY KEY, b VARCHAR(2000))")
        .unwrap();
    // More rows than are read at once, so that the load writes its pages itself.
    let rows: String = (0..12_000).map(|i| format!("{i}\ta\n")).collect();
    std::fs::write(files.0.join("rows.txt"), rows).unwrap();
    let server = ServerConfig::new(0, "root", "root", "app").with_secure_file_priv(&files.0);
    let runtime = RuntimeConfig::from_server_config(&server, None, None).unwrap();
    let mut loader = session(&shared).with_runtime_config(runtime);
    shared.set_max_transaction_bytes(2 << 20);
    held.store(true, Ordering::Release);
    let writers: Vec<_> = (0..12)
        .map(|w| {
            let mut writer = session(&shared);
            thread::spawn(move || {
                let rows: Vec<String> = (0..20).map(|j| (w + 12 * j).to_string()).collect();
                let changes: Vec<String> = (1..=8).map(|k| format!("k{k} = k{k} + 100")).collect();
                let update = format!(
                    "UPDATE t SET {} WHERE i IN ({})",
                    changes.join(", "),
                    rows.join(", ")
                );
                writer.execute_one(&update).map(|_| ())
            })
        })
        .collect();
    thread::sleep(Duration::from_millis(500));
    let full = shared.mvcc_metrics().staged_commits;
    assert!(full > 0);
    let load = format!(
        "LOAD DATA INFILE '{}' INTO TABLE c",
        files.0.join("rows.txt").display()
    );
    let load = thread::spawn(move || loader.execute_one(&load).map(|_| ()));
    thread::sleep(Duration::from_millis(1000));
    assert_eq!(shared.mvcc_metrics().staged_commits, full);
    assert!(!load.is_finished());
    held.store(false, Ordering::Release);
    for writer in writers {
        writer.join().unwrap().unwrap();
    }
    load.join().unwrap().unwrap();
    let count = setup.execute_one("SELECT COUNT(*) FROM c").unwrap();
    assert!(format!("{count:?}").contains("12000"), "{count:?}");
}

/// The rows that a transaction keeps to know what its updates replaced count for the server.
#[test]
fn replaced_rows_count_for_the_server() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut setup = root(&server);
    fill(&mut setup);
    let (mut first, mut second) = (root(&server), root(&server));
    for (client, rows) in [(&mut first, "i <= 10"), (&mut second, "i > 10")] {
        client.ok("BEGIN");
        client.ok(&format!("UPDATE big SET b = 'y' WHERE {rows}"));
    }
    // 10 MB of old rows are kept, so that 6 MB of temporary table leave less than a query takes.
    let mut other = root(&server);
    other.ok("CREATE TEMPORARY TABLE t AS SELECT i, REPEAT('t', 500000) b FROM n WHERE i <= 8");
    let large = "SELECT LENGTH(CONCAT(REPEAT('a', 7000000), 'b'))";
    let Reply::Err(err) = other.query(large) else {
        panic!("the query is within the limit of the server");
    };
    assert_eq!(err.0, 1038, "{}", err.2);
    first.ok("ROLLBACK");
    second.ok("COMMIT");
    assert_eq!(other.cell(large), "7000001");
}

/// The hash table of a join counts for its query, and spills when there is no room for it.
#[test]
fn the_table_of_a_hash_join_counts() {
    let server = LoopbackServer::bind(config()).unwrap();
    let mut client = root(&server);
    client.ok("CREATE TABLE k (i INT PRIMARY KEY, s VARCHAR(20))");
    client.ok("CREATE TABLE n (i INT PRIMARY KEY)");
    client.ok("INSERT INTO n WITH RECURSIVE r (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM r WHERE i < 250) SELECT i FROM r");
    for part in 0..6 {
        client.ok(&format!("INSERT INTO k SELECT a.i * 10000 + b.i, CONCAT('k', a.i * 10000 + b.i) FROM n a, n b WHERE a.i BETWEEN {} AND {}", part * 40 + 1, part * 40 + 40));
    }
    let join = "SELECT COUNT(*) FROM k a JOIN k b ON a.s = b.s";
    // 2 MB of rows and 10 MB of table.
    assert_eq!(client.cell(join), "60000");
    let plan = client.cell(&format!("EXPLAIN ANALYZE {join}"));
    assert!(plan.contains("spilled"), "{plan}");
}
