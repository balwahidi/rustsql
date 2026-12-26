//! `LOAD DATA` of files that are larger than what a statement keeps in memory: still one
//! statement, with the errors, warnings and counts of MySQL 8.4.
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::Path;
use std::thread;
use std::time::Duration;

use rustsql::memory::MemoryLimits;
use rustsql::protocol::{CLIENT_LOCAL_FILES, COM_QUERY};
use rustsql::{LoopbackServer, ServerConfig};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, ServerError, TempDir};

const ROWS: u64 = 25_000;

struct Setup {
    /// Dropped before the directories.
    server: LoopbackServer,
    data: TempDir,
    files: TempDir,
}

impl Setup {
    /// A server whose statements sort in half a megabyte of memory.
    fn new() -> Self {
        Self::with(|config| config)
    }

    fn with(change: impl FnOnce(ServerConfig) -> ServerConfig) -> Self {
        let (data, files) = (TempDir::new("load_data"), TempDir::new("load_files"));
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(data.path().join("db"))
            .with_secure_file_priv(files.path())
            .with_local_infile(true)
            .with_memory_limits(MemoryLimits {
                query: 8 << 20,
                total: 64 << 20,
            });
        let setup = Self {
            server: LoopbackServer::bind(change(config)).unwrap(),
            data,
            files,
        };
        setup
            .connect()
            .ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
        setup
    }

    fn connect(&self) -> Client {
        Login::new("root", "root")
            .db("app")
            .caps(CLIENT_LOCAL_FILES)
            .connect(self.server.port())
            .unwrap()
    }

    /// Loads `rows` with a statement in which `$` stands for `INFILE 'name'`.
    fn load(&self, client: &mut Client, sql: &str, rows: &str) -> Reply {
        let path = self.files.path().join("rows.txt");
        std::fs::write(&path, rows).unwrap();
        client.query(&sql.replace('$', &format!("INFILE '{}'", path.display())))
    }

    #[track_caller]
    fn loads(&self, client: &mut Client, sql: &str, rows: &str, info: &str) {
        match self.load(client, sql, rows) {
            Reply::Ok { info: found, .. } => assert_eq!(found, info, "{sql}"),
            reply => panic!("{sql}: {reply:?}"),
        }
    }

    #[track_caller]
    fn fails(&self, client: &mut Client, sql: &str, rows: &str, errno: u16, message: &str) {
        match self.load(client, sql, rows) {
            Reply::Err(ServerError(code, _, text)) => {
                assert_eq!((code, text.as_str()), (errno, message), "{sql}");
            }
            reply => panic!("{sql}: {reply:?}"),
        }
    }
}

/// A different number for each number up to `ROWS`, in no order.
fn mixed(i: u64) -> u64 {
    i * 7919 % 25_013
}

/// `ROWS` lines with an id, a number and a text.
fn file(line: impl Fn(u64) -> String) -> String {
    let mut out = String::new();
    for i in 1..=ROWS {
        writeln!(out, "{}", line(i)).unwrap();
    }
    out
}

fn plain() -> String {
    file(|i| format!("{}\t{i}\tname {}", mixed(i), i % 977))
}

fn with_line(mut text: String, row: u64, line: &str) -> String {
    let start = text
        .match_indices('\n')
        .nth(row as usize - 2)
        .map_or(0, |(at, _)| at + 1);
    let end = start + text[start..].find('\n').unwrap();
    text.replace_range(start..end, line);
    text
}

fn count(client: &mut Client, table: &str) -> u64 {
    client
        .cell(&format!("SELECT COUNT(*) FROM {table}"))
        .parse()
        .unwrap()
}

#[track_caller]
fn check(client: &mut Client, table: &str) {
    let Reply::Rows { rows, .. } = client.ok(&format!("CHECK TABLE {table}")) else {
        panic!("no rows");
    };
    assert_eq!(rows.last().unwrap()[3].as_deref(), Some("OK"), "{rows:?}");
}

fn warnings(client: &mut Client) -> Vec<(String, String)> {
    let Reply::Rows { rows, .. } = client.ok("SHOW WARNINGS") else {
        panic!("no rows");
    };
    rows.into_iter()
        .map(|mut row| (row[1].take().unwrap(), row[2].take().unwrap()))
        .collect()
}

const TABLES: [&str; 3] = [
    "CREATE TABLE t (id INT PRIMARY KEY, u INT, s VARCHAR(20), UNIQUE KEY u (u), KEY s (s))",
    "CREATE TABLE t (id INT, u INT, s VARCHAR(20), UNIQUE KEY u (u), KEY s (s, id))",
    // Too long to be the key of the table itself.
    "CREATE TABLE t (id VARCHAR(250), u INT, s VARCHAR(20), UNIQUE KEY u (u), KEY s (s), PRIMARY KEY (id, s))",
];

#[test]
fn a_large_file_is_loaded_as_a_whole_or_not_at_all() {
    let setup = Setup::new();
    let mut client = setup.connect();
    let sql = "LOAD DATA $ INTO TABLE t";
    for table in TABLES {
        client.ok(table);
        client.ok("INSERT INTO t VALUES (-1, -1, 'old')");
        // The last row has the unique value of another one.
        let bad = with_line(plain(), ROWS, "30000\t17\tlast");
        setup.fails(
            &mut client,
            sql,
            &bad,
            1062,
            "Duplicate entry '17' for key 't.u'",
        );
        assert_eq!(count(&mut client, "t"), 1, "{table}");
        let bad = with_line(plain(), ROWS - 1, "30000\t30000\tlast\tmore");
        let error = "Row 24999 was truncated; it contained more data than there were input columns";
        setup.fails(&mut client, sql, &bad, 1262, error);
        assert_eq!(count(&mut client, "t"), 1, "{table}");

        let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
        setup.loads(&mut client, sql, &plain(), info);
        assert_eq!(count(&mut client, "t"), ROWS + 1);
        let sums = "SELECT CONCAT(SUM(id), ' ', SUM(u), ' ', SUM(id * u)) FROM t";
        let expected = (1..=ROWS).fold((0, 0, 0), |(a, b, c), i| {
            (a + mixed(i), b + i, c + mixed(i) * i)
        });
        let expected = format!("{} {} {}", expected.0 - 1, expected.1 - 1, expected.2 + 1);
        assert_eq!(client.cell(sums), expected);
        let found = "SELECT CONCAT(id, ' ', s) FROM t WHERE u = 24000";
        assert_eq!(client.cell(found), format!("{} name 552", mixed(24_000)));
        check(&mut client, "t");
        client.ok("DROP TABLE t");
    }
}

/// The file has to be in memory neither here nor there.
#[test]
fn a_file_of_the_client_may_be_large_too() {
    let setup = Setup::with(|config| config.with_max_spill_bytes(8 << 20));
    let mut client = setup.connect();
    client.ok("CREATE TABLE t (id INT PRIMARY KEY, s LONGTEXT)");
    let send = |client: &mut Client, sql: &str, pieces: usize| {
        client.command(COM_QUERY, sql.as_bytes());
        assert_eq!(client.reply().0, Reply::SendFile("f".to_owned()));
        let mut seq = client.seq;
        for i in 0..pieces {
            seq = seq.wrapping_add(1);
            let line = format!("{i}\t{}\n", "x".repeat(100_000));
            client.send(seq, line.as_bytes());
        }
        client.send(seq.wrapping_add(1), b"");
        client.reply().0
    };
    let sql = "LOAD DATA LOCAL INFILE 'f' INTO TABLE t";
    // The server takes the whole file before it says that it is too large.
    match send(&mut client, sql, 100) {
        Reply::Err(ServerError(1038, _, message)) => {
            assert!(
                message.contains("spill budget of 8388608 bytes"),
                "{message}"
            );
        }
        reply => panic!("{reply:?}"),
    }
    assert_eq!(count(&mut client, "t"), 0);
    let Reply::Ok {
        affected: 30, info, ..
    } = send(&mut client, sql, 30)
    else {
        panic!("the file fits");
    };
    assert_eq!(info, "Records: 30  Deleted: 0  Skipped: 0  Warnings: 0");
    assert_eq!(client.cell("SELECT SUM(LENGTH(s)) FROM t"), "3000000");
}

#[test]
fn the_first_row_that_mysql_refuses_is_the_error() {
    let setup = Setup::new();
    let mut client = setup.connect();
    client.ok(TABLES[0]);
    let sql = "LOAD DATA $ INTO TABLE t";
    // A row that cannot be stored comes after one with a key that an earlier row has.
    let line = format!("{}\t30000\tx", mixed(77));
    let bad = with_line(with_line(plain(), 14_000, &line), 20_000, "1\t2");
    let error = format!("Duplicate entry '{}' for key 't.PRIMARY'", mixed(77));
    setup.fails(&mut client, sql, &bad, 1062, &error);
    let bad = with_line(with_line(plain(), 22_000, &line), 20_000, "1\t2");
    let error = "Row 20000 doesn't contain data for all columns";
    setup.fails(&mut client, sql, &bad, 1261, error);
    // The primary key is looked at first.
    let both = with_line(plain(), 14_000, &format!("{}\t78\tx", mixed(77)));
    let error = format!("Duplicate entry '{}' for key 't.PRIMARY'", mixed(77));
    setup.fails(&mut client, sql, &both, 1062, &error);
    client.ok("INSERT INTO t VALUES (30000, 500, 'a'), (30001, 400, 'b')");
    setup.fails(
        &mut client,
        sql,
        &plain(),
        1062,
        "Duplicate entry '400' for key 't.u'",
    );
    assert_eq!(count(&mut client, "t"), 2);

    client.ok("CREATE TABLE p (id INT PRIMARY KEY)");
    client.ok("INSERT INTO p VALUES (0), (1), (2)");
    client.ok("CREATE TABLE c (id INT PRIMARY KEY, u INT, s VARCHAR(20), CONSTRAINT few CHECK (id < 25000), FOREIGN KEY (u) REFERENCES p (id))");
    let sql = "LOAD DATA $ INTO TABLE c";
    let rows = file(|i| format!("{i}\t{}\tx", if i == 20_001 { 3 } else { i % 3 }));
    match setup.load(&mut client, sql, &rows) {
        Reply::Err(ServerError(1452, ..)) => {}
        reply => panic!("{reply:?}"),
    }
    let rows = file(|i| format!("{i}\t{}\tx", i % 3));
    setup.fails(
        &mut client,
        sql,
        &rows,
        3819,
        "Check constraint 'few' is violated.",
    );
    assert_eq!(count(&mut client, "c"), 0);
    let ignore = "LOAD DATA $ IGNORE INTO TABLE c";
    // A row that a CHECK refuses is not counted.
    let info = "Records: 24999  Deleted: 0  Skipped: 0  Warnings: 1";
    setup.loads(&mut client, ignore, &rows, info);
    client.ok("DELETE FROM c");
    let rows = file(|i| format!("{}\t{}\tx", i - 1, if i == 20_001 { 3 } else { i % 3 }));
    let info = "Records: 25000  Deleted: 0  Skipped: 1  Warnings: 1";
    setup.loads(&mut client, ignore, &rows, info);
    assert_eq!(warnings(&mut client)[0].0, "1452");
    assert_eq!(client.cell("SELECT COUNT(*) FROM c WHERE id = 20000"), "0");
    // The parents of the rows are known.
    client.ok("DELETE FROM p WHERE id = 3");
    assert!(matches!(
        client.query("DELETE FROM p WHERE id = 2"),
        Reply::Err(_)
    ));
}

#[test]
fn ignored_rows_are_skipped_one_after_the_other() {
    let setup = Setup::new();
    let mut client = setup.connect();
    client.ok(TABLES[0]);
    client.ok("INSERT INTO t VALUES (30000, 5, 'old')");
    let mut rows = plain();
    // The row 14000 is skipped for its id, so the row 15000 can have its other value.
    rows = with_line(rows, 14_000, &format!("{}\t40000\tskipped", mixed(77)));
    rows = with_line(rows, 15_000, "40000\t40000\tkept");
    // Two reasons, of which the first counts.
    rows = with_line(rows, 16_000, "40000\t5\tskipped");
    rows = with_line(rows, 17_000, "40001\t40000\tskipped");
    let info = "Records: 25000  Deleted: 0  Skipped: 4  Warnings: 4";
    setup.loads(&mut client, "LOAD DATA $ IGNORE INTO TABLE t", &rows, info);
    let duplicate = |value: u64, key| {
        let message = format!("Duplicate entry '{value}' for key 't.{key}'");
        ("1062".to_owned(), message)
    };
    let expected = [
        duplicate(5, "u"),
        duplicate(mixed(77), "PRIMARY"),
        duplicate(40_000, "PRIMARY"),
        duplicate(40_000, "u"),
    ];
    assert_eq!(warnings(&mut client), expected);
    assert_eq!(count(&mut client, "t"), ROWS + 1 - 4);
    assert_eq!(client.cell("SELECT s FROM t WHERE u = 40000"), "kept");
    check(&mut client, "t");

    // Every row but the first of its kind: all are counted, the first 1024 are shown.
    client.ok("DELETE FROM t");
    let rows = file(|i| format!("{}\t{}\tn{i}", i % 1500, i % 3000));
    let info = "Records: 25000  Deleted: 0  Skipped: 23500  Warnings: 23500";
    setup.loads(&mut client, "LOAD DATA $ IGNORE INTO TABLE t", &rows, info);
    assert_eq!(warnings(&mut client).len(), 1024);
    assert_eq!(
        client.cell("SELECT GROUP_CONCAT(s) FROM t WHERE id IN (0, 1, 1499)"),
        "n1500,n1,n1499"
    );
    // Bad values are converted, and all are counted too.
    client.ok("DELETE FROM t");
    let rows = file(|i| format!("{i}\t{i}\t{}", "w".repeat(if i % 5 == 0 { 30 } else { 3 })));
    let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 5000";
    setup.loads(&mut client, "LOAD DATA $ IGNORE INTO TABLE t", &rows, info);
    let last = warnings(&mut client).pop().unwrap();
    assert_eq!(last.1, "Data truncated for column 's' at row 5120");
}

#[test]
fn generated_ids_follow_the_rows() {
    let setup = Setup::new();
    let mut client = setup.connect();
    client.ok("CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, u INT)");
    client.ok("INSERT INTO t (u) VALUES (0)");
    let rows = file(|i| match i % 3 {
        0 => format!("{}\t{i}", 100_000 + i),
        _ => format!("\\N\t{i}"),
    });
    let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
    setup.loads(&mut client, "LOAD DATA $ INTO TABLE t", &rows, info);
    assert_eq!(client.cell("SELECT LAST_INSERT_ID()"), "2");
    let ids = "SELECT GROUP_CONCAT(id ORDER BY u) FROM t WHERE u < 6";
    assert_eq!(client.cell(ids), "1,2,3,100003,100004,100005");
    client.ok("INSERT INTO t (u) VALUES (-1)");
    let next = client.cell("SELECT id FROM t WHERE u = -1");
    assert_eq!(next, client.cell("SELECT MAX(id) FROM t"));

    let rows = file(|i| format!("{}\t{i}", 200_000 + i));
    setup.loads(
        &mut client,
        "LOAD DATA $ INTO TABLE t (@id, u)",
        &rows,
        info,
    );
    let order =
        "SELECT COUNT(*) FROM t a JOIN t b ON a.id + 1 = b.id WHERE a.u + 1 = b.u AND a.id > ";
    assert_eq!(client.cell(&format!("{order}{next}")), "24999");
}

/// Others keep their locks, and what they do not lock is free to load.
#[test]
fn a_load_waits_for_the_locks_on_its_keys_only() {
    let setup = Setup::new();
    let (mut client, mut other) = (setup.connect(), setup.connect());
    client.ok(TABLES[0]);
    let sql = "LOAD DATA $ INTO TABLE t";
    let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
    // Another key of a transaction that goes on.
    other.ok("BEGIN");
    other.ok("INSERT INTO t VALUES (50000, 50000, 'other')");
    setup.loads(&mut client, sql, &plain(), info);
    // It can still store more, but no key of the file.
    other.ok("INSERT INTO t VALUES (50001, 50001, 'other')");
    let error = format!("Duplicate entry '{}' for key 't.PRIMARY'", mixed(9));
    other.denied(
        &format!("INSERT INTO t VALUES ({}, 0, 'x')", mixed(9)),
        1062,
        &error,
    );
    other.ok("COMMIT");
    assert_eq!(count(&mut client, "t"), ROWS + 2);
    check(&mut client, "t");

    for (end, stored) in [("COMMIT", 1), ("ROLLBACK", ROWS)] {
        for conflict in [format!("{}, -5", mixed(9)), "50000, 9".to_owned()] {
            client.ok("DELETE FROM t");
            other.ok("BEGIN");
            other.ok(&format!("INSERT INTO t VALUES ({conflict}, 'other')"));
            thread::scope(|scope| {
                let load = scope.spawn(|| setup.load(&mut client, sql, &plain()));
                // Long enough to read the file and to meet the lock.
                while setup.server.catalog().mvcc_metrics().active_waiters == 0 {
                    assert!(!load.is_finished(), "{conflict}");
                    thread::sleep(Duration::from_millis(5));
                }
                other.ok(end);
                match (load.join().unwrap(), stored) {
                    (Reply::Err(ServerError(1062, ..)), 1) => {}
                    (Reply::Ok { info: found, .. }, ROWS) => assert_eq!(found, info),
                    (reply, _) => panic!("{end}, {conflict}: {reply:?}"),
                }
            });
            assert_eq!(count(&mut client, "t"), stored, "{end}, {conflict}");
            check(&mut client, "t");
        }
    }
}

/// `KILL QUERY` ends the wait of a load for a key, as that of every other statement.
#[test]
fn a_load_that_waits_for_a_key_can_be_killed() {
    let setup = Setup::new();
    let (mut client, mut other) = (setup.connect(), setup.connect());
    let mut killer = setup.connect();
    client.ok(TABLES[0]);
    client.ok("SET SESSION innodb_lock_wait_timeout = 20");
    let id = client.cell("SELECT CONNECTION_ID()");
    other.ok("BEGIN");
    other.ok(&format!("INSERT INTO t VALUES ({}, -5, 'other')", mixed(9)));
    thread::scope(|scope| {
        let load = scope.spawn(|| setup.load(&mut client, "LOAD DATA $ INTO TABLE t", &plain()));
        while setup.server.catalog().mvcc_metrics().active_waiters == 0 {
            assert!(!load.is_finished());
            thread::sleep(Duration::from_millis(5));
        }
        killer.ok(&format!("KILL QUERY {id}"));
        match load.join().unwrap() {
            Reply::Err(ServerError(1317, ..)) => {}
            reply => panic!("{reply:?}"),
        }
    });
    other.ok("COMMIT");
    assert_eq!(count(&mut client, "t"), 1);
    check(&mut client, "t");
}

/// A snapshot from before the load shows none of its rows, and one from after it all.
#[test]
fn older_snapshots_do_not_show_the_rows() {
    let setup = Setup::new();
    let (mut client, mut other) = (setup.connect(), setup.connect());
    for table in TABLES {
        client.ok(table);
        client.ok("INSERT INTO t VALUES (-1, -1, 'old'), (-2, -2, 'old')");
        other.ok("BEGIN");
        assert_eq!(count(&mut other, "t"), 2);
        client.ok("DELETE FROM t WHERE u = -2");
        let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
        setup.loads(&mut client, "LOAD DATA $ INTO TABLE t", &plain(), info);
        client.ok("UPDATE t SET s = 'new' WHERE u = 7");
        client.ok("DELETE FROM t WHERE u = 8");
        assert_eq!(count(&mut other, "t"), 2, "{table}");
        assert_eq!(count(&mut other, "t WHERE u > 0"), 0, "{table}");
        assert_eq!(count(&mut other, "t WHERE u = 7"), 0, "{table}");
        assert_eq!(
            count(&mut other, &format!("t WHERE id = '{}'", mixed(8))),
            0
        );
        assert_eq!(other.cell("SELECT SUM(u) FROM t"), "-3");
        other.ok("COMMIT");
        assert_eq!(count(&mut other, "t"), ROWS, "{table}");
        client.ok("DROP TABLE t");
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// What a server leaves when it dies right after the answer has all rows.
#[test]
fn loaded_rows_survive_a_crash() {
    let setup = Setup::new();
    let mut client = setup.connect();
    for (i, table) in TABLES.iter().enumerate() {
        client.ok(&table.replace("TABLE t", &format!("TABLE t{i}")));
        let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
        let sql = format!("LOAD DATA $ INTO TABLE t{i}");
        setup.loads(&mut client, &sql, &plain(), info);
    }
    let copy = TempDir::new("load_crash");
    copy_dir(&setup.data.path().join("db"), &copy.path().join("db"));
    let config = ServerConfig::new(0, "root", "root", "app").with_data_dir(copy.path().join("db"));
    let server = LoopbackServer::bind(config).unwrap();
    let mut client = Login::new("root", "root")
        .db("app")
        .connect(server.port())
        .unwrap();
    for table in ["t0", "t1", "t2"] {
        assert_eq!(count(&mut client, table), ROWS);
        check(&mut client, table);
    }
}

/// These take the rows in parts, but the statement stays one.
#[test]
fn transactions_triggers_and_replace_take_the_rows_too() {
    let setup = Setup::new();
    let mut client = setup.connect();
    client.ok(TABLES[0]);
    let sql = "LOAD DATA $ INTO TABLE t";
    let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
    client.ok("BEGIN");
    client.ok("INSERT INTO t VALUES (-1, -1, 'first')");
    let short = with_line(plain(), 24_000, "1\t2");
    let error = "Row 24000 doesn't contain data for all columns";
    setup.fails(&mut client, sql, &short, 1261, error);
    assert_eq!(count(&mut client, "t"), 1);
    setup.loads(&mut client, sql, &plain(), info);
    assert_eq!(count(&mut client, "t"), ROWS + 1);
    client.ok("ROLLBACK");
    assert_eq!(count(&mut client, "t"), 0);

    client.ok("CREATE TABLE log (n INT, last INT)");
    client.ok("INSERT INTO log VALUES (0, 0)");
    client.ok("CREATE TRIGGER counts AFTER INSERT ON t FOR EACH ROW UPDATE log SET n = n + 1, last = NEW.u");
    setup.fails(&mut client, sql, &short, 1261, error);
    assert_eq!(client.cell("SELECT n FROM log"), "0");
    let set = "LOAD DATA $ INTO TABLE t (id, @u, s) SET u = @u + 1";
    setup.loads(&mut client, set, &plain(), info);
    assert_eq!(
        client.cell("SELECT CONCAT(n, ' ', last) FROM log"),
        "25000 25001"
    );
    client.ok("DROP TRIGGER counts");

    // Replaces the row with the id and the one with the number, which are different ones.
    let info = "Records: 25000  Deleted: 25000  Skipped: 0  Warnings: 0";
    let rows = file(|i| format!("{}\t{}\tnew", mixed(i), i + 1));
    setup.loads(&mut client, "LOAD DATA $ REPLACE INTO TABLE t", &rows, info);
    assert_eq!(count(&mut client, "t WHERE s = 'new'"), ROWS);
    check(&mut client, "t");

    client.ok("CREATE TEMPORARY TABLE tmp (id INT PRIMARY KEY, u INT, s VARCHAR(20))");
    let info = "Records: 25000  Deleted: 0  Skipped: 0  Warnings: 0";
    setup.loads(&mut client, "LOAD DATA $ INTO TABLE tmp", &plain(), info);
    assert_eq!(count(&mut client, "tmp"), ROWS);
}

#[test]
fn columns_and_characters_are_read_as_in_mysql() {
    let setup = Setup::new();
    let mut client = setup.connect();
    client.ok("CREATE TABLE t (id INT, g INT AS (id * 2), b INT)");
    let info = "Records: 1  Deleted: 0  Skipped: 0  Warnings: 0";
    // The file has a value for a generated column, which does not matter.
    for columns in ["", "(id, g, b)", "(id, @x, b) SET g = 5"] {
        let sql = format!("LOAD DATA $ INTO TABLE t {columns}");
        setup.loads(&mut client, &sql, "1\t99\t3\n", info);
        let row = "SELECT CONCAT_WS(',', id, g, b) FROM t";
        assert_eq!(client.cell(row), "1,2,3", "{columns}");
        client.ok("DELETE FROM t");
    }
    // One warning for each column without a value.
    let info = "Records: 2  Deleted: 0  Skipped: 0  Warnings: 4";
    setup.loads(
        &mut client,
        "LOAD DATA $ IGNORE INTO TABLE t",
        "1\n2\n",
        info,
    );
    let short = |row| {
        let message = format!("Row {row} doesn't contain data for all columns");
        ("1261".to_owned(), message)
    };
    assert_eq!(
        warnings(&mut client),
        [short(1), short(1), short(2), short(2)]
    );

    client.ok("CREATE TABLE s (a VARCHAR(20))");
    let path = setup.files.path().join("bytes.txt");
    std::fs::write(&path, b"caf\xC3(\n").unwrap();
    let sql = format!("LOAD DATA INFILE '{}' INTO TABLE s", path.display());
    let error = r"Incorrect string value: '\xC3(' for column 'a' at row 1";
    client.denied(&sql, 1366, error);
    client.ok(&sql.replace("INTO", "IGNORE INTO"));
    assert_eq!(
        warnings(&mut client),
        [("1366".to_owned(), error.to_owned())]
    );
    assert_eq!(client.cell("SELECT a FROM s"), "caf");
    // Lines without an end: the fields fill one row after the other.
    client.ok("DELETE FROM t");
    let sql = "LOAD DATA $ INTO TABLE t FIELDS TERMINATED BY ',' LINES TERMINATED BY '' (id, b)";
    let info = "Records: 2  Deleted: 0  Skipped: 0  Warnings: 0";
    setup.loads(&mut client, sql, "1,2,3,4", info);
    assert_eq!(
        client.cell("SELECT GROUP_CONCAT(id, '-', b ORDER BY id) FROM t"),
        "1-2,3-4"
    );
}
