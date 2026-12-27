//! What queries may hold in memory: the limit of one query, that of the server, and results that
//! wait on disk.
#![forbid(unsafe_code)]

use std::time::Duration;

use rustsql::memory::MemoryLimits;
use rustsql::protocol::COM_QUERY;
use rustsql::{LoopbackServer, ServerConfig};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, TempDir};

const MIB: u64 = 1 << 20;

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
    client.ok("CREATE TABLE fanout (id INT PRIMARY KEY, k INT, payload TEXT)");
    client.ok("INSERT INTO fanout SELECT i, 1, REPEAT('x', 2000) FROM n");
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
        "SELECT a.id FROM fanout a JOIN fanout b ON a.k=b.k WHERE a.id+0=0 FOR UPDATE".to_owned(),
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

#[test]
fn locking_joins_release_optional_memory_before_rejecting_results() {
    let server = LoopbackServer::bind(config().with_memory_limits(MemoryLimits {
        query: MIB,
        total: 20 * MIB,
    }))
    .unwrap();
    let mut client = root(&server);
    client.ok("CREATE TABLE a (id INT PRIMARY KEY, payload TEXT)");
    client.ok("INSERT INTO a WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<10) SELECT i,REPEAT('a',35000) FROM r");
    client.ok("CREATE TABLE seed (id INT PRIMARY KEY)");
    client.ok("INSERT INTO seed VALUES (1)");
    client.ok("CREATE TABLE b (id INT PRIMARY KEY)");
    client.ok("CREATE TABLE d (id INT PRIMARY KEY, payload TEXT)");
    client.ok("INSERT INTO d VALUES (1,REPEAT('d',20000))");
    let sql = "SELECT a.id FROM a CROSS JOIN seed, b RIGHT JOIN seed c ON b.id=c.id CROSS JOIN d FOR UPDATE";
    assert!(matches!(client.query(sql), Reply::Rows { rows, .. } if rows.len() == 10));

    client.ok("INSERT INTO b SELECT x.id+10*y.id+100*z.id+1000*w.id-1110 FROM a x,a y,a z,a w WHERE w.id<=6");
    let sql = "SELECT a.id FROM a JOIN b ON a.id=b.id FOR UPDATE";
    assert!(matches!(client.query(sql), Reply::Rows { rows, .. } if rows.len() == 10));
}

#[test]
fn wide_binary_and_text_hash_keys_respect_memory_and_tmp_table_limits() {
    let server = LoopbackServer::bind(config().with_memory_limits(MemoryLimits {
        query: MIB,
        total: 20 * MIB,
    }))
    .unwrap();
    let mut client = root(&server);
    client.ok("CREATE TABLE bin_a (id INT PRIMARY KEY, k VARBINARY(2048) NOT NULL)");
    client.ok("CREATE TABLE bin_b (id INT PRIMARY KEY, k VARBINARY(2048) NOT NULL)");
    client.ok("CREATE TABLE txt_a (id INT PRIMARY KEY, k VARCHAR(2048) COLLATE utf8mb4_0900_ai_ci NOT NULL)");
    client.ok("CREATE TABLE txt_b (id INT PRIMARY KEY, k VARCHAR(2048) COLLATE utf8mb4_0900_ai_ci NOT NULL)");
    client.ok("INSERT INTO bin_a VALUES (1, CONCAT('a1_', REPEAT('x', 2000))), (2, CONCAT('a2_', REPEAT('x', 2000)))");
    for base in [0, 200, 400] {
        client.ok(&format!(
            "INSERT INTO bin_b WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<200) SELECT {base}+i, CONCAT('b_', LPAD({base}+i,4,'0'), REPEAT('y', 2000)) FROM r"
        ));
    }
    client.ok("UPDATE bin_b SET k = CONCAT('a1_', REPEAT('x', 2000)) WHERE id = 1");
    client.ok("INSERT INTO txt_a VALUES (1, CONCAT('A1_', REPEAT('x', 1000))), (2, CONCAT('A2_', REPEAT('x', 1000)))");
    for base in [0, 200, 400] {
        client.ok(&format!(
            "INSERT INTO txt_b WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<200) SELECT {base}+i, CONCAT('t_', LPAD({base}+i,4,'0'), REPEAT('z', 1000)) FROM r"
        ));
    }
    client.ok("UPDATE txt_b SET k = CONCAT('a1_', REPEAT('x', 1000)) WHERE id = 1");

    // 600 distinct 2 KiB binary keys (>1.2 MiB owned key copies) exceed the 1 MiB query limit
    // and tmp_table_size; the hash build must fall back to scan and still return the match.
    client.ok("SET SESSION tmp_table_size = 524288");
    assert_eq!(
        client.cell("SELECT a.id FROM bin_a a JOIN bin_b b ON a.k = b.k FOR UPDATE"),
        "1"
    );
    assert_eq!(
        client.cell("SELECT a.id FROM txt_a a JOIN txt_b b ON a.k = b.k FOR UPDATE"),
        "1"
    );
}

#[test]
fn single_row_joined_update_with_compound_int_on_stays_within_budget() {
    let server = LoopbackServer::bind(config().with_memory_limits(MemoryLimits {
        query: MIB,
        total: 20 * MIB,
    }))
    .unwrap();
    let mut client = root(&server);
    client.ok("CREATE TABLE items (id INT PRIMARY KEY, active INT NOT NULL, weight DECIMAL(4,0) NOT NULL)");
    client.ok(
        "CREATE TABLE balances (id INT PRIMARY KEY, item_id INT NOT NULL, weight INT NOT NULL, qty INT NOT NULL, notes TEXT NOT NULL, KEY idx_item (item_id))",
    );
    client.ok(
        "INSERT INTO items WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<200) SELECT i, 1, 1 FROM r",
    );
    for base in [0, 50, 100, 150] {
        client.ok(&format!(
            "INSERT INTO balances WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<50) SELECT {base}+i, {base}+i, 1, 0, REPEAT('n', 8192) FROM r"
        ));
    }
    // Unfiltered join would materialize >1.6 MiB of notes (>1 MiB query budget),
    // but WHERE i.id = 1 / derived literal / mixed numeric ON all keep indexed pruning.
    client.ok(
        "UPDATE balances b JOIN items i ON i.id=b.item_id AND i.active=1 SET b.qty=b.qty+1 WHERE i.id=1",
    );
    client.ok(
        "UPDATE balances b JOIN items i ON i.id=b.item_id AND i.weight=b.weight SET b.qty=b.qty+1 WHERE i.id=1",
    );
    client.ok(
        "UPDATE balances b JOIN items i ON i.id=b.item_id JOIN (SELECT 1 AS id) v ON v.id=i.id SET b.qty=b.qty+1",
    );
    client
        .ok("UPDATE balances b JOIN items i USING (id) SET b.qty=b.qty+1 WHERE b.id=1 AND i.id=1");
    assert_eq!(client.cell("SELECT qty FROM balances WHERE id = 1"), "4");
    assert_eq!(client.cell("SELECT SUM(qty) FROM balances"), "4");
}
