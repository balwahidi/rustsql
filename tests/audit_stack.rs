//! No SQL text may overflow a thread stack and take the server down with it.
//!
//! A stack overflow aborts the whole process, so a regression here shows up as this test binary
//! dying rather than as an ordinary assertion failure. Statements run on real connection threads,
//! or on threads of exactly `CONNECTION_THREAD_STACK_BYTES` when they are too long for the wire.
//! Expected values and error codes were checked against MySQL 8.4.9.
#![forbid(unsafe_code)]

use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    COM_QUERY, compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_packet,
};
use rustsql::server::CONNECTION_THREAD_STACK_BYTES;
use rustsql::{LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig, Value};

const MAX_PACKET: usize = 16 * 1024 * 1024;

/// Tallest tree a statement may have (`parser::MAX_EXPR_DEPTH`).
const LIMIT: usize = 2500;

// ---------------------------------------------------------------------------
// Minimal wire client
// ---------------------------------------------------------------------------

struct Client(TcpStream);

/// First column of every row, or the error number.
type Reply = Result<Vec<String>, u16>;

impl Client {
    fn connect(port: u16) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let (_, greeting) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        let version_end = greeting[1..].iter().position(|&b| b == 0).unwrap() + 2;
        let mut pos = version_end + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..].copy_from_slice(&greeting[pos..pos + 12]);

        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_DEPRECATE_EOF;
        let token = compute_caching_sha2_scramble("secret", &nonce);
        let mut login = caps.to_le_bytes().to_vec();
        login.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
        login.push(46);
        login.extend_from_slice(&[0; 23]);
        login.extend_from_slice(b"app\0");
        login.push(token.len() as u8);
        login.extend_from_slice(&token);
        login.extend_from_slice(b"appdb\0");
        login.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        login.push(0);
        write_packet(&mut stream, 1, &login).unwrap();
        stream.flush().unwrap();
        let (_, more) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        assert_eq!(more, [0x01, 0x03]);
        let (_, ok) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        assert_eq!(ok[0], 0x00);
        Self(stream)
    }

    fn packet(&mut self) -> Vec<u8> {
        read_packet(&mut self.0, MAX_PACKET)
            .expect("server closed the connection")
            .expect("server closed the connection")
            .1
    }

    fn query(&mut self, sql: &str) -> Reply {
        assert!(
            sql.len() <= 4096,
            "{} bytes: too long for the wire",
            sql.len()
        );
        let mut payload = vec![COM_QUERY];
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &payload).unwrap();
        self.0.flush().unwrap();
        let first = self.packet();
        match first[0] {
            0x00 => Ok(Vec::new()),
            0xFF => Err(u16::from_le_bytes([first[1], first[2]])),
            _ => {
                let columns = read_lenenc_int(&first, &mut 0).unwrap();
                for _ in 0..columns {
                    self.packet();
                }
                let mut values = Vec::new();
                loop {
                    let row = self.packet();
                    if row[0] == 0xFF {
                        return Err(u16::from_le_bytes([row[1], row[2]]));
                    }
                    if row[0] == 0xFE && row.len() < 9 {
                        return Ok(values);
                    }
                    let mut pos = 0;
                    if row[0] == 0xFB {
                        values.push("NULL".to_owned());
                        continue;
                    }
                    let len = read_lenenc_int(&row, &mut pos).unwrap() as usize;
                    values.push(String::from_utf8_lossy(&row[pos..pos + len]).into_owned());
                }
            }
        }
    }
}

fn start_server() -> (LoopbackServer, Client, Client) {
    let server = LoopbackServer::bind(ServerConfig::new(0, "app", "secret", "appdb")).unwrap();
    let client = Client::connect(server.port());
    let bystander = Client::connect(server.port());
    (server, client, bystander)
}

fn one(value: &str) -> Reply {
    Ok(vec![value.to_owned()])
}

/// Runs `sql` and checks both the answer and that an unrelated session still works.
#[track_caller]
fn check(client: &mut Client, bystander: &mut Client, sql: &str, expected: Reply) {
    let got = client.query(sql);
    let shown: String = sql.chars().take(80).collect();
    assert_eq!(got, expected, "{} bytes: {shown}...", sql.len());
    assert_eq!(bystander.query("SELECT 1"), one("1"));
}

// ---------------------------------------------------------------------------
// Statement builders
// ---------------------------------------------------------------------------

fn list(item: &str, separator: &str, n: usize) -> String {
    vec![item; n].join(separator)
}

fn wrap(open: &str, core: &str, close: &str, n: usize) -> String {
    format!("{}{core}{}", open.repeat(n), close.repeat(n))
}

fn or_chain(n: usize) -> String {
    let terms: Vec<String> = (1..=n).map(|i| format!("id={i}")).collect();
    format!("SELECT id FROM t WHERE {}", terms.join(" OR "))
}

// ---------------------------------------------------------------------------
// Over the wire
// ---------------------------------------------------------------------------

#[test]
fn long_chains_and_lists_give_mysql_results() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    check(&mut c, o, "CREATE TABLE t (id INT PRIMARY KEY)", Ok(vec![]));
    check(&mut c, o, "INSERT INTO t VALUES (1), (5)", Ok(vec![]));
    let both: Reply = Ok(vec!["1".to_owned(), "5".to_owned()]);

    for n in [50, 100, 250, 400] {
        check(&mut c, o, &or_chain(n), both.clone());
    }
    for n in [50, 200, 300] {
        let sql = format!("SELECT id FROM t WHERE {}", list("id>0", " AND ", n));
        check(&mut c, o, &sql, both.clone());
    }
    for n in [50, 200, 1000, 2000] {
        check(
            &mut c,
            o,
            &format!("SELECT {}", list("1", "+", n)),
            one(&n.to_string()),
        );
    }
    // Mixed precedence, subtraction order, and a chain evaluated once per row.
    check(
        &mut c,
        o,
        &format!("SELECT {}", list("2*3-1", "+", 300)),
        one("1500"),
    );
    check(
        &mut c,
        o,
        &format!("SELECT 1000{}", "-1".repeat(900)),
        one("100"),
    );
    let sql = format!("SELECT id FROM t WHERE id{} = 5", "+0".repeat(1500));
    check(&mut c, o, &sql, one("5"));
    let sql = format!("SELECT 7 IN ({})", list("2", ",", 1500));
    check(&mut c, o, &sql, one("0"));
    let sql = format!("SELECT CASE {}ELSE 2 END", "WHEN 0 THEN 1 ".repeat(250));
    check(&mut c, o, &sql, one("2"));
    let sql = format!("SELECT COALESCE({}3)", "NULL,".repeat(700));
    check(&mut c, o, &sql, one("3"));
    let sql = list("SELECT 1", " UNION ALL ", 180);
    check(&mut c, o, &sql, Ok(vec!["1".to_owned(); 180]));
    let sql = list("SELECT 1", " UNION ", 200);
    check(&mut c, o, &sql, one("1"));
    let sql = format!(
        "SELECT CAST(CAST('2020-01-01' AS DATE){} AS CHAR)",
        " + INTERVAL 1 DAY".repeat(150)
    );
    check(&mut c, o, &sql, one("2020-05-30"));
    server.shutdown();
}

#[test]
fn nested_constructs_give_mysql_results() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    for n in [25, 100, 200, 500] {
        let sql = format!("SELECT {}", wrap("ABS(", "1", ")", n));
        check(&mut c, o, &sql, one("1"));
        let sql = format!("SELECT {}", wrap("(", "1", ")", n));
        check(&mut c, o, &sql, one("1"));
        let sql = format!("SELECT {}", wrap("(1+", "1", ")", n));
        check(&mut c, o, &sql, one(&(n + 1).to_string()));
        let sql = format!("SELECT {}1", "NOT ".repeat(n));
        check(&mut c, o, &sql, one(if n % 2 == 0 { "1" } else { "0" }));
        let sql = format!("SELECT {}1", "- ".repeat(n));
        check(&mut c, o, &sql, one(if n % 2 == 0 { "1" } else { "-1" }));
    }
    for n in [25, 100, 180] {
        let sql = format!("SELECT {}", wrap("CONCAT('a',", "'b'", ")", n));
        check(&mut c, o, &sql, one(&format!("{}b", "a".repeat(n))));
        let sql = format!("SELECT {}", wrap("COALESCE(NULL,", "4", ")", n));
        check(&mut c, o, &sql, one("4"));
        let sql = format!("SELECT {}", wrap("IF(1,", "4", ",0)", n));
        check(&mut c, o, &sql, one("4"));
        let sql = format!("SELECT {}", wrap("CAST(", "4", " AS SIGNED)", n));
        check(&mut c, o, &sql, one("4"));
        let sql = format!("SELECT {}", wrap("CASE WHEN 1 THEN ", "4", " END", n));
        check(&mut c, o, &sql, one("4"));
    }
    server.shutdown();
}

#[test]
fn query_block_nesting_stops_at_63_like_mysql() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    check(&mut c, o, "CREATE TABLE t (id INT PRIMARY KEY)", Ok(vec![]));
    check(&mut c, o, "INSERT INTO t VALUES (1)", Ok(vec![]));
    // (builder, deepest n MySQL accepts)
    type Build = fn(usize) -> String;
    let kinds: [(Build, usize); 6] = [
        (|n| format!("SELECT {}", wrap("(SELECT ", "1", ")", n)), 63),
        (
            |n| format!("SELECT {}", wrap("EXISTS(SELECT ", "1", ")", n)),
            63,
        ),
        (
            |n| format!("SELECT {}", wrap("1 IN (SELECT ", "1", ")", n)),
            63,
        ),
        (
            |n| {
                let core = wrap("id IN (SELECT id FROM t WHERE ", "id=1", ")", n);
                format!("SELECT id FROM t WHERE {core}")
            },
            63,
        ),
        (
            |n| {
                let core = wrap("(SELECT * FROM ", "(SELECT 1 AS a) x", ") y", n);
                format!("SELECT * FROM {core}")
            },
            62,
        ),
        (
            |n| wrap("WITH c AS (", "SELECT 1 AS a", ") SELECT a FROM c", n),
            63,
        ),
    ];
    for (build, deepest) in kinds {
        for n in [1, 10, deepest] {
            check(&mut c, o, &build(n), one("1"));
        }
        check(&mut c, o, &build(deepest + 1), Err(1473));
    }
    // Far past the limit, on both sides of a balanced pair.
    check(
        &mut c,
        o,
        &format!("SELECT {}", "(SELECT ".repeat(400)),
        Err(1473),
    );
    server.shutdown();
}

#[test]
fn unfinished_and_over_deep_input_is_an_ordinary_error() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    let openers = [
        "(",
        "-",
        "- ",
        "NOT ",
        "ABS(",
        "1 IN (",
        "CASE WHEN ",
        "@a := ",
        "1 + INTERVAL ",
        "1 BETWEEN ",
        "'a' LIKE ",
        "1 = ",
        "1 IN (SELECT 1) AND 1 IN (",
    ];
    for open in openers {
        let sql = format!("SELECT {}", open.repeat(4000 / open.len()));
        let got = c.query(&sql);
        assert!(matches!(got, Err(1064 | 1436)), "{open:?} answered {got:?}");
        assert_eq!(o.query("SELECT 1"), one("1"));
        // The session that sent it is still usable.
        check(&mut c, o, "SELECT 2", one("2"));
    }
    let sql = format!("SELECT 1 FROM {}", "(".repeat(4000));
    check(&mut c, o, &sql, Err(1436));
    let sql = format!("{}SELECT 1", "(".repeat(4000));
    check(&mut c, o, &sql, Err(1436));
    server.shutdown();
}

#[test]
fn json_and_regex_depth_limits() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    let doc = |n: usize, inner: &str| wrap("[", inner, "]", n);
    check(&mut c, o, "CREATE TABLE j (d JSON)", Ok(vec![]));
    let sql = format!("SELECT JSON_VALID('{}')", doc(100, "1"));
    check(&mut c, o, &sql, one("1"));
    let sql = format!("SELECT JSON_LENGTH(CAST('{}' AS JSON))", doc(100, ""));
    check(&mut c, o, &sql, one("1"));
    for n in [101, 1000, 1900] {
        let inner = if n == 1000 { "1" } else { "" };
        let sql = format!("SELECT JSON_VALID('{}')", doc(n, inner));
        check(&mut c, o, &sql, Err(3157));
        let sql = format!("SELECT JSON_LENGTH(CAST('{}' AS JSON))", doc(n, inner));
        check(&mut c, o, &sql, Err(3157));
        let sql = format!("SELECT JSON_LENGTH('{}')", doc(n, inner));
        check(&mut c, o, &sql, Err(3157));
        check(
            &mut c,
            o,
            &format!("INSERT INTO j VALUES ('{}')", doc(n, inner)),
            Err(3157),
        );
    }
    // A path can be far longer than any document: `[0]` on a scalar is the scalar itself.
    let path = format!("${}", "[0]".repeat(1300));
    check(
        &mut c,
        o,
        &format!("SELECT JSON_SET('1', '{path}', 5)"),
        one("5"),
    );
    check(
        &mut c,
        o,
        &format!("SELECT JSON_INSERT('1', '{path}', 5)"),
        one("1"),
    );
    check(
        &mut c,
        o,
        &format!("SELECT JSON_REMOVE('1', '{path}')"),
        one("1"),
    );
    check(
        &mut c,
        o,
        &format!("SELECT JSON_EXTRACT('1', '{path}')"),
        one("1"),
    );

    for n in [64, 99] {
        let sql = format!("SELECT 'a' REGEXP '{}'", wrap("(", "a", ")", n));
        check(&mut c, o, &sql, one("1"));
    }
    for n in [100, 2000] {
        let sql = format!("SELECT 'a' REGEXP '{}'", wrap("(", "a", ")", n));
        check(&mut c, o, &sql, Err(3687));
    }
    server.shutdown();
}

#[test]
fn deep_statements_through_tables_views_and_foreign_keys() {
    let (mut server, mut c, mut other) = start_server();
    let o = &mut other;
    let ok = || Ok(vec![]);
    check(
        &mut c,
        o,
        "CREATE TABLE t (id INT PRIMARY KEY, v INT)",
        ok(),
    );
    check(&mut c, o, "INSERT INTO t VALUES (1, 0), (5, 0)", ok());
    let zeros = "+0".repeat(1200);
    check(&mut c, o, &format!("UPDATE t SET v = v{zeros}+1"), ok());
    check(
        &mut c,
        o,
        &format!("INSERT INTO t VALUES (9, 1{zeros})"),
        ok(),
    );
    check(
        &mut c,
        o,
        &format!("DELETE FROM t WHERE id{zeros} = 9"),
        ok(),
    );
    check(&mut c, o, &format!("SELECT SUM(v{zeros}) FROM t"), one("2"));
    let sql = format!("SELECT id FROM t ORDER BY id{zeros} LIMIT 1");
    check(&mut c, o, &sql, one("1"));
    for format in ["TRADITIONAL", "TREE", "JSON"] {
        let sql = format!("EXPLAIN FORMAT={format} SELECT id FROM t WHERE v{zeros} = 1");
        assert!(c.query(&sql).is_ok(), "EXPLAIN FORMAT={format}");
    }
    let sql = format!("CREATE TABLE chk (a INT, CHECK (a{zeros} < 10))");
    check(&mut c, o, &sql, ok());
    check(&mut c, o, "INSERT INTO chk VALUES (1)", ok());
    check(&mut c, o, "INSERT INTO chk VALUES (11)", Err(3819));
    check(
        &mut c,
        o,
        &format!("CREATE VIEW vw AS SELECT v{zeros} AS w FROM t WHERE id=1"),
        ok(),
    );
    check(&mut c, o, "SELECT w FROM vw", one("1"));
    check(
        &mut c,
        o,
        "SHOW CREATE TABLE chk",
        Ok(vec!["chk".to_owned()]),
    );

    // A view chain counts towards the same 63 levels as nested subqueries.
    check(
        &mut c,
        o,
        "CREATE VIEW v0 AS SELECT id FROM t WHERE id = 1",
        ok(),
    );
    for i in 1..=63 {
        let sql = format!("CREATE VIEW v{i} AS SELECT id FROM v{}", i - 1);
        check(&mut c, o, &sql, ok());
    }
    check(&mut c, o, "SELECT id FROM v63", Err(1473));
    check(&mut c, o, "SELECT id FROM v62", one("1"));
    check(&mut c, o, "UPDATE v62 SET id = 1 WHERE id = 1", ok());
    // Lengthen the chain from underneath, past what any CREATE VIEW check saw.
    check(
        &mut c,
        o,
        "CREATE VIEW deeper AS SELECT id FROM t WHERE id = 1",
        ok(),
    );
    check(
        &mut c,
        o,
        "CREATE OR REPLACE VIEW v0 AS SELECT id FROM deeper",
        ok(),
    );
    check(&mut c, o, "SELECT id FROM v62", Err(1473));
    assert!(c.query("UPDATE v62 SET id = 1 WHERE id = 1").is_err());
    check(&mut c, o, "SELECT id FROM v61", one("1"));

    // Views nest by name, so their expression depth is limited across the whole chain, together
    // with the statement that reads them.
    let tall = "+0".repeat(1000);
    check(
        &mut c,
        o,
        &format!("CREATE VIEW h0 AS SELECT id{tall} AS id FROM t"),
        ok(),
    );
    check(
        &mut c,
        o,
        &format!("CREATE VIEW h1 AS SELECT id{tall} AS id FROM h0"),
        ok(),
    );
    check(&mut c, o, "SELECT SUM(id) FROM h1", one("6"));
    let sql = format!("CREATE VIEW h2 AS SELECT id{tall} AS id FROM h1");
    check(&mut c, o, &sql, Err(1436));
    let sql = format!("SELECT SUM(id{}) FROM h1", "+0".repeat(400));
    check(&mut c, o, &sql, one("6"));
    let sql = format!("SELECT SUM(id{}) FROM h1", "+0".repeat(600));
    check(&mut c, o, &sql, Err(1436));

    // Cascades stop at their depth limit, so a long chain of rows is no danger to the stack.
    check(
        &mut c,
        o,
        "CREATE TABLE tree (id INT PRIMARY KEY, up INT, \
         FOREIGN KEY (up) REFERENCES tree(id) ON DELETE CASCADE)",
        ok(),
    );
    check(&mut c, o, "INSERT INTO tree VALUES (0, NULL)", ok());
    for i in 1..=200 {
        check(
            &mut c,
            o,
            &format!("INSERT INTO tree VALUES ({i}, {})", i - 1),
            ok(),
        );
    }
    // MySQL stops a cascade after 15 rows, however long the chain is.
    check(&mut c, o, "DELETE FROM tree WHERE id = 0", Err(3008));
    check(&mut c, o, "SELECT COUNT(*) FROM tree", one("201"));
    check(&mut c, o, "DELETE FROM tree WHERE id = 186", ok());
    check(&mut c, o, "SELECT COUNT(*) FROM tree", one("186"));
    server.shutdown();
}

// ---------------------------------------------------------------------------
// Longer than the wire allows today, on a thread with the server's stack
// ---------------------------------------------------------------------------

fn on_connection_stack(test: impl FnOnce(&mut Session) + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(move || {
            // `max_allowed_packet` of MySQL, which the statement size limit is due to follow.
            let mut session = Session::with_config(SessionConfig {
                max_sql_bytes: 64 << 20,
                ..SessionConfig::default()
            });
            session
                .execute_one("CREATE TABLE t (id INT PRIMARY KEY, v INT)")
                .unwrap();
            session
                .execute_one("INSERT INTO t VALUES (1, 0), (5, 0)")
                .unwrap();
            test(&mut session);
        })
        .unwrap()
        .join()
        .unwrap();
}

/// First column of every row as `Debug` text, or the error number.
fn run(session: &mut Session, sql: &str) -> Result<Vec<String>, u16> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => {
            Ok(rows.iter().map(|row| row[0].to_string()).collect())
        }
        Ok(_) => Ok(Vec::new()),
        Err(e) => Err(e.errno),
    }
}

#[test]
fn every_construct_at_the_depth_limit() {
    on_connection_stack(|s| {
        // Trees of just under `LIMIT` levels, then just over.
        type Build = fn(usize) -> String;
        let kinds: [Build; 18] = [
            |n| format!("SELECT 1{}", "+1".repeat(n)),
            |n| format!("SELECT id FROM t WHERE id{} > 0", "*1".repeat(n)),
            |n| format!("SELECT {}1", "NOT ".repeat(n)),
            |n| format!("SELECT {}1", "- ".repeat(n)),
            |n| format!("SELECT {}", wrap("ABS(", "1", ")", n)),
            |n| format!("SELECT {}", wrap("CONCAT('',", "1", ")", n)),
            |n| format!("SELECT {}", wrap("IF(1,", "1", ",0)", n)),
            |n| format!("SELECT {}", wrap("CAST(", "1", " AS SIGNED)", n)),
            |n| format!("SELECT {}", wrap("CASE WHEN 1 THEN ", "1", " END", n)),
            |n| format!("SELECT {}", wrap("(1+", "1", ")", n)),
            |n| format!("SELECT {}", wrap("(", "1", "+1)", n)),
            |n| format!("SELECT {}1", "@a := ".repeat(n)),
            |n| format!("SELECT SUM({}) FROM t", wrap("ABS(", "v", ")", n)),
            |n| {
                format!(
                    "SELECT CAST('2020-01-01' AS DATE){}",
                    " + INTERVAL 1 DAY".repeat(n)
                )
            },
            |n| format!("SELECT 'a'{}", " COLLATE utf8mb4_bin".repeat(n)),
            |n| format!("UPDATE t SET v = v{}", "+0".repeat(n)),
            |n| {
                format!(
                    "EXPLAIN FORMAT=TREE SELECT id FROM t WHERE v{} = 1",
                    "+0".repeat(n)
                )
            },
            |n| {
                format!(
                    "{}SELECT 1{}",
                    "(".repeat(n / 2),
                    " UNION SELECT 1)".repeat(n / 2)
                )
            },
        ];
        for (i, build) in kinds.iter().enumerate() {
            let under = run(s, &build(LIMIT - 4));
            assert!(under.is_ok(), "kind {i} under the limit: {under:?}");
            let over = build(LIMIT * 2 + 4);
            assert_eq!(run(s, &over), Err(1436), "kind {i} over the limit");
            assert_eq!(run(s, "SELECT 1"), Ok(vec!["1".to_owned()]));
        }
        assert_eq!(
            run(s, &format!("SELECT {}", list("1", "+", LIMIT - 4))),
            Ok(vec![(LIMIT - 4).to_string()])
        );
    });
}

/// The most stack a statement can ask for: a tall expression whose innermost subquery reads a
/// view with a tall body, which is parsed and run from the bottom of the outer expression.
#[test]
fn tall_expression_around_a_tall_view() {
    on_connection_stack(|s| {
        // Half of the limit each, which is all a statement and its views get between them.
        let half = LIMIT / 2 - 8;
        let kinds = [
            ("ABS(", ")"),
            ("CASE WHEN 1 THEN ", " END"),
            ("(1+", ")"),
            ("CONCAT('',", ")"),
            ("CAST(", " AS SIGNED)"),
        ];
        for (i, (open, close)) in kinds.iter().enumerate() {
            let body = wrap(open, "v", close, half);
            run(
                s,
                &format!("CREATE VIEW deep{i} AS SELECT {body} AS x FROM t"),
            )
            .unwrap();
            for (open, close) in &kinds {
                let one_row = format!("(SELECT CAST(x AS SIGNED) FROM deep{i} LIMIT 1)");
                let sql = format!("SELECT {}", wrap(open, &one_row, close, half));
                let got = run(s, &sql);
                assert!(got.is_ok(), "{open:?} around deep{i}: {got:?}");
                // The whole limit for the statement leaves nothing for the view.
                let sql = format!("SELECT {}", wrap(open, &one_row, close, LIMIT - 8));
                assert_eq!(run(s, &sql), Err(1436), "{open:?} around deep{i}");
            }
        }
    });
}

/// A cached plan runs without parsing, so the limit must not use the height of the statement that
/// was parsed before it.
#[test]
fn cached_plans_keep_their_own_height() {
    on_connection_stack(|s| {
        let body = wrap("ABS(", "v", ")", 200);
        run(s, &format!("CREATE VIEW tall AS SELECT {body} AS x FROM t")).unwrap();
        let read = |s: &mut Session, sql: &str| {
            s.execute_with_params(sql, &[Value::BigInt(5)])
                .map(|_| ())
                .map_err(|e| e.errno)
        };
        for sql in [
            "SELECT x FROM tall WHERE x < ?",
            "SELECT id FROM t WHERE id < ? AND v IN (SELECT x FROM tall)",
        ] {
            for _ in 0..2 {
                assert_eq!(read(s, sql), Ok(()));
            }
            let other = format!("SELECT {}", wrap("ABS(", "1", ")", LIMIT - 8));
            assert!(run(s, &other).is_ok());
            assert_eq!(read(s, sql), Ok(()), "{sql}");
        }
    });
}

#[test]
fn very_long_input() {
    on_connection_stack(|s| {
        let found = Ok(vec!["1".to_owned(), "5".to_owned()]);
        // About 1 MB of `OR`, then `AND`; both stay shallow.
        let ids = or_chain(100_000);
        assert!(ids.len() > 1_000_000);
        assert_eq!(run(s, &ids), found);
        let sql = format!("SELECT id FROM t WHERE {}", list("id>0", " AND ", 100_000));
        assert_eq!(run(s, &sql), found);
        // The planner splits a join's `AND` chain into terms and puts it together again.
        let sql = format!(
            "SELECT a.id FROM t a JOIN t b ON a.id = b.id JOIN t c ON b.id = c.id WHERE {}",
            list("a.id>0 AND c.id>0", " AND ", 20_000)
        );
        assert_eq!(run(s, &sql), found);
        let sql = format!("SELECT 7 IN ({})", list("2", ",", 100_000));
        assert_eq!(run(s, &sql), Ok(vec!["0".to_owned()]));
        let sql = format!("SELECT CASE {}ELSE 2 END", "WHEN 0 THEN 1 ".repeat(50_000));
        assert_eq!(run(s, &sql), Ok(vec!["2".to_owned()]));
        let sql = format!(
            "WITH c AS (SELECT 1){} SELECT 1",
            (0..20_000)
                .map(|i| format!(", c{i} AS (SELECT 1)"))
                .collect::<String>()
        );
        assert_eq!(run(s, &sql), Ok(vec!["1".to_owned()]));

        for (open, errno) in [
            ("(", 1436),
            ("- ", 1436),
            ("NOT ", 1436),
            ("ABS(", 1436),
            ("CASE WHEN ", 1436),
            ("1 IN (", 1436),
            ("1 + INTERVAL ", 1436),
            ("1 BETWEEN 1 AND (", 1436),
            ("(SELECT ", 1473),
        ] {
            let sql = format!("SELECT {}", open.repeat(100_000));
            assert_eq!(run(s, &sql), Err(errno), "{open:?}");
        }
        for sql in [
            format!("SELECT 1 FROM {}t", "(".repeat(100_000)),
            format!("{}SELECT 1", "(".repeat(100_000)),
            format!("SELECT 1{}", "+1".repeat(500_000)),
            format!("SELECT 1 FROM t WHERE {}1", "id=1 AND (".repeat(100_000)),
        ] {
            assert_eq!(run(s, &sql), Err(1436), "{}...", &sql[..40]);
        }
        // Many deep parenthesis groups in `FROM` must still parse in time proportional to their
        // size. Parsed only: joining two hundred tables is another matter.
        let group = format!("(SELECT 1 FROM {})", wrap("(", "t", ")", 2_000));
        let sql = format!("SELECT {}", list(&group, ",", 200));
        let config = SessionConfig {
            max_sql_bytes: sql.len(),
            ..SessionConfig::default()
        };
        let started = std::time::Instant::now();
        assert!(rustsql::parse_statement(&sql, &config).is_ok());
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
        let path = format!("SELECT JSON_SET('1', '${}', 5)", "[0]".repeat(300_000));
        assert_eq!(run(s, &path), Ok(vec!["5".to_owned()]));
        assert_eq!(run(s, "SELECT 1"), Ok(vec!["1".to_owned()]));
    });
}

/// A joined row passes through the tables one inside the other, and the innermost condition can
/// hold the next query. The joined tables therefore count as levels.
#[test]
fn wide_joins_inside_each_other() {
    on_connection_stack(|s| {
        run(s, "CREATE TABLE one (id INT PRIMARY KEY, v INT)").unwrap();
        run(s, "INSERT INTO one VALUES (1, 0)").unwrap();
        let nested = |queries: usize| {
            let mut sql = "SELECT 1".to_owned();
            for q in 0..queries {
                let tables: Vec<String> = (1..=61).map(|t| format!("one q{q}t{t}")).collect();
                // The last table's column keeps the condition from being checked before the last.
                sql = format!(
                    "SELECT COUNT(*) FROM {} WHERE q{q}t61.v = ({sql}) - 1",
                    tables.join(" JOIN ")
                );
            }
            sql
        };
        assert_eq!(run(s, &nested(30)), Ok(vec!["1".to_owned()]));
        assert_eq!(run(s, &nested(45)), Err(1436));
        assert_eq!(run(s, "SELECT 1"), Ok(vec!["1".to_owned()]));
    });
}

/// Operators, rows, windows and `VALUES`, whose trees the parser builds itself: every length either
/// works or is refused as too deep.
#[test]
fn operators_rows_and_windows_of_any_length() {
    on_connection_stack(|s| {
        type Build = fn(usize) -> String;
        let kinds: [(&str, Build); 25] = [
            ("tilde", |n| format!("SELECT {}1", "~".repeat(n))),
            ("bang", |n| format!("SELECT {}1", "! ".repeat(n))),
            ("bang paren", |n| {
                format!("SELECT {}", wrap("!(", "1", ")", n))
            }),
            ("caret", |n| format!("SELECT 1{}", " ^ 1".repeat(n))),
            ("bit or", |n| {
                format!("SELECT id FROM t WHERE v{} > 0", " | 1".repeat(n))
            }),
            ("shift", |n| format!("SELECT 1{}", " << 0".repeat(n))),
            ("xor", |n| format!("SELECT 1{}", " XOR 1".repeat(n))),
            ("div", |n| format!("SELECT 1{}", " DIV 1".repeat(n))),
            ("is true", |n| format!("SELECT 1{}", " IS TRUE".repeat(n))),
            ("is not true", |n| {
                format!("SELECT 1{}", " IS NOT TRUE".repeat(n))
            }),
            ("equal", |n| format!("SELECT 1{}", " = 1".repeat(n))),
            ("mixed", |n| {
                format!("SELECT {}", wrap("(1 IS TRUE) ^ ~(1|", "1", ")", n))
            }),
            ("pipes", |n| format!("SELECT 1{}", " || 1".repeat(n))),
            ("wide <", |n| {
                let row = list("1", ",", n + 2);
                format!("SELECT ({row}) < ({row})")
            }),
            ("wide column <", |n| {
                let (l, r) = (list("v", ",", n + 2), list("0", ",", n + 2));
                format!("SELECT ({l}) < ({r}) FROM t")
            }),
            ("wide <>", |n| {
                let row = list("1", ",", n + 2);
                format!("SELECT ({row}) <> ({row})")
            }),
            ("row in", |n| {
                format!("SELECT (id, v) IN ({}) FROM t", list("(1,3)", ",", n + 1))
            }),
            ("nested row <", |n| {
                let row = wrap("(", "1", ",1)", n);
                format!("SELECT {row} < {row}")
            }),
            ("nested row <=", |n| {
                let row = wrap("(1,", "1", ")", n);
                format!("SELECT {row} <= {row}")
            }),
            ("nested row in", |n| {
                let row = wrap("(1,", "1", ")", n);
                format!("SELECT {row} IN ({row})")
            }),
            ("window chain", |n| {
                let windows: Vec<String> =
                    (0..n).map(|i| format!("w{i} AS (w{})", i + 1)).collect();
                format!(
                    "SELECT SUM(1) OVER w0 FROM t WINDOW {}, w{n} AS (ORDER BY id)",
                    windows.join(",")
                )
            }),
            ("values", |n| {
                format!("VALUES {}", list("ROW(1)", ",", n + 1))
            }),
            ("strings", |n| format!("SELECT {}", "'a' ".repeat(n))),
            ("count distinct", |n| {
                format!("SELECT COUNT(DISTINCT {}) FROM t", list("id", ",", n + 1))
            }),
            ("default", |n| {
                format!(
                    "CREATE TABLE IF NOT EXISTS d (a INT DEFAULT ({}))",
                    wrap("(1+", "1", ")", n)
                )
            }),
        ];
        for (what, build) in kinds {
            let mut deepest = 0;
            for n in [
                10,
                LIMIT / 8,
                LIMIT / 5,
                LIMIT / 4 - 9,
                LIMIT / 3 - 9,
                LIMIT / 2 - 9,
                LIMIT - 9,
                LIMIT + 9,
                20_000,
            ] {
                let started = std::time::Instant::now();
                match run(s, &build(n)) {
                    Ok(_) => deepest = n,
                    // Too deep, or more windows than MySQL allows.
                    Err(1436 | 4086) => {}
                    Err(other) => panic!("{what} {n}: {other}"),
                }
                let took = started.elapsed();
                assert!(took < Duration::from_secs(20), "{what} {n}: {took:?}");
                if took > Duration::from_millis(500) {
                    println!("{what} {n}: {took:?}");
                }
            }
            assert!(deepest >= 10, "{what}");
            println!("{what}: up to {deepest}");
        }
        assert_eq!(run(s, "SELECT 1"), Ok(vec!["1".to_owned()]));
    });
}
