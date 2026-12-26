//! Limits that must not make ordinary workloads fail: statement size, prepared statements,
//! transaction size, undo space and large values. Error numbers were checked against MySQL 8.4.9.
#![forbid(unsafe_code)]

use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LOCAL_FILES, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, COM_QUERY, compute_caching_sha2_scramble, read_lenenc_int,
    read_packet, write_packet,
};
use rustsql::{
    CancelRegistry, LoopbackServer, QueryOutput, ServerConfig, Session, Value, import_logical_sql,
    normalize_sql_digest,
};

const CLIENT_MAX_PACKET: usize = 64 * 1024 * 1024;

const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1A;

const TYPE_LONG: u8 = 0x03;
const TYPE_BLOB: u8 = 0xFC;
const TYPE_STRING: u8 = 0xFE;

// ---------------------------------------------------------------------------
// Minimal wire client
// ---------------------------------------------------------------------------

struct Client(TcpStream);

/// Every column of every row, or the error number.
type Reply = Result<Vec<Vec<String>>, u16>;

/// One parameter of `COM_STMT_EXECUTE`: a length-encoded value, or data already sent with
/// `COM_STMT_SEND_LONG_DATA`.
enum Param<'a> {
    Inline(u8, &'a [u8]),
    Long(u8),
}

fn lenenc(out: &mut Vec<u8>, n: usize) {
    if n < 251 {
        out.push(n as u8);
    } else if n < 65_536 {
        out.push(0xFC);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < 16_777_216 {
        out.push(0xFD);
        out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
    } else {
        out.push(0xFE);
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
}

fn text_row(row: &[u8], columns: u64) -> Vec<String> {
    let mut pos = 0;
    (0..columns)
        .map(|_| {
            if row[pos] == 0xFB {
                pos += 1;
                return "NULL".to_owned();
            }
            let len = read_lenenc_int(row, &mut pos).unwrap() as usize;
            let value = String::from_utf8_lossy(&row[pos..pos + len]).into_owned();
            pos += len;
            value
        })
        .collect()
}

impl Client {
    fn connect(port: u16) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let (_, greeting) = read_packet(&mut stream, CLIENT_MAX_PACKET)
            .unwrap()
            .unwrap();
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
            | CLIENT_DEPRECATE_EOF
            | CLIENT_LOCAL_FILES;
        let token = compute_caching_sha2_scramble("secret", &nonce);
        let mut login = caps.to_le_bytes().to_vec();
        login.extend_from_slice(&(CLIENT_MAX_PACKET as u32).to_le_bytes());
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
        let (_, more) = read_packet(&mut stream, CLIENT_MAX_PACKET)
            .unwrap()
            .unwrap();
        assert_eq!(more, [0x01, 0x03]);
        let (_, ok) = read_packet(&mut stream, CLIENT_MAX_PACKET)
            .unwrap()
            .unwrap();
        assert_eq!(ok[0], 0x00);
        Self(stream)
    }

    fn packet(&mut self) -> Vec<u8> {
        let mut whole = Vec::new();
        loop {
            let part = read_packet(&mut self.0, CLIENT_MAX_PACKET)
                .expect("server closed the connection")
                .expect("server closed the connection")
                .1;
            let split = part.len() == 0x00FF_FFFF;
            whole.extend_from_slice(&part);
            if !split {
                return whole;
            }
        }
    }

    fn command(&mut self, command: u8, body: &[u8]) {
        let mut payload = vec![command];
        payload.extend_from_slice(body);
        write_packet(&mut self.0, 0, &payload).unwrap();
        self.0.flush().unwrap();
    }

    fn query(&mut self, sql: &str) -> Reply {
        self.command(COM_QUERY, sql.as_bytes());
        self.reply(false)
    }

    /// `LOAD DATA LOCAL INFILE`: the server asks for the file, which goes as packets and an
    /// empty one.
    fn load_local(&mut self, sql: &str, data: &[u8]) -> Reply {
        self.command(COM_QUERY, sql.as_bytes());
        let request = self.packet();
        assert_eq!(request[0], 0xFB, "{request:?}");
        let mut seq = 2;
        for part in data.chunks(1 << 20) {
            seq = write_packet(&mut self.0, seq, part).unwrap();
        }
        write_packet(&mut self.0, seq, &[]).unwrap();
        self.0.flush().unwrap();
        self.reply(false)
    }

    fn reply(&mut self, binary: bool) -> Reply {
        let first = self.packet();
        match first[0] {
            0x00 => Ok(Vec::new()),
            0xFF => Err(u16::from_le_bytes([first[1], first[2]])),
            _ => {
                let columns = read_lenenc_int(&first, &mut 0).unwrap();
                for _ in 0..columns {
                    self.packet();
                }
                let mut rows = Vec::new();
                loop {
                    let row = self.packet();
                    if row[0] == 0xFF {
                        return Err(u16::from_le_bytes([row[1], row[2]]));
                    }
                    if row[0] == 0xFE && row.len() < 9 {
                        return Ok(rows);
                    }
                    rows.push(if binary {
                        // Header and one-byte NULL bitmap, then the only column as an integer.
                        let mut bytes = [0u8; 8];
                        let n = (row.len() - 2).min(8);
                        bytes[..n].copy_from_slice(&row[2..2 + n]);
                        vec![u64::from_le_bytes(bytes).to_string()]
                    } else {
                        text_row(&row, columns)
                    });
                }
            }
        }
    }

    /// Returns the statement id.
    fn prepare(&mut self, sql: &str) -> Result<u32, u16> {
        self.prepare_typed(sql).map(|(id, _)| id)
    }

    /// Returns the statement id and the type codes of the parameters.
    fn prepare_typed(&mut self, sql: &str) -> Result<(u32, Vec<u8>), u16> {
        self.command(COM_STMT_PREPARE, sql.as_bytes());
        let first = self.packet();
        if first[0] == 0xFF {
            return Err(u16::from_le_bytes([first[1], first[2]]));
        }
        let id = u32::from_le_bytes(first[1..5].try_into().unwrap());
        let columns = u16::from_le_bytes(first[5..7].try_into().unwrap());
        let params = u16::from_le_bytes(first[7..9].try_into().unwrap());
        // "def", four empty names around the name "?", the length 12, the character set and the
        // display width come before the type.
        let types = (0..params).map(|_| self.packet()[17]).collect();
        for _ in 0..columns {
            self.packet();
        }
        Ok((id, types))
    }

    /// The command has no reply.
    fn send_long_data(&mut self, id: u32, param: u16, data: &[u8]) {
        let mut body = id.to_le_bytes().to_vec();
        body.extend_from_slice(&param.to_le_bytes());
        body.extend_from_slice(data);
        self.command(COM_STMT_SEND_LONG_DATA, &body);
    }

    fn execute(&mut self, id: u32, params: &[Param<'_>]) -> Reply {
        let mut body = id.to_le_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(&1u32.to_le_bytes());
        if !params.is_empty() {
            body.extend(std::iter::repeat_n(0u8, params.len().div_ceil(8)));
            body.push(1);
            for p in params {
                let (Param::Inline(ty, _) | Param::Long(ty)) = p;
                body.extend_from_slice(&[*ty, 0]);
            }
            for p in params {
                if let Param::Inline(_, value) = p {
                    lenenc(&mut body, value.len());
                    body.extend_from_slice(value);
                }
            }
        }
        self.command(COM_STMT_EXECUTE, &body);
        self.reply(true)
    }

    fn reset(&mut self, id: u32) -> Reply {
        self.command(COM_STMT_RESET, &id.to_le_bytes());
        self.reply(false)
    }

    fn close_stmt(&mut self, id: u32) {
        self.command(COM_STMT_CLOSE, &id.to_le_bytes());
    }
}

fn server(max_packet: Option<usize>) -> LoopbackServer {
    let mut config = ServerConfig::new(0, "app", "secret", "appdb");
    if let Some(bytes) = max_packet {
        config = config.with_max_packet_bytes(bytes);
    }
    LoopbackServer::bind(config).unwrap()
}

fn one(value: impl ToString) -> Reply {
    Ok(vec![vec![value.to_string()]])
}

const OK: Reply = Ok(Vec::new());

fn exec(s: &mut Session, sql: &str) -> QueryOutput {
    let shown: String = sql.chars().take(100).collect();
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{} {}: {shown}", e.errno, e.message))
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let QueryOutput::Rows { rows, .. } = exec(s, sql) else {
        panic!("{sql}: no rows");
    };
    rows
}

fn values_list(n: usize) -> String {
    (0..n)
        .map(|i| format!("({i},'name of row number {i}')"))
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Statement size
// ---------------------------------------------------------------------------

#[test]
fn statements_are_accepted_up_to_max_allowed_packet() {
    let server = server(None);
    let mut c = Client::connect(server.port());
    assert_eq!(c.query("SELECT @@max_allowed_packet"), one(67_108_864));
    assert_eq!(
        c.query("CREATE TABLE t (id INT PRIMARY KEY, v TEXT, m LONGTEXT)"),
        OK
    );
    let sql = format!("INSERT INTO t (id, v) VALUES {}", values_list(150));
    assert!(sql.len() > 4096);
    assert_eq!(c.query(&sql), OK);
    let value = "x".repeat(5000);
    let sql = format!("INSERT INTO t (id, v) VALUES (1000, '{value}')");
    assert_eq!(c.query(&sql), OK);
    assert_eq!(
        c.query("SELECT LENGTH(v) FROM t WHERE id = 1000"),
        one(5000)
    );
    assert_eq!(c.query("SELECT COUNT(*) FROM t"), one(151));

    // A prepared statement with a long text and many parameters.
    let list = vec!["?"; 600].join(",");
    let id = c
        .prepare(&format!("SELECT CONCAT({list}) /*{}*/", "z".repeat(10_000)))
        .unwrap();
    let params: Vec<Param<'_>> = (0..600).map(|_| Param::Inline(TYPE_STRING, b"1")).collect();
    assert_eq!(c.execute(id, &params).map(|rows| rows.len()), Ok(1));

    // More than 16 MiB - 1 arrives as several packets.
    for size in [0x00FF_FFFF - 40, 20 << 20, 34 << 20] {
        let sql = format!("SELECT LENGTH('{}')", "w".repeat(size));
        assert_eq!(c.query(&sql), one(size), "{size}");
    }
    // A payload of exactly one full packet is followed by an empty one.
    let mut sql = "SELECT LENGTH('')".to_owned();
    let fill = 0x00FF_FFFF - 1 - sql.len();
    sql.insert_str(sql.len() - 2, &"f".repeat(fill));
    assert_eq!(c.query(&sql), one(fill));
    assert_eq!(c.query("SELECT 1"), one(1));
}

#[test]
fn a_statement_over_max_allowed_packet_gets_error_1153() {
    for limit in [1usize << 20, 18 << 20] {
        let server = server(Some(limit));
        // The command byte counts, and MySQL refuses a payload of exactly the limit.
        let shell = "SELECT LENGTH('')".len() + 1;
        let under = format!("SELECT LENGTH('{}')", "x".repeat(limit - shell - 1));
        let mut c = Client::connect(server.port());
        assert_eq!(c.query(&under), one(limit - shell - 1));
        for over in [limit - shell, limit - shell + (1 << 20)] {
            let mut c = Client::connect(server.port());
            let sql = format!("SELECT LENGTH('{}')", "x".repeat(over));
            assert_eq!(c.query(&sql), Err(1153), "{limit} {over}");
            assert!(matches!(
                read_packet(&mut c.0, CLIENT_MAX_PACKET),
                Ok(None) | Err(_)
            ));
        }
        assert_eq!(Client::connect(server.port()).query("SELECT 1"), one(1));
    }
}

#[test]
fn long_data_is_collected_per_parameter() {
    let server = server(Some(2 << 20));
    let mut c = Client::connect(server.port());
    assert_eq!(
        c.query("CREATE TABLE t (id INT PRIMARY KEY, m LONGTEXT)"),
        OK
    );
    let insert = c.prepare("INSERT INTO t VALUES (1, ?)").unwrap();
    c.send_long_data(insert, 0, &vec![b'a'; 40_000]);
    c.send_long_data(insert, 0, &vec![b'b'; 20_000]);
    assert_eq!(c.execute(insert, &[Param::Long(TYPE_BLOB)]), OK);
    assert_eq!(
        c.query("SELECT LENGTH(m), LEFT(m, 1), RIGHT(m, 1) FROM t"),
        Ok(vec![vec!["60000".into(), "a".into(), "b".into()]])
    );

    let length = c.prepare("SELECT LENGTH(?)").unwrap();
    c.send_long_data(length, 0, b"hello");
    assert_eq!(c.execute(length, &[Param::Long(TYPE_STRING)]), one(5));
    // Used up by the execution.
    assert_eq!(
        c.execute(length, &[Param::Inline(TYPE_STRING, b"abc")]),
        one(3)
    );
    // COM_STMT_RESET drops it.
    c.send_long_data(length, 0, b"hello");
    assert_eq!(c.reset(length), OK);
    assert_eq!(
        c.execute(length, &[Param::Inline(TYPE_STRING, b"ab")]),
        one(2)
    );
    // Nothing is replied to a wrong parameter number or an unknown statement.
    c.send_long_data(length, 7, b"zzz");
    assert_eq!(
        c.execute(length, &[Param::Inline(TYPE_STRING, b"ab")]),
        Err(1210)
    );
    assert_eq!(c.reset(length), OK);
    c.send_long_data(9999, 0, b"zzz");
    assert_eq!(c.query("SELECT 1"), one(1));
    // Data for a type that cannot take it.
    c.send_long_data(length, 0, b"12345");
    assert_eq!(c.execute(length, &[Param::Long(TYPE_LONG)]), Err(1835));
    // More than max_allowed_packet for one parameter, until the statement is reset.
    for _ in 0..3 {
        c.send_long_data(length, 0, &vec![b'q'; 1 << 20]);
    }
    assert_eq!(c.execute(length, &[Param::Long(TYPE_BLOB)]), Err(1105));
    assert_eq!(
        c.execute(length, &[Param::Inline(TYPE_STRING, b"ab")]),
        Err(1105)
    );
    assert_eq!(c.reset(length), OK);
    assert_eq!(
        c.execute(length, &[Param::Inline(TYPE_STRING, b"ab")]),
        one(2)
    );
    c.close_stmt(length);
    c.send_long_data(length, 0, b"zzz");
    assert_eq!(c.query("SELECT 1"), one(1));
}

#[test]
fn embedded_sessions_and_import_take_long_statements() {
    let mut s = Session::new();
    exec(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, v TEXT)");
    exec(
        &mut s,
        &format!("INSERT INTO t VALUES {}", values_list(2000)),
    );
    assert_eq!(
        rows(&mut s, "SELECT COUNT(*) FROM t"),
        [[Value::BigInt(2000)]]
    );
    let dump = format!(
        "CREATE TABLE u (id INT PRIMARY KEY, v TEXT);\nINSERT INTO u VALUES {};\n",
        values_list(60_000)
    );
    assert!(dump.len() > 1 << 20);
    let report = import_logical_sql(&mut s, &dump).unwrap();
    assert_eq!(report.rows_inserted, 60_000);
}

#[test]
fn long_statement_text_is_not_kept_whole() {
    let sql = format!("INSERT INTO t VALUES {}", values_list(20_000));
    let registry = CancelRegistry::new();
    let guard = registry.register(7, "app");
    guard.set_command("Query", "executing", Some(&sql));
    let list = registry.snapshot_processlist(None, "localhost", true, true);
    let info = list[0].info.as_deref().unwrap();
    assert!(
        info.len() <= 65_535 && sql.starts_with(info),
        "{}",
        info.len()
    );

    // Many rows still share the digest of one row, whatever follows them.
    for tail in ["", " ON DUPLICATE KEY UPDATE v = 'x'"] {
        let many = format!("INSERT INTO t VALUES {}{tail}", values_list(20_000));
        let few = format!("INSERT INTO t VALUES {}{tail}", values_list(1));
        assert_eq!(normalize_sql_digest(&many), normalize_sql_digest(&few));
    }
}

// ---------------------------------------------------------------------------
// Prepared statements
// ---------------------------------------------------------------------------

#[test]
fn prepared_statements_are_counted_by_max_prepared_stmt_count() {
    let server = server(None);
    let port = server.port();
    let mut a = Client::connect(port);
    assert_eq!(a.query("SELECT @@max_prepared_stmt_count"), one(16_382));
    assert_eq!(
        a.query("SHOW VARIABLES LIKE 'max_prepared_stmt_count'"),
        Ok(vec![vec!["max_prepared_stmt_count".into(), "16382".into()]])
    );
    let ids: Vec<u32> = (0..600).map(|_| a.prepare("SELECT 1").unwrap()).collect();
    let live = |c: &mut Client| {
        c.query("SHOW GLOBAL STATUS LIKE 'Prepared_stmt_count'")
            .map(|rows| rows[0][1].parse::<usize>().unwrap())
    };
    assert_eq!(live(&mut a), Ok(600));

    // The limit counts the statements of all connections.
    assert_eq!(a.query("SET max_prepared_stmt_count = 5"), Err(1229));
    assert_eq!(a.query("SET GLOBAL max_prepared_stmt_count = 602"), OK);
    let mut b = Client::connect(port);
    assert_eq!(b.query("SELECT @@global.max_prepared_stmt_count"), one(602));
    b.prepare("SELECT 1").unwrap();
    b.prepare("SELECT 1").unwrap();
    assert_eq!(b.prepare("SELECT 1"), Err(1461));

    // A closed statement gives its place back. The close has no reply.
    a.close_stmt(ids[0]);
    assert_eq!(a.query("SELECT 1"), one(1));
    b.prepare("SELECT 1").unwrap();
    assert_eq!(b.prepare("SELECT 1"), Err(1461));

    // So does a closed connection.
    drop(a);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while live(&mut b) != Ok(3) {
        assert!(std::time::Instant::now() < deadline, "{:?}", live(&mut b));
        std::thread::sleep(Duration::from_millis(10));
    }
    b.prepare("SELECT 1").unwrap();
}

// ---------------------------------------------------------------------------
// Undo space
// ---------------------------------------------------------------------------

#[test]
fn versions_that_no_snapshot_can_see_are_dropped() {
    let config = ServerConfig::new(0, "app", "secret", "appdb").with_max_undo_bytes(8 << 20);
    let server = LoopbackServer::bind(config).unwrap();
    let mut reader = Client::connect(server.port());
    let mut writer = Client::connect(server.port());
    assert_eq!(
        writer.query("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)"),
        OK
    );
    for id in 0..20 {
        let sql = format!("INSERT INTO t VALUES ({id}, '{}')", "a".repeat(60_000));
        assert_eq!(writer.query(&sql), OK);
    }
    assert_eq!(reader.query("BEGIN"), OK);
    assert_eq!(reader.query("SELECT COUNT(*) FROM t"), one(20));
    // Each round replaces 1.2 MB. Keeping every version would need 96 MB.
    for round in 0..80 {
        let c = char::from(b'b' + (round % 20) as u8);
        let sql = format!("UPDATE t SET v = '{}'", c.to_string().repeat(60_000));
        assert_eq!(writer.query(&sql), OK, "round {round}");
    }
    assert_eq!(
        reader.query("SELECT COUNT(*), MIN(LEFT(v, 1)), MAX(LEFT(v, 1)) FROM t"),
        Ok(vec![vec!["20".into(), "a".into(), "a".into()]])
    );
    assert_eq!(reader.query("COMMIT"), OK);
    assert_eq!(
        reader.query("SELECT COUNT(*) FROM t WHERE LEFT(v, 1) = 'a'"),
        one(0)
    );
}

#[test]
fn a_full_undo_space_fails_the_oldest_snapshot_and_not_the_writers() {
    let config = ServerConfig::new(0, "app", "secret", "appdb").with_max_undo_bytes(256 * 1024);
    let server = LoopbackServer::bind(config).unwrap();
    let port = server.port();
    let mut writer = Client::connect(port);
    for table in ["t", "u"] {
        let sql = format!("CREATE TABLE {table} (id INT PRIMARY KEY, v TEXT)");
        assert_eq!(writer.query(&sql), OK);
        for id in 0..10 {
            let sql = format!(
                "INSERT INTO {table} VALUES ({id}, '{}')",
                "a".repeat(10_000)
            );
            assert_eq!(writer.query(&sql), OK);
        }
    }
    let update = |c: &mut Client, table: &str, with: &str| {
        let sql = format!("UPDATE {table} SET v = '{}'", with.repeat(10_000));
        assert_eq!(c.query(&sql), OK);
    };
    let first_letters = |c: &mut Client, table: &str| {
        c.query(&format!(
            "SELECT MIN(LEFT(v, 1)), MAX(LEFT(v, 1)) FROM {table}"
        ))
    };
    let all = |letter: &str| Ok(vec![vec![letter.to_owned(), letter.to_owned()]]);

    let mut old = Client::connect(port);
    assert_eq!(old.query("BEGIN"), OK);
    assert_eq!(first_letters(&mut old, "t"), all("a"));
    update(&mut writer, "t", "b");
    let mut new = Client::connect(port);
    assert_eq!(new.query("BEGIN"), OK);
    assert_eq!(first_letters(&mut new, "t"), all("b"));
    // About 100 KB of old rows each time: the third does not fit next to the other two.
    update(&mut writer, "u", "b");
    assert_eq!(first_letters(&mut old, "u"), all("a"));
    update(&mut writer, "t", "c");

    assert_eq!(first_letters(&mut old, "t"), Err(1412));
    assert_eq!(first_letters(&mut old, "u"), Err(1412));
    assert_eq!(first_letters(&mut new, "t"), all("b"));
    assert_eq!(first_letters(&mut new, "u"), all("a"));
    // The transaction that lost its snapshot can still write, but not read through it.
    assert_eq!(
        old.query("INSERT INTO u SELECT id + 50, v FROM t"),
        Err(1412)
    );
    assert_eq!(old.query("INSERT INTO u VALUES (100, 'kept')"), OK);
    assert_eq!(old.query("COMMIT"), OK);
    assert_eq!(old.query("BEGIN"), OK);
    assert_eq!(old.query("SELECT v FROM u WHERE id = 100"), one("kept"));
    assert_eq!(first_letters(&mut old, "t"), all("c"));
}

// ---------------------------------------------------------------------------
// Transaction size
// ---------------------------------------------------------------------------

/// A server that keeps its data on disk, in a directory removed with it.
struct DiskServer {
    server: Option<LoopbackServer>,
    dir: std::path::PathBuf,
}

impl DiskServer {
    fn new(label: &str, configure: impl FnOnce(ServerConfig) -> ServerConfig) -> Self {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("rustsql_limits_{label}_{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = ServerConfig::new(0, "app", "secret", "appdb").with_data_dir(&dir);
        let server = Some(LoopbackServer::bind(configure(config)).unwrap());
        Self { server, dir }
    }

    fn port(&self) -> u16 {
        self.server.as_ref().unwrap().port()
    }
}

impl Drop for DiskServer {
    fn drop(&mut self) {
        self.server.take();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `rows` rows of about 1.5 KB each.
fn wide_table(c: &mut Client, rows: u32) {
    let create = "CREATE TABLE w (id INT PRIMARY KEY, n INT, v VARCHAR(2000), KEY (n))";
    assert_eq!(c.query(create), OK);
    let text = "a".repeat(1500);
    let mut id = 0;
    while id < rows {
        let end = rows.min(id + 500);
        let values: Vec<String> = (id..end).map(|i| format!("({i}, {i}, '{text}')")).collect();
        assert_eq!(
            c.query(&format!("INSERT INTO w VALUES {}", values.join(","))),
            OK
        );
        id = end;
    }
}

#[test]
fn a_change_to_every_row_commits() {
    let server = DiskServer::new("every_row", |c| c);
    let mut c = Client::connect(server.port());
    wide_table(&mut c, 8000);
    assert_eq!(c.query("UPDATE w SET v = CONCAT('b', v)"), OK);
    assert_eq!(
        c.query("SELECT COUNT(*) FROM w WHERE LEFT(v, 1) = 'b'"),
        one(8000)
    );
    assert_eq!(c.query("ALTER TABLE w ADD COLUMN extra INT DEFAULT 7"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM w WHERE extra = 7"), one(8000));
    assert_eq!(c.query("CREATE INDEX by_extra ON w (extra, n)"), OK);
    assert_eq!(c.query("BEGIN"), OK);
    assert_eq!(c.query("DELETE FROM w"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM w"), one(0));
    assert_eq!(c.query("ROLLBACK"), OK);
    assert_eq!(c.query("DELETE FROM w"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM w"), one(0));
}

#[test]
fn a_transaction_over_the_limit_fails_and_leaves_no_trace() {
    let server = DiskServer::new("too_large", |c| c.with_max_transaction_bytes(4 << 20));
    let mut c = Client::connect(server.port());
    wide_table(&mut c, 4000);
    let unchanged = |c: &mut Client| {
        assert_eq!(
            c.query("SELECT COUNT(*) FROM w WHERE LEFT(v, 1) = 'a'"),
            one(4000)
        );
    };
    assert_eq!(c.query("UPDATE w SET v = CONCAT('b', v)"), Err(1197));
    unchanged(&mut c);
    assert_eq!(c.query("DELETE FROM w"), Err(1197));
    unchanged(&mut c);
    // A statement too large for the open transaction is undone; the transaction goes on.
    assert_eq!(c.query("BEGIN"), OK);
    assert_eq!(c.query("UPDATE w SET n = -1 WHERE id = 0"), OK);
    assert_eq!(c.query("UPDATE w SET v = CONCAT('b', v)"), Err(1197));
    assert_eq!(c.query("COMMIT"), OK);
    unchanged(&mut c);
    assert_eq!(c.query("SELECT n FROM w WHERE id = 0"), one(-1));
}

/// More buffered rows than are looked through one by one, so the transaction's own indexes are
/// used. Checked against MySQL 8.4.9.
#[test]
fn a_transaction_finds_its_own_rows_through_every_index() {
    let server = server(None);
    let mut c = Client::connect(server.port());
    let create = "CREATE TABLE u (id INT PRIMARY KEY, email VARCHAR(40) UNIQUE, n INT, KEY (n))";
    assert_eq!(c.query(create), OK);
    assert_eq!(c.query("INSERT INTO u VALUES (1000, 'old@x', 3)"), OK);
    assert_eq!(c.query("BEGIN"), OK);
    for id in 0..200 {
        let sql = format!("INSERT INTO u VALUES ({id}, 'm{id}@x', {})", id % 10);
        assert_eq!(c.query(&sql), OK);
    }
    let checks = |c: &mut Client, with_n_3: u32, email_7: u32| {
        assert_eq!(c.query("SELECT COUNT(*) FROM u WHERE n = 3"), one(with_n_3));
        assert_eq!(
            c.query("SELECT id FROM u WHERE email = 'm7@x'"),
            one(email_7)
        );
        let range = c.query("SELECT COUNT(*) FROM u WHERE id BETWEEN 10 AND 19");
        assert_eq!(range, one(10));
    };
    checks(&mut c, 21, 7);
    assert_eq!(c.query("INSERT INTO u VALUES (500, 'm7@x', 0)"), Err(1062));
    assert_eq!(c.query("INSERT INTO u VALUES (500, 'old@x', 0)"), Err(1062));
    assert_eq!(c.query("SAVEPOINT a"), OK);
    assert_eq!(c.query("UPDATE u SET n = 3 WHERE email = 'm7@x'"), OK);
    assert_eq!(c.query("UPDATE u SET email = 'z@x' WHERE id = 7"), OK);
    assert_eq!(c.query("UPDATE u SET n = 99 WHERE n = 3 AND id < 100"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM u WHERE n = 99"), one(11));
    assert_eq!(c.query("SELECT id FROM u WHERE email = 'z@x'"), one(7));
    assert_eq!(
        c.query("SELECT COUNT(*) FROM u WHERE email = 'm7@x'"),
        one(0)
    );
    // The old address is free again, and the new one is taken.
    assert_eq!(c.query("INSERT INTO u VALUES (500, 'm7@x', 1)"), OK);
    assert_eq!(c.query("INSERT INTO u VALUES (501, 'z@x', 1)"), Err(1062));
    assert_eq!(c.query("SAVEPOINT b"), OK);
    assert_eq!(c.query("DELETE FROM u WHERE n = 3"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM u WHERE n = 3"), one(0));
    assert_eq!(c.query("SELECT COUNT(*) FROM u"), one(191));
    assert_eq!(c.query("ROLLBACK TO SAVEPOINT b"), OK);
    assert_eq!(c.query("SELECT COUNT(*) FROM u"), one(202));
    assert_eq!(c.query("ROLLBACK TO SAVEPOINT a"), OK);
    checks(&mut c, 21, 7);
    assert_eq!(
        c.query("SELECT COUNT(*) FROM u WHERE email = 'z@x'"),
        one(0)
    );
    assert_eq!(c.query("SELECT COUNT(*) FROM u"), one(201));
    assert_eq!(c.query("COMMIT"), OK);
    checks(&mut c, 21, 7);
}

// ---------------------------------------------------------------------------
// TEXT and BLOB sizes
// ---------------------------------------------------------------------------

const LOB_TABLE: &str = "CREATE TABLE l (id INT PRIMARY KEY, tt TINYTEXT, tx TEXT, mt MEDIUMTEXT, \
    lt LONGTEXT, tb TINYBLOB, bl BLOB, mb MEDIUMBLOB, lb LONGBLOB)";

#[test]
fn text_and_blob_columns_hold_as_many_bytes_as_their_type() {
    let server = DiskServer::new("lobs", |c| c);
    let mut c = Client::connect(server.port());
    assert_eq!(c.query(LOB_TABLE), OK);
    let limits = [("tt", 255), ("tx", 65_535), ("tb", 255), ("bl", 65_535)];
    for (id, (column, limit)) in limits.into_iter().enumerate() {
        let insert = |len: usize| {
            format!(
                "INSERT INTO l (id, {column}) VALUES ({id}, '{}')",
                "a".repeat(len)
            )
        };
        assert_eq!(c.query(&insert(limit + 1)), Err(1406), "{column}");
        assert_eq!(c.query(&insert(limit)), OK, "{column}");
    }
    // Bytes, not characters.
    let accented = |n: usize| format!("UPDATE l SET tt = '{}' WHERE id = 0", "é".repeat(n));
    assert_eq!(c.query(&accented(128)), Err(1406));
    assert_eq!(c.query(&accented(127)), OK);
    // Past a page, past the old 64 KB, and past one network packet.
    for (id, column, len) in [
        (10, "mt", 100_000),
        (11, "mb", 100_000),
        (12, "lt", 20_000_000),
        (13, "lb", 20_000_000),
    ] {
        let value = "b".repeat(len);
        let insert = format!("INSERT INTO l (id, {column}) VALUES ({id}, '{value}')");
        assert_eq!(c.query(&insert), OK, "{column}");
        let select = format!("SELECT {column} FROM l WHERE id = {id}");
        assert_eq!(c.query(&select), one(&value), "{column}");
    }
    let too_long = format!(
        "INSERT INTO l (id, mt) VALUES (14, '{}')",
        "c".repeat(16_777_216)
    );
    assert_eq!(c.query(&too_long), Err(1406));
    assert_eq!(c.query("ALTER TABLE l MODIFY lt TINYTEXT"), Err(1406));
    assert_eq!(c.query("ALTER TABLE l MODIFY tt LONGTEXT"), OK);
    let longer = format!("UPDATE l SET tt = '{}' WHERE id = 0", "d".repeat(70_000));
    assert_eq!(c.query(&longer), OK);
}

/// What the catalog says, checked against MySQL 8.4.9.
#[test]
fn text_and_blob_types_keep_their_names_across_a_restart() {
    let dir = std::env::temp_dir().join(format!("rustsql_limits_names_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let create = "CREATE TABLE n (a TEXT(10), b TEXT(100), c TEXT(70000), d BLOB(100), \
        e BLOB(70000), f BLOB, g TEXT(0), h TEXT(16000000), i LONGTEXT, j TINYBLOB)";
    let expected = [
        "tinytext",
        "text",
        "mediumtext",
        "tinyblob",
        "mediumblob",
        "blob",
        "tinytext",
        "longtext",
        "longtext",
        "tinyblob",
    ];
    let lengths = [
        "255",
        "65535",
        "16777215",
        "255",
        "16777215",
        "65535",
        "255",
        "4294967295",
        "4294967295",
        "255",
    ];
    for run in 0..2 {
        let mut session = Session::open(&dir).unwrap();
        if run == 0 {
            exec(&mut session, create);
        }
        let columns = rows(
            &mut session,
            "SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH FROM information_schema.columns \
             WHERE table_name = 'n' ORDER BY ordinal_position",
        );
        let names: Vec<String> = columns.iter().map(|r| r[0].to_string()).collect();
        let longest: Vec<String> = columns.iter().map(|r| r[1].to_string()).collect();
        assert_eq!(names, expected);
        assert_eq!(longest, lengths);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// LOAD DATA
// ---------------------------------------------------------------------------

#[test]
fn load_data_takes_long_rows_and_large_files() {
    let server = DiskServer::new("load", |c| c.with_local_infile(true));
    let mut c = Client::connect(server.port());
    assert_eq!(
        c.query("CREATE TABLE d (id INT PRIMARY KEY, v LONGTEXT)"),
        OK
    );
    let mut load = |rows: std::ops::Range<u32>, len: usize| {
        let field = "v".repeat(len);
        let data: String = rows.map(|id| format!("{id}\t{field}\n")).collect();
        c.load_local(
            "LOAD DATA LOCAL INFILE 'd.tsv' INTO TABLE d",
            data.as_bytes(),
        )
    };
    // One record of 5 MiB.
    assert_eq!(load(0..1, 5 << 20), OK);
    // A file of 72 MiB.
    assert_eq!(load(1..21, 3_800_000), OK);
    assert_eq!(
        c.query("SELECT COUNT(*), MAX(id) FROM d"),
        Ok(vec![vec!["21".to_owned(), "20".to_owned()]])
    );
}

/// Clients such as mysql2 send a number as an integer or as text depending on the type that the
/// server gives for the parameter. The codes are the ones of MySQL 8.4.10.
#[test]
fn parameters_are_described_with_the_type_of_their_place() {
    const LONGLONG: u8 = 0x08;
    const NEWDECIMAL: u8 = 0xF6;
    const VAR_STRING: u8 = 0xFD;
    let server = server(None);
    let mut c = Client::connect(server.port());
    assert_eq!(
        c.query("CREATE TABLE t (id INT PRIMARY KEY, d DECIMAL(30,2), s VARCHAR(20))"),
        OK
    );
    assert_eq!(
        c.query("INSERT INTO t VALUES (1, 12345678901234567890.12, 'a')"),
        OK
    );
    let (_, types) = c
        .prepare_typed("SELECT id + ?, d * ?, ROUND(?, ?), CONCAT(?) FROM t")
        .unwrap();
    assert_eq!(
        types,
        [LONGLONG, NEWDECIMAL, NEWDECIMAL, LONGLONG, VAR_STRING]
    );
    let (update, types) = c
        .prepare_typed("UPDATE t SET d = d + ?, s = CONCAT(s, ?)")
        .unwrap();
    assert_eq!(types, [NEWDECIMAL, VAR_STRING]);
    let text = |value: &'static str| Param::Inline(TYPE_STRING, value.as_bytes());
    assert_eq!(c.execute(update, &[text("0.01"), text("1.10")]), OK);
    assert_eq!(c.execute(update, &[text("0.02"), text("1.20")]), OK);
    assert_eq!(
        c.query("SELECT d, s FROM t"),
        Ok(vec![vec![
            "12345678901234567890.15".into(),
            "a1.101.20".into()
        ]])
    );
}

// ---------------------------------------------------------------------------
// Results that are sent while the query runs
// ---------------------------------------------------------------------------

#[test]
fn large_results_arrive_whole_and_a_slow_client_holds_up_nobody() {
    const ROWS: usize = 6000;
    let server = server(None);
    let mut c = Client::connect(server.port());
    let mut other = Client::connect(server.port());
    assert_eq!(
        c.query("CREATE TABLE big (id INT PRIMARY KEY, pad VARCHAR(300), n INT)"),
        OK
    );
    let pad = |i: usize| format!("{i}-").repeat(40);
    let values: Vec<String> = (0..ROWS)
        .map(|i| format!("({i},'{}',{})", pad(i), i % 7))
        .collect();
    for part in values.chunks(1000) {
        let sql = format!("INSERT INTO big VALUES {}", part.join(","));
        assert_eq!(c.query(&sql), OK);
    }
    let expected = |ids: &mut dyn Iterator<Item = usize>| -> Reply {
        Ok(ids
            .map(|i| vec![i.to_string(), pad(i), (i % 7).to_string()])
            .collect())
    };
    assert!(c.query("SELECT * FROM big") == expected(&mut (0..ROWS)));
    assert_eq!(c.query("SELECT ROW_COUNT(), FOUND_ROWS()"), {
        Ok(vec![vec!["-1".to_owned(), ROWS.to_string()]])
    });
    let some = c.query("SELECT * FROM big WHERE n <> 3 LIMIT 3000 OFFSET 1500");
    assert!(some == expected(&mut (0..ROWS).filter(|i| i % 7 != 3).skip(1500).take(3000)));

    // About 60 MB, which no socket buffer holds. The client does not read them for now.
    let sql = "SELECT id, REPEAT(pad, 50) FROM big";
    c.command(COM_QUERY, sql.as_bytes());
    // The statement runs and sends: the first bytes of its answer are there.
    c.0.peek(&mut [0]).unwrap();
    assert_eq!(other.query("UPDATE big SET n = 100 WHERE id = 5999"), OK);
    assert_eq!(other.query("DROP TABLE IF EXISTS nothing"), OK);
    let all = c.reply(false).unwrap();
    assert_eq!(all.len(), ROWS);
    assert!(
        all.iter()
            .enumerate()
            .all(|(i, row)| row[1] == pad(i).repeat(50))
    );

    // An error comes after the rows before it, and the connection goes on.
    let sql = "SELECT pad, 9223372036854770807 + id FROM big";
    assert_eq!(c.query(sql), Err(1690));
    assert_eq!(c.query("SELECT 1"), one(1));

    // The server notices a client that has gone, and serves the others.
    c.command(COM_QUERY, b"SELECT id, REPEAT(pad, 50) FROM big");
    drop(c);
    assert_eq!(other.query("SELECT COUNT(*) FROM big"), one(ROWS));
}
