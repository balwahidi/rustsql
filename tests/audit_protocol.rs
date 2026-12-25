//! Packets as MySQL 8.4 takes and sends them: numbers of packets, and what a prepared statement
//! says about its parameters.
#![forbid(unsafe_code)]

use std::io::{Read, Write};

use rustsql::binary_proto::{COM_STMT_EXECUTE, COM_STMT_PREPARE};
use rustsql::protocol::{
    CLIENT_COMPRESS, COM_PING, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble,
};
use rustsql::{LoopbackServer, QueryOutput, ServerConfig, Session, Value};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, ServerError, TempDir};

fn server() -> LoopbackServer {
    LoopbackServer::bind(ServerConfig::new(0, "root", "root", "app")).unwrap()
}

fn connect(server: &LoopbackServer) -> Client {
    Login::new("root", "root")
        .db("app")
        .connect(server.port())
        .unwrap()
}

/// The error is the packet that the client should have sent, and the connection ends.
#[track_caller]
fn is_refused(client: &mut Client, number: u8) {
    let (reply, _) = client.reply();
    let message = "Got packets out of order".to_owned();
    let error = ServerError(1156, "08S01".to_owned(), message);
    assert_eq!((reply, client.seq), (Reply::Err(error), number));
    assert_eq!(client.try_recv(), None);
}

#[test]
fn a_packet_with_a_wrong_number_ends_the_connection() {
    let server = server();
    for number in [1, 5, 255] {
        let mut client = connect(&server);
        client.send(
            number,
            &[&[COM_QUERY], &b"CREATE TABLE t (id INT)"[..]].concat(),
        );
        is_refused(&mut client, 0);
    }
    for command in [COM_PING, COM_QUIT] {
        let mut client = connect(&server);
        client.send(1, &[command]);
        is_refused(&mut client, 0);
    }
    // The commands were not carried out.
    let mut client = connect(&server);
    client.denied("SELECT * FROM t", 1146, "Table 'app.t' doesn't exist");

    // A command that is sent before the answer to the one before has arrived begins at 0 too.
    client.command(COM_QUERY, b"SELECT 1");
    client.send(1, &[&[COM_QUERY], &b"SELECT 2"[..]].concat());
    assert!(matches!(client.reply(), (Reply::Rows { .. }, false)));
    is_refused(&mut client, 0);
}

#[test]
fn the_packets_of_one_command_are_numbered_too() {
    let server = server();
    let query = [
        &[COM_QUERY],
        &b"SELECT 1 /*"[..],
        &vec![b'x'; 0xFF_FFFF - 12],
    ]
    .concat();
    // A packet of this size says that another one follows.
    let start = |client: &mut Client| {
        client.stream.write_all(&[0xFF, 0xFF, 0xFF, 0]).unwrap();
        client.stream.write_all(&query).unwrap();
    };
    let mut client = connect(&server);
    start(&mut client);
    client.send(2, b"*/");
    is_refused(&mut client, 1);
    let mut client = connect(&server);
    start(&mut client);
    client.send(1, b"*/");
    assert!(matches!(client.reply().0, Reply::Rows { .. }));
    assert_eq!(client.cell("SELECT 2"), "2");
}

#[test]
fn a_login_with_a_wrong_number_is_refused() {
    use std::net::TcpStream;

    let server = server();
    for number in [0, 2, 3] {
        let mut stream = TcpStream::connect(("127.0.0.1", server.port())).unwrap();
        let mut client = Client {
            stream: wire::Stream::Plain(stream.try_clone().unwrap()),
            caps: 0,
            seq: 0,
            full_login: false,
        };
        client.recv();
        let mut login = Login::new("root", "").caps.to_le_bytes().to_vec();
        login.extend([0, 0, 0, 1, 255]);
        login.extend([0; 23]);
        login.extend(b"root\0");
        login.push(32);
        login.extend(compute_caching_sha2_scramble("root", &[7; 20]));
        login.extend(b"caching_sha2_password\0");
        rustsql::protocol::write_packet(&mut stream, number, &login).unwrap();
        is_refused(&mut client, 1);
    }
}

/// The type, the length, the character set, the flags and the decimals of a parameter.
type Kind = (u8, u32, u16, u16, u8);

/// Prepares a statement and returns its number and what is said of its parameters.
fn prepare(client: &mut Client, sql: &str) -> (u32, Vec<Kind>) {
    client.command(COM_STMT_PREPARE, sql.as_bytes());
    let ok = client.recv();
    assert_eq!(ok[0], 0, "{sql}: {}", String::from_utf8_lossy(&ok));
    let id = u32::from_le_bytes(ok[1..5].try_into().unwrap());
    let [columns, params] = [5, 7].map(|at| u16::from_le_bytes([ok[at], ok[at + 1]]));
    let definitions = (0..params)
        .map(|_| {
            let packet = client.recv();
            let fixed = &packet[packet.len() - 12..];
            let flags = u16::from_le_bytes([fixed[7], fixed[8]]);
            let length = u32::from_le_bytes(fixed[2..6].try_into().unwrap());
            let charset = u16::from_le_bytes([fixed[0], fixed[1]]);
            (fixed[6], length, charset, flags, fixed[9])
        })
        .collect();
    (0..columns).for_each(|_| drop(client.recv()));
    (id, definitions)
}

const INTEGER: Kind = (8, 21, 63, 0x80, 0);
const COUNT: Kind = (8, 21, 63, 0xA0, 0);
const DECIMAL: Kind = (246, 67, 63, 0x80, 30);
const DOUBLE: Kind = (5, 23, 63, 0x80, 31);
const TEXT: Kind = (253, 65_532, 45, 0, 31);
const LONG_TEXT: Kind = (251, u32::MAX, 45, 0, 31);
const BINARY: Kind = (253, 65_535, 63, 0x80, 31);
const LONG_BINARY: Kind = (251, u32::MAX, 63, 0x80, 31);
const DATE_TIME: Kind = (12, 104, 45, 0, 6);
const DATE: Kind = (10, 40, 45, 0, 0);
const TIME: Kind = (11, 68, 45, 0, 6);
const YEAR: Kind = (13, 4, 63, 0xA0, 0);
const BIT: Kind = (16, 64, 63, 0x20, 0);
const JSON: Kind = (245, 4_294_967_292, 45, 0x80, 31);

/// All of it is what MySQL 8.4 sends.
#[test]
fn a_client_is_told_the_types_of_the_parameters() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET NAMES utf8mb4 COLLATE utf8mb4_general_ci");
    client.ok(
        "CREATE TABLE t (id INT PRIMARY KEY, bu BIGINT UNSIGNED, f FLOAT, de DECIMAL(10,2), \
         v VARCHAR(20), vb VARBINARY(20), tx TEXT, bl BLOB, dt DATETIME(3), da DATE, tm TIME, \
         ts TIMESTAMP NULL, y YEAR, j JSON, e ENUM('a','b'), bi BIT(9))",
    );
    let columns = [
        INTEGER,
        COUNT,
        DOUBLE,
        DECIMAL,
        TEXT,
        BINARY,
        LONG_TEXT,
        LONG_BINARY,
        DATE_TIME,
        DATE,
        TIME,
        DATE_TIME,
        YEAR,
        JSON,
        TEXT,
        BIT,
    ];
    let names = [
        "id", "bu", "f", "de", "v", "vb", "tx", "bl", "dt", "da", "tm", "ts", "y", "j", "e", "bi",
    ];
    for (name, kind) in names.into_iter().zip(columns) {
        for sql in [
            format!("SELECT 1 FROM t WHERE {name} = ?"),
            format!("DELETE FROM t WHERE ? < {name}"),
            format!("UPDATE t SET {name} = ?"),
            format!("INSERT INTO t (id, {name}) VALUES (1, ?)")
                .replace("(id, id) VALUES (1, ", "(id) VALUES ("),
        ] {
            assert_eq!(prepare(&mut client, &sql).1, [kind], "{sql}");
        }
    }
    let all = format!("INSERT INTO t VALUES ({})", vec!["?"; 16].join(","));
    assert_eq!(prepare(&mut client, &all).1, columns);

    let cases: &[(&str, &[Kind])] = &[
        ("SELECT id FROM t LIMIT ?, ?", &[COUNT, COUNT]),
        (
            "SELECT id FROM t WHERE v = ? UNION SELECT 1 LIMIT ?",
            &[TEXT, COUNT],
        ),
        (
            "UPDATE t SET v = ? WHERE id = ? LIMIT ?",
            &[TEXT, INTEGER, COUNT],
        ),
        (
            "DELETE FROM t WHERE id IN (?, ?) LIMIT ?",
            &[INTEGER, INTEGER, COUNT],
        ),
        (
            "SELECT 1 FROM t WHERE dt BETWEEN ? AND ?",
            &[DATE_TIME, DATE_TIME],
        ),
        ("SELECT 1 FROM t WHERE (id, v) = (?, ?)", &[INTEGER, TEXT]),
        (
            "SELECT 1 FROM t WHERE v LIKE ? AND ? IS NULL",
            &[TEXT, TEXT],
        ),
        ("SELECT 1 FROM t WHERE ? OR NOT ?", &[INTEGER, INTEGER]),
        ("SELECT 1 FROM t WHERE ?", &[INTEGER]),
        (
            "SELECT id FROM t GROUP BY id HAVING COUNT(*) > ?",
            &[INTEGER],
        ),
        (
            "SELECT ?, ? + ?, ? + 1, ? * 1.5",
            &[TEXT, DOUBLE, DOUBLE, INTEGER, DECIMAL],
        ),
        (
            "SELECT ? = ?, ? = 'a', ? = 1.5, ? = NOW()",
            &[TEXT, TEXT, TEXT, DECIMAL, DATE_TIME],
        ),
        (
            "SELECT IF(?, ?, 1), CONCAT(?, 'a'), LEFT(?, ?)",
            &[INTEGER, INTEGER, TEXT, TEXT, INTEGER],
        ),
        (
            "SELECT CASE id WHEN ? THEN 'x' ELSE ? END FROM t",
            &[INTEGER, TEXT],
        ),
        (
            "SELECT ABS(?), ROUND(?, ?), MOD(?, 3)",
            &[DOUBLE, DECIMAL, INTEGER, INTEGER],
        ),
        (
            "SELECT YEAR(?), DATE(?), TIME_TO_SEC(?)",
            &[DATE_TIME, DATE, TIME],
        ),
        (
            "SELECT dt + INTERVAL ? DAY, ? + INTERVAL ? SECOND FROM t",
            &[INTEGER, DATE_TIME, DECIMAL],
        ),
        (
            "SELECT TIMESTAMPADD(DAY, ?, ?), TIMESTAMPDIFF(DAY, ?, dt) FROM t",
            &[INTEGER, DATE, DATE_TIME],
        ),
        (
            "SELECT CAST(? AS SIGNED), CAST(? AS DATE), CAST(? AS JSON)",
            &[INTEGER, DATE, JSON],
        ),
        (
            "SELECT JSON_SET(j, '$.a', ?), JSON_CONTAINS(j, ?) FROM t",
            &[JSON, TEXT],
        ),
        (
            "SELECT SUM(?), COUNT(?), BIT_AND(?), STD(?)",
            &[DOUBLE, TEXT, BINARY, DECIMAL],
        ),
        (
            "SELECT NTILE(?) OVER (), LAG(v, ?, ?) OVER () FROM t",
            &[INTEGER, INTEGER, TEXT],
        ),
        (
            "INSERT INTO t (id, v) VALUES (-?, ?), (?, CONCAT(?, 'x'))",
            &[INTEGER, TEXT, INTEGER, TEXT],
        ),
        (
            "INSERT INTO t (id, v) SELECT ?, v FROM t WHERE bu = ? UNION SELECT ?, ?",
            &[INTEGER, COUNT, INTEGER, TEXT],
        ),
        (
            "INSERT INTO t (id, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE de = ?, id = id + ?",
            &[INTEGER, TEXT, DECIMAL, INTEGER],
        ),
        (
            "UPDATE t a JOIN t b ON a.id = b.id SET a.de = ?, b.v = ? WHERE a.da > ?",
            &[DECIMAL, TEXT, DATE],
        ),
        (
            "SELECT 1 FROM t WHERE id IN (SELECT id FROM t WHERE v = ?) AND bu > (SELECT ?)",
            &[TEXT, TEXT],
        ),
    ];
    for (sql, kinds) in cases {
        assert_eq!(prepare(&mut client, sql).1, *kinds, "{sql}");
    }

    client.ok("SET NAMES utf8mb4 COLLATE utf8mb4_bin");
    assert_eq!(
        prepare(&mut client, "SELECT ?").1,
        [(253, 65_532, 46, 0, 31)]
    );
}

/// As a plain number it would be before each date, and all rows would go.
#[test]
fn an_integer_parameter_next_to_a_computed_date_is_that_date() {
    let server = server();
    let mut client = connect(&server);
    for sql in [
        "DELETE FROM t WHERE h + INTERVAL 1 DAY > ?",
        "DELETE FROM t WHERE CAST(h AS DATE) > ?",
        "DELETE FROM t WHERE COALESCE(d, h) > ?",
        "DELETE FROM t WHERE +h > ?",
    ] {
        client.ok("DROP TABLE IF EXISTS t");
        client.ok("CREATE TABLE t (id INT PRIMARY KEY, d DATE, h DATETIME)");
        client.ok("INSERT INTO t VALUES (1, NULL, '2024-01-01 10:00:00'), \
             (2, '2024-01-02', '2024-01-02 00:00:00'), (3, NULL, '2024-01-15 11:12:13')");
        let (id, _) = prepare(&mut client, sql);
        for (kind, value) in [
            (8, 20_240_105_i64.to_le_bytes()),
            (5, 20_240_105f64.to_le_bytes()),
        ] {
            let start = [
                &id.to_le_bytes()[..],
                &[0, 1, 0, 0, 0, 0, 1, kind, 0],
                &value,
            ]
            .concat();
            client.command(COM_STMT_EXECUTE, &start);
            let ok = client.recv();
            let deleted = u8::from(kind == 8);
            assert_eq!(ok[..2], [0, deleted], "{sql}");
        }
        let left = client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t");
        assert_eq!(left, "1,2", "{sql}");
    }
}

/// As in MySQL, except that a `DOUBLE` without a fraction is taken: `mysql2` sends all numbers so.
#[test]
fn the_values_of_a_limit() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t (id INT PRIMARY KEY)");
    client.ok("INSERT INTO t VALUES (1), (2), (3)");
    let (id, _) = prepare(&mut client, "SELECT id FROM t ORDER BY id LIMIT ?");
    let mut rows = |kind: [u8; 2], value: &[u8]| {
        let start = [&id.to_le_bytes()[..], &[0, 1, 0, 0, 0, 0, 1], &kind, value].concat();
        client.command(COM_STMT_EXECUTE, &start);
        let first = client.recv();
        if first[0] == 255 {
            let message = String::from_utf8(first[9..].to_vec()).unwrap();
            return Err((u16::from_le_bytes([first[1], first[2]]), message));
        }
        client.recv();
        Ok(std::iter::from_fn(|| Some(client.recv()).filter(|row| row[0] == 0)).count())
    };
    let integer = |n: i64| n.to_le_bytes();
    assert_eq!(rows([8, 0], &integer(2)), Ok(2));
    assert_eq!(rows([8, 0x80], &integer(-1)), Ok(3));
    let message = "signed integer value is out of range in 'mysqld_stmt_execute'".to_owned();
    assert_eq!(rows([8, 0], &integer(-1)), Err((1690, message)));
    assert_eq!(rows([5, 0], &2f64.to_le_bytes()), Ok(2));
    assert_eq!(rows([5, 0], &1.5f64.to_le_bytes()).unwrap_err().0, 1210);
    for (text, count) in [
        ("2", 2),
        ("1abc", 1),
        ("abc", 0),
        ("", 0),
        ("-1", 3),
        ("1.5", 1),
    ] {
        let value = [&[text.len() as u8], text.as_bytes()].concat();
        assert_eq!(rows([253, 0], &value), Ok(count), "{text}");
    }

    client.ok("PREPARE s FROM 'SELECT id FROM t LIMIT ?'");
    for value in ["'1'", "1.0", "1e0"] {
        client.ok(&format!("SET @a = {value}"));
        client.denied("EXECUTE s USING @a", 1210, "Incorrect arguments to EXECUTE");
    }
    client.ok("SET @a = -1");
    let message = "unsigned integer value is out of range in 'EXECUTE'";
    client.denied("EXECUTE s USING @a", 1690, message);
    for (value, rows) in [("NULL", 0), ("2", 2), ("TRUE", 1)] {
        client.ok(&format!("SET @a = {value}"));
        client.query("EXECUTE s USING @a");
        assert_eq!(
            client.cell("SELECT FOUND_ROWS()"),
            rows.to_string(),
            "{value}"
        );
    }
}

/// Sends the contents of one frame of the compressed protocol, packed or as they are.
fn send_frame(client: &mut Client, number: u8, contents: &[u8], packed: bool) {
    let mut body = contents.to_vec();
    if packed {
        // A zlib stream of one block that is not compressed.
        let length = contents.len() as u16;
        body = [
            &[0x78, 0x01, 1][..],
            &length.to_le_bytes(),
            &(!length).to_le_bytes(),
        ]
        .concat();
        body.extend_from_slice(contents);
        let (a, b) = contents.iter().fold((1u32, 0u32), |(a, b), &byte| {
            let a = (a + u32::from(byte)) % 65_521;
            (a, (a + b) % 65_521)
        });
        body.extend((b << 16 | a).to_be_bytes());
    }
    let mut frame = (body.len() as u32).to_le_bytes()[..3].to_vec();
    frame.push(number);
    let length = if packed { contents.len() } else { 0 };
    frame.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
    client.stream.write_all(&[frame, body].concat()).unwrap();
    client.stream.flush().unwrap();
}

/// The number of a frame, whether it was packed, and its contents. `UNCOMPRESS` reads what the zlib
/// of MySQL writes and the other way round.
fn read_frame(client: &mut Client) -> (u8, bool, Vec<u8>) {
    let mut header = [0; 7];
    client.stream.read_exact(&mut header).unwrap();
    let [size, length] =
        [0, 4].map(|at| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], 0]));
    let mut body = vec![0; size as usize];
    client.stream.read_exact(&mut body).unwrap();
    if length != 0 {
        let hex: String = [&length.to_le_bytes()[..], &body]
            .concat()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut session = Session::new();
        let output = session
            .execute_one(&format!("SELECT UNCOMPRESS(x'{hex}')"))
            .unwrap();
        let QueryOutput::Rows { rows, .. } = output else {
            panic!("a SELECT returns rows");
        };
        let Value::Bytes(contents) = &rows[0][0] else {
            panic!("not a zlib stream");
        };
        body = contents.to_vec();
        assert_eq!(body.len(), length as usize);
    }
    (header[3], length != 0, body)
}

fn packet(number: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    rustsql::protocol::write_packet(&mut packet, number, payload).unwrap();
    packet
}

fn query(number: u8, sql: &str) -> Vec<u8> {
    packet(number, &[&[COM_QUERY], sql.as_bytes()].concat())
}

#[test]
fn a_client_can_ask_for_compression() {
    let dir = TempDir::new("compression");
    let (cert, key) = dir.tls_files();
    let config = ServerConfig::new(0, "root", "root", "app").with_tls_files(cert, key);
    let server = LoopbackServer::bind(config).unwrap();
    for tls in [false, true] {
        let connect = || {
            let login = Login::new("root", "root").db("app");
            let login = if tls { login.tls() } else { login };
            let caps = login.caps | CLIENT_COMPRESS;
            login.caps(caps).connect(server.port()).unwrap()
        };
        let mut client = connect();
        for packed in [false, true] {
            // Short packets are sent as they are. The number of the packet in the frame is not
            // looked at.
            send_frame(&mut client, 0, &packet(7, &[COM_PING]), packed);
            let (number, packed, contents) = read_frame(&mut client);
            assert_eq!((number, packed, &contents[3..5]), (1, false, &[8, 0][..]));
        }
        let sql = "SELECT REPEAT('ab', 50000) AS a_value_that_is_worth_the_work";
        let command = query(0, sql);
        // A packet may take several frames.
        send_frame(&mut client, 0, &command[..60], true);
        send_frame(&mut client, 1, &command[60..], false);
        let (number, packed, contents) = read_frame(&mut client);
        assert_eq!((number, packed), (2, true));
        let value = "ab".repeat(50_000);
        assert!(
            contents
                .windows(value.len())
                .any(|part| part == value.as_bytes())
        );
        send_frame(
            &mut client,
            0,
            &query(0, "SHOW STATUS LIKE 'Compression'"),
            false,
        );
        let (_, _, contents) = read_frame(&mut client);
        assert!(contents.windows(3).any(|part| part == b"\x02ON"));

        for (frame, error) in [
            (1, (1156, "Got packets out of order")),
            (0, (1157, "Couldn't uncompress communication packet")),
        ] {
            let mut client = connect();
            if frame == 1 {
                send_frame(&mut client, 1, &query(0, "SELECT 1"), true);
            } else {
                client.stream.write_all(b"\x05\0\0\0\x20\0\0nozip").unwrap();
                client.stream.flush().unwrap();
            }
            let (number, _, contents) = read_frame(&mut client);
            assert_eq!(number, 1 - frame);
            let message = format!("#08S01{}", error.1);
            assert_eq!(
                contents[4..],
                [&[255], &u16::to_le_bytes(error.0)[..], message.as_bytes()].concat()
            );
            assert_eq!(client.stream.read(&mut [0]).unwrap_or(0), 0);
        }
    }
}
