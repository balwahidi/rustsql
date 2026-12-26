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
        (
            "SELECT dt AS a FROM t ORDER BY CAST(a AS DATE) IN (?)",
            &[DATE],
        ),
        (
            "SELECT GREATEST(da, da) AS a FROM t HAVING a + INTERVAL 1 DAY NOT IN (?)",
            &[DATE],
        ),
        (
            "SELECT NULLIF(NULLIF(dt, da), +TIMESTAMP(dt)) AS a FROM t ORDER BY a <> ?",
            &[TEXT],
        ),
        (
            "SELECT GREATEST(TIMESTAMP(ts), ?) = ? AS g, COUNT(*) FROM t GROUP BY g",
            &[DATE_TIME, DATE_TIME],
        ),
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

/// The type code and the value of a parameter, from the literal that gives the value.
fn parameter(literal: &str) -> (u8, Vec<u8>) {
    if literal == "NULL" {
        return (6, Vec::new());
    }
    let string = |code: u8, text: &str| (code, [&[text.len() as u8][..], text.as_bytes()].concat());
    let Some((kind, rest)) = literal.split_once('\'') else {
        return match literal {
            _ if literal.ends_with("e0") => {
                (5, literal.parse::<f64>().unwrap().to_le_bytes().into())
            }
            _ if literal.contains('.') => string(246, literal),
            _ => (8, literal.parse::<i64>().unwrap().to_le_bytes().into()),
        };
    };
    let text = rest.strip_suffix('\'').unwrap();
    if kind.is_empty() {
        return string(254, text);
    }
    let parts: Vec<u16> = text
        .split(['-', ' ', ':'])
        .map(|part| part.parse().unwrap())
        .collect();
    let bytes = |parts: &[u16]| parts.iter().map(|&part| part as u8).collect::<Vec<_>>();
    if kind == "TIME" {
        return (11, [&[8, 0, 0, 0, 0, 0][..], &bytes(&parts)].concat());
    }
    let value = [&parts[0].to_le_bytes()[..], &bytes(&parts[1..])].concat();
    let code = if kind == "DATE" { 10 } else { 12 };
    (code, [&[value.len() as u8][..], &value].concat())
}

fn execute_one(client: &mut Client, id: u32, literal: &str) -> Reply {
    execute_params(client, id, &[literal]);
    client.reply().0
}

fn execute_params(client: &mut Client, id: u32, literals: &[&str]) {
    let parameters: Vec<_> = literals.iter().map(|text| parameter(text)).collect();
    let mut execute = [&id.to_le_bytes()[..], &[0, 1, 0, 0, 0]].concat();
    for chunk in parameters.chunks(8) {
        execute.push(
            chunk
                .iter()
                .enumerate()
                .fold(0, |bits, (i, (code, _))| bits | (u8::from(*code == 6) << i)),
        );
    }
    execute.push(1);
    execute.extend(parameters.iter().flat_map(|(code, _)| [*code, 0]));
    execute.extend(parameters.into_iter().flat_map(|(_, value)| value));
    client.command(COM_STMT_EXECUTE, &execute);
}

#[test]
fn prepared_time_in_a_date_choice_compares_as_time() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-01'),(2,NULL)");
    for predicate in [
        "IFNULL(?,d) <> ?",
        "? <> COALESCE(?,d)",
        "(id,IFNULL(?,d)) NOT IN ((NULL,?))",
    ] {
        let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
        for (other, count) in [("TIME'10:00:00'", "2"), ("TIME'11:00:00'", "0")] {
            client.ok("BEGIN");
            execute_params(&mut client, id, &["TIME'10:00:00'", other]);
            let reply = client.reply().0;
            assert!(matches!(reply, Reply::Ok { .. }), "{predicate}: {reply:?}");
            assert_eq!(client.cell("SELECT COUNT(*) FROM t"), count, "{predicate}");
            client.ok("ROLLBACK");
        }
    }
}

#[test]
fn prepared_date_ranges_and_nullif_beside_year_choose_the_right_rows() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-05','2025-01-01'),(2,'2023-12-30','2025-01-02')");
    for predicate in [
        "NULLIF(d,0) > YEAR(dt)",
        "YEAR(dt) < NULLIF(d,0)",
        "NULLIF(dt,0) > YEAR(dt + INTERVAL 1 YEAR)",
    ] {
        client.ok("BEGIN");
        client.ok(&format!("DELETE FROM t WHERE {predicate}"));
        assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "0", "{predicate}");
        client.ok("ROLLBACK");
    }
    let (id, _) = prepare(
        &mut client,
        "DELETE FROM t WHERE d BETWEEN ? AND IF(id < 0,NULLIF(d,?),d)",
    );
    execute_params(&mut client, id, &["20231231e0", "'10:00:00'"]);
    assert!(matches!(client.reply().0, Reply::Ok { .. }));
    assert_eq!(client.cell("SELECT id FROM t"), "2");
}

#[test]
fn a_previous_insert_does_not_make_prepare_a_strict_write() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET NAMES utf8mb4 COLLATE utf8mb4_general_ci");
    client.ok("SET sql_mode='STRICT_TRANS_TABLES'");
    client.ok("CREATE TABLE t(dt DATETIME)");
    client.ok("INSERT INTO t VALUES('2024-01-05')");
    let (_, types) = prepare(&mut client, "SELECT dt BETWEEN ? AND 7 FROM t");
    assert_eq!(types, [DATE_TIME]);
    client.ok("INSERT INTO t VALUES('2024-01-06')");
    let (id, _) = prepare(&mut client, "DELETE FROM t WHERE +dt NOT BETWEEN ? AND 7");
    let reply = execute_one(&mut client, id, "20240105e0");
    assert!(
        matches!(reply, Reply::Err(ServerError(1292, ..))),
        "{reply:?}"
    );
    assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "2");
}

#[test]
fn a_clock_string_beside_a_time_cast_is_not_a_calendar_date() {
    let server = server();
    let mut client = connect(&server);
    for key in ["", ", KEY ((CAST(dt AS TIME)))"] {
        client.ok(&format!(
            "CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME{key})"
        ));
        client.ok("INSERT INTO t VALUES (1,'2024-01-05 12:01:01'),(2,'2024-01-06 12:01:02')");
        for mode in ["STRICT_TRANS_TABLES", ""] {
            client.ok(&format!("SET sql_mode='{mode}'"));
            for (clock, left) in [
                ("'12:01:02'", "2"),
                ("TIME '12:01:02'", "2"),
                ("'01:02:03'", "1,2"),
                ("'12:01:02.5'", "NULL"),
                ("TIME '123:01:02'", "NULL"),
            ] {
                for predicate in [
                    format!("CAST(dt AS TIME) < {clock}"),
                    format!("{clock} > CAST(dt AS TIME)"),
                ] {
                    client.ok("BEGIN");
                    client.ok(&format!("DELETE FROM t WHERE {predicate}"));
                    assert_eq!(
                        client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
                        left,
                        "{predicate}"
                    );
                    client.ok("ROLLBACK");
                }
            }
            for bound in ["'123:01:02'", "'120102'", "'2024-01-05'"] {
                let sql = format!("DELETE FROM t WHERE CAST(dt AS TIME) < {bound}");
                client.command(COM_QUERY, sql.as_bytes());
                assert!(
                    matches!(client.reply().0, Reply::Err(ServerError(1235, ..))),
                    "{sql}"
                );
                assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "2");
            }
        }
        client.ok("DROP TABLE t");
    }
}

#[test]
fn date_writes_require_unambiguous_bounds() {
    let server = server();
    let mut client = connect(&server);
    for key in [
        "",
        ", KEY(dt), KEY(d), KEY ((IFNULL(d,dt))), KEY ((CAST(dt AS TIME)))",
    ] {
        client.ok(&format!(
            "CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME, dt3 DATETIME(3), d DATE{key})"
        ));
        client.ok("INSERT INTO t VALUES (1,'2024-01-05','2024-01-06','2024-01-05')");
        for mode in ["STRICT_TRANS_TABLES", ""] {
            client.ok(&format!("SET sql_mode='{mode}'"));
            for sql in [
                "DELETE FROM t WHERE dt BETWEEN ? AND dt",
                "UPDATE t SET id=2 WHERE dt BETWEEN ? AND dt3",
                "DELETE FROM t WHERE +dt BETWEEN ? AND (SELECT dt)",
                "UPDATE t SET id=2 WHERE (SELECT dt) BETWEEN ? AND +dt3",
                "DELETE FROM t WHERE dt BETWEEN +? AND +dt",
                "UPDATE t SET id=2 WHERE dt BETWEEN (SELECT ?) AND dt3",
                "DELETE FROM t WHERE d BETWEEN ? AND DATE '2024-02-29'",
                "DELETE FROM t WHERE IFNULL(d,dt) >= ?",
                "UPDATE t SET id=2 WHERE ? < COALESCE(dt,d)",
            ] {
                let (id, _) = prepare(&mut client, sql);
                client.ok("BEGIN");
                let reply = execute_one(&mut client, id, "TIME'10:00:00'");
                assert!(
                    matches!(reply, Reply::Err(ServerError(1235, ..))),
                    "{mode} {sql}: {reply:?}"
                );
                assert_eq!(client.cell("SELECT id FROM t"), "1");
                let reply = execute_one(&mut client, id, "DATETIME'2024-01-04 10:00:00'");
                assert!(matches!(reply, Reply::Ok { .. }), "{reply:?}");
                assert_eq!(client.cell("SELECT COUNT(*) FROM t WHERE id=1"), "0");
                client.ok("ROLLBACK");
            }
            for predicate in [
                "d BETWEEN ? AND '10:00:00.5'",
                "d NOT BETWEEN '10:00:00.5' AND ?",
            ] {
                let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
                let reply = execute_one(&mut client, id, "TIME'10:00:00'");
                assert!(
                    matches!(reply, Reply::Err(ServerError(1235, ..))),
                    "{reply:?}"
                );
            }
            client.command(
                COM_QUERY,
                b"DELETE FROM t WHERE CAST(dt AS TIME) < '2024-01-05'",
            );
            assert!(matches!(
                client.reply().0,
                Reply::Err(ServerError(1235, ..))
            ));
            assert_eq!(client.cell("SELECT id FROM t"), "1");
            for (predicate, values) in [
                ("dt NOT BETWEEN ? AND ?", ["'2024-01-06'", "TIME'10:00:00'"]),
                (
                    "+dt BETWEEN +? AND ?",
                    ["TIME'10:00:00'", "DATETIME'2024-02-29 00:00:00'"],
                ),
            ] {
                let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
                execute_params(&mut client, id, &values);
                let reply = client.reply().0;
                assert!(
                    matches!(reply, Reply::Err(ServerError(1235, ..))),
                    "{reply:?}"
                );
                assert_eq!(client.cell("SELECT id FROM t"), "1");
            }
        }
        client.ok("DROP TABLE t");
    }
}

#[test]
fn prepared_date_filters_compare_the_calendar_in_mixed_ranges() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET timestamp=1709294400");
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME, tm TIME)");
    client.ok("INSERT INTO t VALUES (1,'1970-01-02','1970-01-02','10:00:00'),(2,'2024-01-06','2024-01-06','00:00:00')");
    for (predicate, values) in [
        ("d > ?", &["TIME'10:00:00'"][..]),
        (
            "d + INTERVAL 1 DAY BETWEEN ? AND TIME(dt)",
            &["20240105.5e0"],
        ),
        (
            "IF(id>0,d,dt) NOT BETWEEN ? AND CASE d WHEN dt THEN ? ELSE tm END AND id=2",
            &["'2024-01-05'", "'2024-01-05 10:00:00'"],
        ),
    ] {
        client.ok("BEGIN");
        let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
        execute_params(&mut client, id, values);
        let reply = client.reply().0;
        assert!(matches!(reply, Reply::Ok { .. }), "{predicate}: {reply:?}");
        assert_eq!(
            client.cell("SELECT GROUP_CONCAT(id) FROM t"),
            "1",
            "{predicate}"
        );
        client.ok("ROLLBACK");
    }
}

#[test]
fn strict_ranges_and_lists_reject_invalid_conversions_before_deleting() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET sql_mode='STRICT_TRANS_TABLES'");
    client
        .ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME, y YEAR, bi BIGINT, tm TIME)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-06','2024-01-05',2024,-10000,'12:30:00'),(2,'2024-01-05','2024-01-06',2023,1,NULL)");
    let cases: &[(&str, &[&str])] = &[
        ("+dt NOT BETWEEN 20240105e0 AND 7", &[]),
        (
            "d = ? AND y BETWEEN ? AND ?",
            &[
                "DATE'2024-01-06'",
                "'2024-01-05'",
                "DATETIME'2024-01-05 00:00:00'",
            ],
        ),
        ("bi BETWEEN IF(? <= tm,y,bi) AND ?", &["240105.0", "''"]),
        ("dt NOT IN (20240105100000,'10:00')", &[]),
        (
            "IF(dt > ?, tm, ?) = TIME '12:30:00'",
            &["DATETIME'2024-01-05 00:00:00'", "99999999"],
        ),
        ("IF(id=1, dt, d) IN ('2024',dt)", &[]),
        ("IF(id=0,DATE(d),bi) < DATE '1970-01-02'", &[]),
        (
            "(IFNULL(dt,d), ?) < (IF(dt <> ?, ?, dt), ?)",
            &[
                "'2024-01-05 00:00:00'",
                "DATE'2024-01-05'",
                "1e0",
                "DATETIME'2024-01-05 10:00:00'",
            ],
        ),
    ];
    for &(predicate, params) in cases {
        let sql = format!("DELETE FROM t WHERE {predicate}");
        if params.is_empty() {
            client.command(COM_QUERY, sql.as_bytes());
        } else {
            let (id, _) = prepare(&mut client, &sql);
            execute_params(&mut client, id, params);
        }
        let reply = client.reply().0;
        assert!(
            matches!(reply, Reply::Err(ServerError(1292, ..))),
            "{predicate}: {reply:?}"
        );
        assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "2");
    }
}

#[test]
fn strict_mixed_predicates_do_not_skip_failed_conversions() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET sql_mode='STRICT_TRANS_TABLES'");
    client.ok("CREATE TABLE t(id INT PRIMARY KEY,d DATE,dt DATETIME,tm TIME(3),dc DECIMAL(20,3),db DOUBLE,y YEAR)");
    client
        .ok("INSERT INTO t VALUES (1,'2024-01-06','2024-01-05','10:00:00',100000.5,100000.5,2024)");
    let cases: &[(&str, &[&str])] = &[
        (
            "DATE '1970-01-02' >= CASE dt WHEN id THEN ? ELSE dc END",
            &["DATE'2024-01-05'"],
        ),
        (
            "tm NOT IN (20240105000000,20240105100000.5,DATE '2024-01-06')",
            &[],
        ),
        ("? NOT IN (?,dt)", &["TIME'10:00:00'", "'2024'"]),
        (
            "TIME(dt) BETWEEN ? AND ?",
            &["DATETIME'2024-01-05 10:00:00'", "''"],
        ),
        (
            "CASE TIME(dt) WHEN ? THEN db ELSE dt END >= d",
            &["DATETIME'2024-01-06 00:00:00'"],
        ),
        ("id BETWEEN '100000' AND LEAST(y,'x')", &[]),
    ];
    for &(predicate, params) in cases {
        let sql = format!("DELETE FROM t WHERE {predicate}");
        if params.is_empty() {
            client.command(COM_QUERY, sql.as_bytes());
        } else {
            let (id, _) = prepare(&mut client, &sql);
            execute_params(&mut client, id, params);
        }
        let reply = client.reply().0;
        assert!(
            matches!(reply, Reply::Err(ServerError(1292, ..))),
            "{sql}: {reply:?}"
        );
        assert_eq!(client.cell("SELECT id FROM t"), "1");
    }
}

#[test]
fn strict_update_conversions_preserve_every_row_on_error() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET sql_mode='STRICT_TRANS_TABLES'");
    client.ok("CREATE TABLE t(id INT PRIMARY KEY,d DATE,dt DATETIME,tm TIME(3),bi BIGINT,dc DECIMAL(20,3),db DOUBLE,s VARCHAR(8))");
    client.ok("INSERT INTO t VALUES (1,'2024-01-06','2024-01-05','10:00:00',1,2,3,'a'),(2,'2024-01-07','2024-01-06','12:30:00.250',2,3,4,'b')");
    let snapshot = "SELECT GROUP_CONCAT(CONCAT_WS('/',id,d,dt,tm,bi,dc,db,s) ORDER BY id) FROM t";
    let before = client.cell(snapshot);
    let cases: &[(&str, &[&str], u16)] = &[
        ("dt=+NULLIF(tm,?)", &["TIME'10:00:00'"], 1292),
        ("bi=GREATEST(?,d+20240105e0)", &["'2024-01-06'"], 1292),
        ("tm=IF(id=1,d,?)", &["7"], 1292),
        (
            "tm=IF(id=1,GREATEST(d,d)+INTERVAL 1 DAY,?)",
            &["100000.5"],
            1292,
        ),
        (
            "s='hit' WHERE DATE(NULLIF(dt,d)) NOT BETWEEN GREATEST(NULLIF(tm,db),d) AND DATE '2024-02-29'",
            &[],
            1292,
        ),
        ("dc=NULLIF(dt,bi)+INTERVAL 1 DAY", &[], 1366),
        (
            "db=CASE tm WHEN DATE '2023-12-31' THEN TIMESTAMP '2023-12-31 23:59:59' ELSE id END",
            &[],
            1292,
        ),
    ];
    for indexed in [false, true] {
        if indexed {
            client.ok("CREATE INDEX ix ON t(dt,d)");
        }
        for &(assignment, params, code) in cases {
            let sql = format!("UPDATE t SET {assignment}");
            if params.is_empty() {
                client.command(COM_QUERY, sql.as_bytes());
            } else {
                let (id, _) = prepare(&mut client, &sql);
                execute_params(&mut client, id, params);
            }
            let reply = client.reply().0;
            assert!(
                matches!(reply, Reply::Err(ServerError(n,..)) if n==code),
                "{sql}: {reply:?}"
            );
            assert_eq!(client.cell(snapshot), before, "{sql}");
        }
    }
}

#[test]
fn a_time_bound_does_not_extend_a_datetime_range_to_today() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME, dt3 DATETIME(3))");
    client.ok("INSERT INTO t VALUES (1,'2024-01-05',NULL),(2,'2024-01-06','2024-01-05')");
    for target in [
        "IFNULL(dt,NULLIF(dt,dt3))",
        "COALESCE(dt,NULLIF(dt,dt3))",
        "NULLIF(dt,dt3)",
    ] {
        let (id, _) = prepare(
            &mut client,
            &format!("DELETE FROM t WHERE {target} BETWEEN ? AND ?"),
        );
        execute_params(
            &mut client,
            id,
            &["DATETIME'2023-12-31 23:59:59'", "TIME'12:30:00'"],
        );
        assert!(matches!(client.reply().0, Reply::Ok { .. }));
        assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "2", "{target}");
    }
}

#[test]
fn a_fractional_type_beside_year_retypes_a_datetime_in_the_same_tuple() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, tm TIME, y YEAR)");
    client.ok("INSERT INTO t VALUES (1,'-01:00:00',2024),(2,'00:00:00',2023),(3,'01:00:00',2023)");
    for (year, left) in [
        ("2024e0", "3"),
        ("2024.0", "3"),
        ("2024", "1"),
        ("'2024'", "1"),
    ] {
        client.ok("BEGIN");
        let (id, _) = prepare(&mut client, "DELETE FROM t WHERE (tm,y) < (?,?)");
        execute_params(&mut client, id, &["DATETIME'2024-01-06 00:00:00'", year]);
        assert!(matches!(client.reply().0, Reply::Ok { .. }));
        assert_eq!(client.cell("SELECT COUNT(*) FROM t"), left, "{year}");
        client.ok("ROLLBACK");
    }
}

#[test]
fn year_filter_in_a_prepared_delete_with_and_without_an_index() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, y YEAR)");
    client.ok("INSERT INTO t VALUES (1,2024),(2,2023),(3,1970),(4,NULL)");
    for indexed in [false, true] {
        if indexed {
            client.ok("CREATE INDEX iy ON t(y)");
        }
        for predicate in ["y < TIMESTAMP(?)", "DATE(?) > y", "y < CAST(? AS DATETIME)"] {
            client.ok("BEGIN");
            let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
            let reply = execute_one(&mut client, id, "DATE'1970-01-02'");
            assert!(matches!(reply, Reply::Ok { .. }), "{predicate}: {reply:?}");
            assert_eq!(
                client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
                "1,2,4",
                "{predicate}, indexed={indexed}"
            );
            client.ok("ROLLBACK");
        }
        for predicate in ["? > y", "IF(? > y,1,0)", "IF(id > 0,? > y,0)"] {
            client.ok("BEGIN");
            let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
            let reply = execute_one(&mut client, id, "DATETIME'2023-12-31 10:00:00'");
            assert!(matches!(reply, Reply::Ok { .. }), "{predicate}: {reply:?}");
            assert_eq!(
                client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
                "4",
                "{predicate}, indexed={indexed}"
            );
            client.ok("ROLLBACK");
        }
    }
}

#[test]
fn prepared_temporal_predicates_respect_mysql_evaluation_order() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME, ts TIMESTAMP NULL)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-01','2024-01-02','2024-01-03')");
    let cases: &[(&str, &[&str], bool)] = &[
        (
            "IF(id < 0,dt IN (?,?),0)",
            &["1", "DATETIME'2024-02-29 12:30:00'"],
            false,
        ),
        (
            "IF(id > 0,dt IN (?,?),0)",
            &["1", "DATETIME'2024-02-29 12:30:00'"],
            true,
        ),
        (
            "ts = ? AND dt BETWEEN TIMESTAMP '2023-12-31 23:59:59' AND ?",
            &["1", "100000e0"],
            true,
        ),
        (
            "dt BETWEEN TIMESTAMP '2023-12-31 23:59:59' AND ? AND ts = ?",
            &["100000e0", "1"],
            true,
        ),
        ("ts = ? AND dt BETWEEN NULL AND ?", &["1", "100000e0"], true),
        ("ts = ? AND dt = ?", &["1", "100000e0"], false),
        ("dt = ? AND ts = ?", &["100000e0", "1"], true),
        ("(ts,dt) = (?,?)", &["'10:00'", "100000e0"], false),
        ("(dt,ts) = (?,?)", &["100000e0", "'10:00'"], true),
        (
            "TIMESTAMP(dt) = ? AND d = ?",
            &["'2024'", "TIME'00:00:00'"],
            false,
        ),
        (
            "TIMESTAMP(dt) = ? AND d = ?",
            &["'2024'", "DATE'2024-01-01'"],
            true,
        ),
        (
            "id < 0 AND ts IN (?,?)",
            &["1", "DATETIME'2024-02-29 12:30:00'"],
            true,
        ),
        ("id < 0 AND ts = ? AND dt = ?", &["1", "100000e0"], false),
        (
            "ts IN (?, '10:00', ?) AND dt BETWEEN TIMESTAMP '2023-12-31 23:59:59' AND ?",
            &["1", "DATETIME'2024-02-29 12:30:00'", "100000e0"],
            true,
        ),
        (
            "? >= IFNULL(CASE WHEN ? >= ts THEN dt ELSE dt END, DATE(d))",
            &["NULL", "-10000"],
            false,
        ),
    ];
    for &(predicate, params, errors) in cases {
        let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
        execute_params(&mut client, id, params);
        let reply = client.reply().0;
        assert!(
            matches!(
                (&reply, errors),
                (Reply::Ok { .. }, false) | (Reply::Err(ServerError(1292, ..)), true)
            ),
            "{predicate}: {reply:?}"
        );
        assert_eq!(client.cell("SELECT COUNT(*) FROM t"), "1", "{predicate}");
    }
}

#[test]
fn date_string_bounds_survive_reprepare_in_strict_writes() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-06'),(2,NULL)");
    for (range, remaining) in [
        ("dt BETWEEN '20240105' AND ?", "1"),
        ("dt BETWEEN ? AND '20250101'", "0"),
    ] {
        let (id, _) = prepare(
            &mut client,
            &format!("DELETE FROM t WHERE IFNULL({range}, ?)"),
        );
        for fallback in ["1", "1.5", "1e0"] {
            client.ok("BEGIN");
            execute_params(&mut client, id, &["20249999e0", fallback]);
            let reply = client.reply().0;
            let count = if fallback == "1" {
                assert!(
                    matches!(reply, Reply::Err(ServerError(1292, ..))),
                    "{reply:?}"
                );
                "2"
            } else {
                assert!(matches!(reply, Reply::Ok { .. }), "{reply:?}");
                remaining
            };
            assert_eq!(
                client.cell("SELECT COUNT(*) FROM t"),
                count,
                "{range}, {fallback}"
            );
            client.ok("ROLLBACK");
        }
    }
}

#[test]
fn a_datetime_string_in_a_time_case_is_not_a_time_parameter() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(dt DATETIME(3), s TEXT)");
    client.ok("INSERT INTO t VALUES ('2024-01-05 10:00:00.500','keep')");
    for item in [
        "+CAST(20240105100000.5 AS CHAR)",
        "'2024-01-05 10:00:00.500'",
    ] {
        let (id, _) = prepare(
            &mut client,
            &format!("UPDATE t SET s=CASE TIME(dt) WHEN {item} THEN NULL ELSE ? END"),
        );
        let reply = execute_one(&mut client, id, "'keep'");
        assert!(matches!(reply, Reply::Ok { .. }), "{reply:?}");
        assert_eq!(client.cell("SELECT s FROM t"), "keep");
    }
    let (id, _) = prepare(
        &mut client,
        "UPDATE t SET s=CASE TIME(dt) WHEN ? THEN 'hit' ELSE 'miss' END",
    );
    let reply = execute_one(&mut client, id, "'20240105100000.5'");
    assert!(matches!(reply, Reply::Ok { .. }), "{reply:?}");
    assert_eq!(client.cell("SELECT s FROM t"), "hit");
    client.ok("UPDATE t SET s=CASE TIME(dt) WHEN '10:00:00.500' THEN 'time' ELSE 'miss' END");
    assert_eq!(client.cell("SELECT s FROM t"), "time");
}

#[test]
fn strict_prepared_predicates_fail_without_partial_writes() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, dt DATETIME, y YEAR)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-05 12:30:00',2024),(2,'2024-01-06',2024)");
    for (predicate, value) in [
        (
            "id=1 OR dt BETWEEN TIMESTAMP '2024-01-05 10:00:00' AND ?",
            "-10000",
        ),
        ("id=1 OR dt >= ?", "99999999"),
        ("(? >= dt) = NULL", "-10000"),
        ("dt NOT BETWEEN 2024 AND ?", "20240105e0"),
        ("dt NOT BETWEEN ? AND 2024", "20240105e0"),
        ("id=? AND dt BETWEEN 2024 AND dt", "-1"),
        ("CAST(dt AS TIME) IN (?)", "'2024-01-05'"),
        ("TIME(dt) <> ?", "20249999e0"),
        ("? NOT IN (TIME(dt))", "99999999e0"),
        ("TIME(dt) NOT IN (?)", "999999"),
        ("TIME(dt) IN (?, TIME(dt))", "20240106"),
        ("y = ?", "'10:00:00'"),
        ("y IN (?, 20240105, '240105')", "'10:00:00'"),
    ] {
        let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
        let reply = execute_one(&mut client, id, value);
        assert!(
            matches!(reply, Reply::Err(ServerError(1292, ..))),
            "{predicate}: {reply:?}"
        );
        assert_eq!(
            client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
            "1,2"
        );
    }
    for (predicate, value) in [
        ("id < 0 AND dt > ?", "-10000"),
        ("id < 0 AND TIME(dt) <> ?", "99999999e0"),
        ("TIME(dt) IN (?, dt)", "20240106"),
        (
            "NULL >= IFNULL(CASE WHEN ? >= dt THEN dt ELSE dt END, dt)",
            "-10000",
        ),
        ("? NOT BETWEEN y AND NULL", "'100000'"),
        ("y BETWEEN ? AND dt", "DATE'2024-01-05'"),
        ("y > ?", "DATE'2023-12-31'"),
        ("y BETWEEN ? AND 20240105100000", "DATE'1970-01-02'"),
        ("NULLIF(?, TIME(dt)) >= dt", "DATETIME'2024-01-05 12:30:00'"),
    ] {
        let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {predicate}"));
        let reply = execute_one(&mut client, id, value);
        assert!(matches!(reply, Reply::Ok { .. }), "{predicate}: {reply:?}");
        assert_eq!(
            client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
            "1,2",
            "{predicate}"
        );
    }
}

#[test]
fn zero_in_a_prepared_date_update_does_not_erase_rows() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t (id INT PRIMARY KEY, d DATE, KEY(d))");
    client.ok("INSERT INTO t VALUES (1,'2024-01-01'), (2,'2025-03-15'), (3,NULL)");
    for (expr, succeeds) in [
        ("GREATEST(?,d)", true),
        ("GREATEST(d,?)", true),
        ("LEAST(?,d)", false),
        ("COALESCE(?,d)", false),
        ("IFNULL(?,d)", false),
        ("IF(id=2,?,d)", false),
        ("CASE WHEN id=2 THEN ? ELSE d END", false),
    ] {
        let (id, _) = prepare(&mut client, &format!("UPDATE t SET d={expr}"));
        for zero in ["0", "0.0", "0e0"] {
            let reply = execute_one(&mut client, id, zero);
            if succeeds {
                assert!(
                    matches!(reply, Reply::Ok { .. }),
                    "{expr} {zero}: {reply:?}"
                );
            } else {
                // RustSQL rejects zero dates rather than storing MySQL's 0000-00-00.
                assert!(
                    matches!(reply, Reply::Err(ServerError(1292, ..))),
                    "{expr} {zero}: {reply:?}"
                );
            }
            assert_eq!(
                client.cell("SELECT GROUP_CONCAT(IFNULL(d,'NULL') ORDER BY id) FROM t"),
                "2024-01-01,2025-03-15,NULL",
                "{expr} {zero}"
            );
        }
        if succeeds {
            client.ok("SET sql_mode=''");
            for zero in [
                "'0000-00-00'",
                "'0'",
                "0",
                "'0000-00-00'",
                "DATE'2020-01-01'",
                "'100000'",
                "100000.5",
                "'2024-00-00'",
                "20240100",
                "'000000'",
                "'2023-12-31 23:59:59.999999'",
                "'0'",
                "'0000-00-00'",
            ] {
                client.ok("BEGIN");
                let reply = execute_one(&mut client, id, zero);
                assert!(
                    matches!(reply, Reply::Ok { .. }),
                    "{expr} {zero}: {reply:?}"
                );
                // MySQL reads the short string '0' as invalid, not a zero date.
                let expected = if zero == "'0'" {
                    "NULL,NULL,NULL"
                } else {
                    "2024-01-01,2025-03-15,NULL"
                };
                assert_eq!(
                    client.cell("SELECT GROUP_CONCAT(IFNULL(d,'NULL') ORDER BY id) FROM t"),
                    expected,
                    "{expr} {zero}"
                );
                client.ok("ROLLBACK");
            }
            client.ok("BEGIN");
            client.ok("UPDATE t SET d='1970-01-02' WHERE id=2");
            // 100000 means 2010-00-00, which would win for the second row.
            // Reject the unsupported date without overwriting either row.
            assert!(matches!(
                execute_one(&mut client, id, "'100000'"),
                Reply::Err(ServerError(1292, ..))
            ));
            assert_eq!(
                client.cell("SELECT GROUP_CONCAT(IFNULL(d,'NULL') ORDER BY id) FROM t"),
                "2024-01-01,1970-01-02,NULL"
            );
            client.ok("ROLLBACK");
            client.ok("SET sql_mode=DEFAULT");
        }
    }
}

/// A parameter takes the type of its place, unless one of the statement does not take its value.
/// Each parameter here is written as the literal that gives the value to send. The results are
/// those of MySQL 8.4.
#[test]
fn parameters_next_to_dates_and_times() {
    let server = server();
    let mut client = connect(&server);
    client.ok(
        "CREATE TABLE t (id INT PRIMARY KEY, d DATE, dt DATETIME, tm TIME, y YEAR, i INT, \
         bi BIGINT, KEY (d), KEY (dt), KEY (tm), KEY (y), KEY (bi))",
    );
    client.ok("INSERT INTO t VALUES \
         (1,'2024-01-05','2024-01-05 10:00:00','10:00:00',2024,2024,9007199254740992),\
         (2,'2023-12-31','2023-12-31 23:59:59','23:59:59',2023,20240105,9007199254740993),\
         (3,'2024-02-29','2024-02-29 00:00:00','00:00:00',1970,235959,20240105),\
         (4,NULL,NULL,NULL,NULL,NULL,NULL)");
    // Each statement gives one string.
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d BETWEEN -10000 AND ?",
            &["'10:00:00'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d BETWEEN -10000 AND ?",
            &["'24:01:05'"],
            "1,2",
        ),
        (
            "SELECT GROUP_CONCAT(CONCAT_WS(',', IFNULL(d IN (?,?), 'N'), IFNULL(d IN (?,?), 'N')) ORDER BY id) FROM t",
            &["0", "''", "20240105", "''"],
            "0,1,0,0,0,0,N,N",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE ? IN (?, i + ?)",
            &[
                "DATETIME'2024-01-05 00:00:00'",
                "'2024-01-05'",
                "100000.5e0",
            ],
            "1,2,3,4",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d IN (?,?)",
            &["20240105.5e0", "DATETIME'2023-12-31 23:59:59'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE IFNULL(y > ?,?) AND y IS NOT NULL",
            &["1", "1.5e0"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE NULLIF(d,tm)>=?",
            &["20240105.5"],
            "3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE NULLIF(d,0)>=?",
            &["7.0"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(IFNULL(d BETWEEN ? AND TIME '10:00:00','N') ORDER BY id) FROM t",
            &["1e0"],
            "N,N,N,N",
        ),
        (
            "SELECT GROUP_CONCAT(IFNULL(dt BETWEEN ? AND tm,'N') ORDER BY id) FROM t",
            &["20240105.5"],
            "1,0,1,N",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE y BETWEEN ? AND CAST(i AS CHAR)",
            &["TIME'00:00:00'"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(IFNULL(d BETWEEN ? AND 20240105,'N') ORDER BY id) FROM t",
            &["2024"],
            "N,N,0,N",
        ),
        (
            "SELECT GROUP_CONCAT(IFNULL(d BETWEEN '2024-01-05' AND ?,'N') ORDER BY id) FROM t",
            &["2024"],
            "N,0,N,N",
        ),
        (
            "SELECT CAST(? < ? AS CHAR)",
            &["TIME'12:30:00'", "'20240105100000'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d = ?",
            &["'20240105'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d = ?",
            &["20240105"],
            "1",
        ),
        (
            "SELECT CONCAT_WS(',', IFNULL(IFNULL(?, d), 'NULL')) FROM t WHERE id = 1",
            &["'20240106'"],
            "2024-01-06",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE i = ?",
            &["'2024.0'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE i = ?",
            &["TIMESTAMP'2024-01-05 00:00:00'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE y = ?",
            &["'2024:1'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE y = ?",
            &["2024"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE y IN (?)",
            &["DATE'2024-01-05'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE y <=> ?",
            &["TIMESTAMP'2024-01-05 10:00:00'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE ? > y",
            &["TIMESTAMP'2023-12-31 10:00:00'"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(IF(? > y,id,NULL) ORDER BY id) FROM t",
            &["TIMESTAMP'2023-12-31 10:00:00'"],
            "2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d >= ?",
            &["TIME'10:00:00'"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt < ?",
            &["TIME'10:00:00'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE +dt <= ?",
            &["TIME'00:00:00'"],
            "NULL",
        ),
        (
            "SELECT CONCAT_WS(',', IFNULL(? IN (20240105, ?), 'NULL')) FROM t WHERE id = 1",
            &["'2024-01-05'", "'x'"],
            "0",
        ),
        (
            "SELECT CONCAT_WS(',', IFNULL(? IN (?), 'NULL')) FROM t WHERE id = 1",
            &["TIMESTAMP'2024-01-05 00:00:00'", "20240105"],
            "0",
        ),
        (
            "SELECT CONCAT_WS(',', IFNULL(? > ?, 'NULL')) FROM t WHERE id = 1",
            &["DATE'2024-01-05'", "TIME'10:00:00'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d BETWEEN ? AND ?",
            &["1", "'2024-01-06'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d BETWEEN ? AND ?",
            &["1", "DATE'2024-01-06'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt BETWEEN ? AND ?",
            &["1", "DATE'2024-01-06'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt BETWEEN ? AND ?",
            &["1.0", "'2024-01-06'"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt BETWEEN ? AND ?",
            &["20240101", "20240106"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d BETWEEN ? AND ?",
            &["DATE'2024-01-01'", "TIMESTAMP'2024-01-05 00:00:00'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE ? BETWEEN d AND dt",
            &["TIMESTAMP'2024-01-05 05:00:00'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE tm = ? OR d > ?",
            &["DATE'2024-01-05'", "2024"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE tm >= ?",
            &["DATE'2024-01-05'"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE (tm >= ?) AND i <> ?",
            &["20240105100000", "DATE'2024-01-05'"],
            "1,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE (tm <= ?) AND i <> ?",
            &["20240105100000", "DATE'2024-01-05'"],
            "NULL",
        ),
        (
            "SELECT CAST(CAST(? AS TIME) AS CHAR)",
            &["20240105.5"],
            "00:00:00",
        ),
        (
            "SELECT CAST(CAST(? AS TIME) AS CHAR)",
            &["'2024-01-05'"],
            "00:00:00",
        ),
        (
            "SELECT CAST(CAST(? AS TIME) AS CHAR)",
            &["TIME'10:00:00'"],
            "10:00:00",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE tm = ?",
            &["20240105100000"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM (SELECT id, tm AS clock FROM t HAVING clock IN (?, ?)) q",
            &["'20240105100000'", "NULL"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE tm IN (?, ?)",
            &[
                "TIMESTAMP'2023-01-05 10:00:00'",
                "TIMESTAMP'2023-01-05 23:59:59'",
            ],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE NULLIF(dt, tm) + INTERVAL 1 DAY BETWEEN ? AND ?",
            &["1", "TIMESTAMP'2024-01-06 00:00:00'"],
            "2",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE IF(i > 0, NULLIF(dt, 1), d) >= ?",
            &["2024"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt + INTERVAL 1 DAY BETWEEN ? AND ?",
            &["1", "TIMESTAMP'2024-01-06 00:00:00'"],
            "NULL",
        ),
        (
            "SELECT CONCAT_WS(',', IFNULL(HOUR(?), 'NULL'), IFNULL(MINUTE(?), 'NULL'), IFNULL(SECOND(?), 'NULL'), IFNULL(HOUR(?), 'NULL')) FROM t WHERE id = 1",
            &[
                "'10:20:30'",
                "'2024-01-05 10:20:30'",
                "TIME'10:20:30'",
                "20240105",
            ],
            "10,20,30,0",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE bi = ?",
            &["9007199254740992e0"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE (d, 1) IN ((?, 1))",
            &["'2024-01-05'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE dt IN (?, ?)",
            &["'2024-01-05 10:00:00'", "'x'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE d = ? OR dt = ?",
            &["'x'", "'2024-01-05 10:00:00x'"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(CONCAT_WS(',', IFNULL(i = ?, 'NULL'), IFNULL(i >= ?, 'NULL'), IFNULL(i <= ?, 'NULL'), IFNULL(i IN (?), 'NULL'), IFNULL(i IN (?, 1), 'NULL'), IFNULL(i BETWEEN ? AND ?, 'NULL'), IFNULL(i <=> ?, 'NULL'), IFNULL(i <> ?, 'NULL')) ORDER BY id SEPARATOR ';') FROM t WHERE id < 3",
            &[
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "TIMESTAMP'2024-01-05 00:00:00'",
            ],
            "0,0,1,0,0,0,0,1;0,0,1,0,0,0,0,1",
        ),
        (
            "SELECT GROUP_CONCAT(CONCAT_WS(',', IFNULL(i = ?, 'NULL'), IFNULL(i >= ?, 'NULL'), IFNULL(i <= ?, 'NULL'), IFNULL(i IN (?), 'NULL'), IFNULL(i IN (?, 1), 'NULL'), IFNULL(i BETWEEN ? AND ?, 'NULL'), IFNULL(i <=> ?, 'NULL'), IFNULL(i <> ?, 'NULL')) ORDER BY id SEPARATOR ';') FROM t WHERE id < 3",
            &[
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
                "DATE'2024-01-05'",
            ],
            "0,0,1,0,0,0,0,1;1,1,1,1,1,1,1,0",
        ),
        (
            "SELECT GROUP_CONCAT(CONCAT_WS(',', IFNULL(? = ?, 'NULL'), IFNULL(? IN (?), 'NULL'), IFNULL(? < ?, 'NULL'), IFNULL(? >= ?, 'NULL'), IFNULL((?, 1) = (?, 1), 'NULL'), IFNULL(? <=> ?, 'NULL')) ORDER BY id SEPARATOR ';') FROM t WHERE id < 3",
            &[
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
                "TIMESTAMP'2024-01-05 00:00:00'",
                "20240105",
            ],
            "0,0,0,1,0,0;0,0,0,1,0,0",
        ),
        (
            "SELECT GROUP_CONCAT(CONCAT_WS(',', IFNULL(? = ?, 'NULL'), IFNULL(? = ?, 'NULL'), IFNULL(? = ?, 'NULL')) ORDER BY id SEPARATOR ';') FROM t WHERE id < 3",
            &[
                "DATE'2024-01-05'",
                "20240105",
                "DATE'2024-01-05'",
                "'20240105'",
                "DATE'2024-01-05'",
                "20240105.0",
            ],
            "1,1,1;1,1,1",
        ),
    ];
    assert_prepared_strings(&mut client, cases);
}

#[test]
fn retyped_parameters_keep_their_date_context_in_ranges_lists_and_aliases() {
    let server = server();
    let mut client = connect(&server);
    client.ok("SET time_zone='+00:00'");
    client.ok("CREATE TABLE t(id INT PRIMARY KEY,d DATE,dt DATETIME,ts TIMESTAMP NULL,tm TIME,i INT,y YEAR,db DOUBLE,s VARCHAR(40))");
    client.ok("INSERT INTO t VALUES (1,'2024-01-05','2024-01-05','2024-01-05','10:00:00',1,2024,100000,NULL),(2,'2024-01-05','2024-01-06','2024-01-05','10:00:00',2,2023,100000,NULL),(3,'1970-01-02','2024-02-29',NULL,'00:00:00',3,1970,1,'2024-01-05')");
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE NOT (dt BETWEEN s AND ?)",
            &["20240105"],
            "2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE TIMESTAMP(d) BETWEEN +COALESCE(ts,NULLIF(d,dt)) AND ?",
            &["20231231"],
            "3",
        ),
        (
            "SELECT GROUP_CONCAT(IF(y <= ?,id,NULL) ORDER BY id) FROM t",
            &["20240105.0"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE ts <> ? AND CASE WHEN ? IN (TIME '12:30:00',ts,?) THEN dt ELSE d END <=> 20240105",
            &["DATE'2023-12-31'", "20240105e0", "NULL"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE TIMESTAMP(ts) NOT BETWEEN CAST(db AS SIGNED) AND IF(dt NOT IN (DATE '2023-12-31', ?), ?, ts)",
            &["20240106e0", "20240106"],
            "1",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE ? <> NULLIF(-10000, db) AND dt BETWEEN ? AND TIME '00:00:00'",
            &["DATETIME'2024-01-05 10:00:00'", "20240105.5"],
            "1,2,3",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM t WHERE NOT ((GREATEST(COALESCE(d,ts),TIMESTAMP(d)),CASE tm WHEN ? THEN ? ELSE ? END) < (?,IF(i <= '2024-01-05 10:00:00',dt,?)))",
            &["'2024'", "NULL", "99999999", "7", "240105"],
            "NULL",
        ),
        (
            "SELECT GROUP_CONCAT(id ORDER BY id) FROM (SELECT id, ? AS a1, d AS a2 FROM t HAVING a1 >= ?) q",
            &["DATE'2024-01-05'", "DATETIME'2023-12-31 23:59:59'"],
            "1,2,3",
        ),
    ];
    assert_prepared_strings(&mut client, cases);
}

fn assert_prepared_strings(client: &mut Client, cases: &[(&str, &[&str], &str)]) {
    let mut failures = Vec::new();
    for &(sql, literals, expected) in cases {
        let (id, _) = prepare(client, sql);
        execute_params(client, id, literals);
        let first = client.recv();
        assert_eq!(first, [1], "{sql}: {}", String::from_utf8_lossy(&first));
        client.recv();
        let row = client.recv();
        client.recv();
        // A zero byte, the bitmap of the `NULL`s, and the string with its length.
        let got = match row[1] {
            0 => String::from_utf8_lossy(&row[3..]).into_owned(),
            _ => "NULL".to_owned(),
        };
        if got != expected {
            failures.push(format!(
                "{sql} {literals:?}\n  MySQL:   {expected}\n  RustSQL: {got}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn date_text_in_a_reprepared_choice_uses_the_other_branch_precision() {
    let server = server();
    let mut client = connect(&server);
    client.ok("CREATE TABLE t(id INT PRIMARY KEY, d DATE, dt DATETIME(3), s TEXT)");
    client.ok("INSERT INTO t VALUES (1,'2024-01-06','2024-01-05',NULL)");
    for (first, second, expected) in [
        (
            "DATETIME'2024-01-06 00:00:00'",
            "'2024-01-05'",
            "2024-01-05 00:00:00.000",
        ),
        (
            "DATE'2024-01-06'",
            "'2024-01-05'",
            "2024-01-05 00:00:00.000000",
        ),
        (
            "DATETIME'2024-01-06 00:00:00'",
            "'2024-01-05 10:00:00'",
            "2024-01-05 10:00:00.000000",
        ),
    ] {
        let (id, _) = prepare(
            &mut client,
            "UPDATE t SET s=CAST(IF(d >= ?, ?, dt) AS CHAR)",
        );
        execute_params(&mut client, id, &[first, second]);
        assert!(matches!(client.reply().0, Reply::Ok { .. }));
        assert_eq!(client.cell("SELECT s FROM t"), expected);
    }
}

#[test]
fn time_lists_distinguish_wire_times_from_numbers_and_strings() {
    let server = server();
    let mut client = connect(&server);
    for index in ["", ", KEY(tm)"] {
        client.ok(&format!(
            "CREATE TABLE t(id INT PRIMARY KEY,tm TIME{index})"
        ));
        client.ok("INSERT INTO t VALUES(1,'10:00:00'),(2,'00:00:00'),(3,NULL)");
        for (condition, value, remaining) in [
            ("tm IN (?,NULL)", "'20240105100000'", "1,2,3"),
            ("tm IN (?,NULL)", "100000", "1,2,3"),
            ("tm IN (?,NULL)", "TIME'10:00:00'", "2,3"),
            ("tm IN (?,TIME '00:00:00')", "'10:00'", "1,3"),
            ("tm NOT IN (?,TIME '00:00:00')", "'10:00'", "2,3"),
            ("tm IN (?)", "'10:00'", "2,3"),
        ] {
            client.ok("BEGIN");
            let (id, _) = prepare(&mut client, &format!("DELETE FROM t WHERE {condition}"));
            assert!(matches!(
                execute_one(&mut client, id, value),
                Reply::Ok { .. }
            ));
            assert_eq!(
                client.cell("SELECT GROUP_CONCAT(id ORDER BY id) FROM t"),
                remaining,
                "{condition} {value}"
            );
            client.ok("ROLLBACK");
        }
        client.ok("DROP TABLE t");
    }
}
