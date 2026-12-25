//! Replays the statements of `tests/data/answers` over the wire and compares every cell and error with
//! what MySQL 8.4 answered. `tools/compare/record.cjs` writes these files.
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::TcpStream;
use std::time::Duration;

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    COM_QUERY, compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_packet,
};
use rustsql::{LoopbackServer, ServerConfig};

const MAX_PACKET: usize = 16 * 1024 * 1024;
/// The character set number of `utf8mb4_0900_ai_ci`, which the literals then have as in MySQL.
const CONNECTION_COLLATION: u8 = 255;

struct Client(TcpStream);

impl Client {
    fn connect(port: u16) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let (_, greeting) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        let version_end = greeting[1..].iter().position(|&b| b == 0).unwrap() + 2;
        let first = version_end + 4;
        let second = first + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[first..first + 8]);
        nonce[8..].copy_from_slice(&greeting[second..second + 12]);

        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_DEPRECATE_EOF;
        let token = compute_caching_sha2_scramble("secret", &nonce);
        let mut login = caps.to_le_bytes().to_vec();
        login.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
        login.push(CONNECTION_COLLATION);
        login.extend_from_slice(&[0; 23]);
        login.extend_from_slice(b"app\0");
        login.push(token.len() as u8);
        login.extend_from_slice(&token);
        login.extend_from_slice(b"appdb\0");
        login.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        login.push(0);
        write_packet(&mut stream, 1, &login).unwrap();
        stream.flush().unwrap();
        let mut client = Self(stream);
        assert_eq!(client.packet(), [0x01, 0x03]);
        assert_eq!(client.packet()[0], 0x00);
        client
    }

    fn packet(&mut self) -> Vec<u8> {
        read_packet(&mut self.0, MAX_PACKET)
            .expect("read")
            .expect("server closed the connection")
            .1
    }

    /// The answer in the form of the files.
    fn answer(&mut self, sql: &str) -> Vec<String> {
        let mut payload = vec![COM_QUERY];
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &payload).unwrap();
        self.0.flush().unwrap();
        let first = self.packet();
        match first[0] {
            0x00 => return Vec::new(),
            0xFF => return vec![error(&first)],
            _ => {}
        }
        let columns = read_lenenc_int(&first, &mut 0).unwrap();
        for _ in 0..columns {
            self.packet();
        }
        let mut rows = Vec::new();
        loop {
            let row = self.packet();
            match row[0] {
                0xFF => return vec![error(&row)],
                0xFE if row.len() < 9 => return rows,
                _ => rows.push(format!("= {}", cells(&row, columns).join(" | "))),
            }
        }
    }
}

fn error(packet: &[u8]) -> String {
    let errno = u16::from_le_bytes([packet[1], packet[2]]);
    let state = String::from_utf8_lossy(&packet[4..9]);
    let mut line = format!("! {errno} {state} ");
    for c in String::from_utf8_lossy(&packet[9..]).chars() {
        if c.is_ascii_control() {
            write!(line, "\\x{:02x}", u32::from(c)).unwrap();
        } else {
            line.push(c);
        }
    }
    line
}

fn cells(row: &[u8], columns: u64) -> Vec<String> {
    let mut pos = 0;
    (0..columns)
        .map(|_| {
            if row[pos] == 0xFB {
                pos += 1;
                return "NULL".to_owned();
            }
            let len = read_lenenc_int(row, &mut pos).unwrap() as usize;
            let bytes = &row[pos..pos + len];
            pos += len;
            match std::str::from_utf8(bytes) {
                Ok(text) if !bytes.iter().any(u8::is_ascii_control) => text.to_owned(),
                _ => {
                    let hex = bytes.iter().fold(String::new(), |mut hex, b| {
                        write!(hex, "{b:02x}").unwrap();
                        hex
                    });
                    format!("x'{hex}'")
                }
            }
        })
        .collect()
}

fn replay(file: &str) {
    let server = LoopbackServer::bind(ServerConfig::new(0, "app", "secret", "appdb")).unwrap();
    let mut client = Client::connect(server.port());
    // The database of `record.cjs`, which some errors name.
    for sql in ["CREATE DATABASE answers", "USE answers"] {
        assert!(client.answer(sql).is_empty(), "{sql}");
    }
    let mut wrong = String::new();
    let mut lines = file
        .lines()
        .filter(|line| !line.starts_with('#'))
        .peekable();
    let mut statements = 0;
    while let Some(sql) = lines.next() {
        let mut expected = Vec::new();
        while let Some(line) = lines.next_if(|line| line.starts_with(['=', '!'])) {
            expected.push(match line.split_once(" in '") {
                // RustSQL's error does not say in which expression.
                Some((message, _)) if line.starts_with("! 1690 ") => message,
                _ => line,
            });
        }
        let got = client.answer(sql);
        if got != expected {
            writeln!(
                wrong,
                "{sql}\n  MySQL   {}\n  RustSQL {}",
                expected.join("\n          "),
                got.join("\n          ")
            )
            .unwrap();
        }
        statements += 1;
    }
    assert!(statements > 10);
    assert!(wrong.is_empty(), "\n{wrong}");
}

macro_rules! answers {
    ($($name:ident)*) => {$(
        #[test]
        fn $name() {
            replay(include_str!(concat!("data/answers/", stringify!($name), ".txt")));
        }
    )*};
}

answers! {
    aggregate_numbers
    between_in_derived_tables
    between_of_two_collations
    binary_numbers
    binary_strings
    bit_literals
    bits_of_subqueries
    collated_numbers
    collations
    collations_of_derived_columns
    converted_strings
    created_decimals
    created_types
    dates_beside_numbers
    decimal_columns
    decimal_indexes
    decimals
    digests
    duplicate_keys
    found_rows
    group_concat
    group_concat_warnings
    gtid_sets
    ids_in_upserts
    index_only_rows
    json_table
    json_values
    keys_in_rollup_having
    last_ids_beside_triggers
    negated_numbers
    nulls_for_required
    nulls_in_upserts
    odbc_escapes
    plus_signs
    regexps
    replaced_rows
    respelled_parents
    semijoin_strings
    settings_out_of_range
    stored_times
    subquery_values
    times_as_numbers
    times_in_choices
    unsigned_numbers
    upserted_rows
    upserted_views
    upserts_beside_triggers
    user_variables
    week_format
    xml
    years_of_dates
    zerofill
}
