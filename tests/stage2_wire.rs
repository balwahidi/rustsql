use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CHARSET_BINARY, CHARSET_UTF8MB4_BIN, CLIENT_COMPRESS,
    CLIENT_CONNECT_ATTRS, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF, CLIENT_FOUND_ROWS,
    CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_MULTI_STATEMENTS, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_SESSION_TRACK, CLIENT_SSL, CLIENT_TRANSACTIONS, CLIENT_ZSTD_COMPRESSION_ALGORITHM,
    COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, FIELD_FLAG_BINARY, FIELD_FLAG_NOT_NULL,
    FIELD_FLAG_NUM, FIELD_FLAG_PRI_KEY, SERVER_CAPABILITIES, SERVER_MORE_RESULTS_EXISTS,
    SERVER_STATUS_AUTOCOMMIT, compute_caching_sha2_scramble, read_lenenc_int, read_packet,
    write_lenenc_int, write_packet,
};
use rustsql::{
    LoopbackServer, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING, SERVER_VERSION,
    SERVER_VERSION_COMMENT, ServerConfig,
};

#[derive(Debug)]
struct ParsedGreeting {
    protocol_version: u8,
    server_version: String,
    connection_id: u32,
    nonce: [u8; 20],
    capabilities: u32,
    charset: u8,
    status_flags: u16,
    auth_plugin_name: String,
}

#[derive(Debug, PartialEq, Eq)]
struct WireColumn {
    catalog: String,
    schema: String,
    table: String,
    org_table: String,
    name: String,
    org_name: String,
    charset: u16,
    column_length: u32,
    col_type: u8,
    flags: u16,
    decimals: u8,
}

#[derive(Debug, PartialEq, Eq)]
enum WireResponse {
    Ok {
        affected_rows: u64,
        last_insert_id: u64,
        status_flags: u16,
        warnings: u16,
        info: String,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    ResultSet {
        columns: Vec<WireColumn>,
        rows: Vec<Vec<Option<String>>>,
        packet_count: usize,
        saw_intermediate_eof: bool,
        terminator_len: usize,
    },
}

fn read_nul_str(buf: &[u8], pos: &mut usize) -> String {
    let nul = buf[*pos..].iter().position(|&b| b == 0).unwrap();
    let s = std::str::from_utf8(&buf[*pos..*pos + nul])
        .unwrap()
        .to_owned();
    *pos += nul + 1;
    s
}

fn read_lenenc_str(buf: &[u8], pos: &mut usize) -> String {
    let len = read_lenenc_int(buf, pos).unwrap() as usize;
    let s = std::str::from_utf8(&buf[*pos..*pos + len])
        .unwrap()
        .to_owned();
    *pos += len;
    s
}

fn parse_greeting(payload: &[u8]) -> ParsedGreeting {
    let mut pos = 0;
    let protocol_version = payload[pos];
    pos += 1;
    let server_version = read_nul_str(payload, &mut pos);
    let connection_id = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let mut nonce = [0u8; 20];
    nonce[..8].copy_from_slice(&payload[pos..pos + 8]);
    pos += 8;
    assert_eq!(payload[pos], 0, "filler byte must be 0");
    pos += 1;
    let cap_lo = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let charset = payload[pos];
    pos += 1;
    let status_flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let cap_hi = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let capabilities = u32::from(cap_lo) | (u32::from(cap_hi) << 16);
    let auth_len = payload[pos];
    assert_eq!(auth_len, 21);
    pos += 1;
    assert_eq!(&payload[pos..pos + 10], &[0u8; 10]);
    pos += 10;
    nonce[8..20].copy_from_slice(&payload[pos..pos + 12]);
    pos += 12;
    assert_eq!(payload[pos], 0, "salt part 2 NUL terminator");
    pos += 1;
    let auth_plugin_name = read_nul_str(payload, &mut pos);
    assert_eq!(pos, payload.len());
    ParsedGreeting {
        protocol_version,
        server_version,
        connection_id,
        nonce,
        capabilities,
        charset,
        status_flags,
        auth_plugin_name,
    }
}

fn build_handshake_response(
    caps: u32,
    user: &str,
    auth_token: &[u8],
    database: Option<&str>,
    plugin: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&caps.to_le_bytes());
    buf.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
    buf.push(46); // utf8mb4_bin
    buf.extend_from_slice(&[0u8; 23]);
    buf.extend_from_slice(user.as_bytes());
    buf.push(0);
    if (caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        write_lenenc_int(&mut buf, auth_token.len() as u64);
        buf.extend_from_slice(auth_token);
    } else if (caps & CLIENT_SECURE_CONNECTION) != 0 {
        buf.push(auth_token.len() as u8);
        buf.extend_from_slice(auth_token);
    } else {
        buf.extend_from_slice(auth_token);
        buf.push(0);
    }
    if (caps & CLIENT_CONNECT_WITH_DB) != 0 {
        if let Some(db) = database {
            buf.extend_from_slice(db.as_bytes());
        }
        buf.push(0);
    }
    if (caps & CLIENT_PLUGIN_AUTH) != 0 {
        if let Some(p) = plugin {
            buf.extend_from_slice(p.as_bytes());
        }
        buf.push(0);
    }
    if (caps & CLIENT_CONNECT_ATTRS) != 0 {
        buf.push(0); // 0 bytes of connect attrs
    }
    buf
}

fn parse_err(payload: &[u8]) -> WireResponse {
    assert_eq!(payload[0], 0xFF);
    let errno = u16::from_le_bytes([payload[1], payload[2]]);
    assert_eq!(payload[3], b'#');
    let sqlstate = std::str::from_utf8(&payload[4..9]).unwrap().to_owned();
    let message = std::str::from_utf8(&payload[9..]).unwrap().to_owned();
    WireResponse::Err {
        errno,
        sqlstate,
        message,
    }
}

fn parse_ok(payload: &[u8]) -> WireResponse {
    assert_eq!(payload[0], 0x00);
    let mut pos = 1;
    let affected_rows = read_lenenc_int(payload, &mut pos).unwrap();
    let last_insert_id = read_lenenc_int(payload, &mut pos).unwrap();
    let status_flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let warnings = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let info = std::str::from_utf8(&payload[pos..]).unwrap().to_owned();
    WireResponse::Ok {
        affected_rows,
        last_insert_id,
        status_flags,
        warnings,
        info,
    }
}

fn parse_column_def(payload: &[u8]) -> WireColumn {
    let mut pos = 0;
    let catalog = read_lenenc_str(payload, &mut pos);
    let schema = read_lenenc_str(payload, &mut pos);
    let table = read_lenenc_str(payload, &mut pos);
    let org_table = read_lenenc_str(payload, &mut pos);
    let name = read_lenenc_str(payload, &mut pos);
    let org_name = read_lenenc_str(payload, &mut pos);
    assert_eq!(payload[pos], 0x0C);
    pos += 1;
    let charset = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let column_length = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let col_type = payload[pos];
    pos += 1;
    let flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let decimals = payload[pos];
    pos += 1;
    assert_eq!(&payload[pos..pos + 2], &[0, 0]);
    pos += 2;
    assert_eq!(pos, payload.len());
    WireColumn {
        catalog,
        schema,
        table,
        org_table,
        name,
        org_name,
        charset,
        column_length,
        col_type,
        flags,
        decimals,
    }
}

struct WireClient {
    stream: TcpStream,
    deprecate_eof: bool,
    greeting: ParsedGreeting,
}

impl WireClient {
    fn connect(
        port: u16,
        user: &str,
        password: &str,
        database: Option<&str>,
        client_caps: u32,
    ) -> Result<Self, WireResponse> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let (seq, greeting_bytes) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 0);
        let greeting = parse_greeting(&greeting_bytes);

        let token = compute_caching_sha2_scramble(password, &greeting.nonce);
        let resp = build_handshake_response(
            client_caps,
            user,
            &token,
            database,
            Some(AUTH_PLUGIN_CACHING_SHA2_PASSWORD),
        );
        write_packet(&mut stream, 1, &resp).unwrap();
        stream.flush().unwrap();

        let (seq, pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 2);
        if pkt[0] == 0xFF {
            return Err(parse_err(&pkt));
        }
        assert_eq!(pkt, vec![0x01, 0x03], "expected fast-auth success marker");

        let (seq, final_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 3);
        if final_pkt[0] == 0xFF {
            return Err(parse_err(&final_pkt));
        }
        assert_eq!(final_pkt[0], 0x00, "expected final handshake OK packet");

        Ok(Self {
            stream,
            deprecate_eof: (client_caps & CLIENT_DEPRECATE_EOF) != 0,
            greeting,
        })
    }

    fn send_command(&mut self, cmd: u8, body: &[u8]) -> WireResponse {
        let mut payload = Vec::with_capacity(1 + body.len());
        payload.push(cmd);
        payload.extend_from_slice(body);
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);

        match first[0] {
            0x00 => parse_ok(&first),
            0xFF => parse_err(&first),
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut packet_count = 1usize;
                let mut expected_seq = 2u8;

                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (s, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    assert_eq!(s, expected_seq);
                    expected_seq = expected_seq.wrapping_add(1);
                    packet_count += 1;
                    columns.push(parse_column_def(&col_pkt));
                }

                let mut saw_intermediate_eof = false;
                if !self.deprecate_eof {
                    let (s, eof_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    assert_eq!(s, expected_seq);
                    expected_seq = expected_seq.wrapping_add(1);
                    packet_count += 1;
                    assert_eq!(eof_pkt[0], 0xFE);
                    assert_eq!(eof_pkt.len(), 5);
                    saw_intermediate_eof = true;
                }

                let mut rows = Vec::new();
                let terminator_len;
                loop {
                    let (s, row_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    assert_eq!(s, expected_seq);
                    expected_seq = expected_seq.wrapping_add(1);
                    packet_count += 1;

                    if row_pkt.first() == Some(&0xFE) && row_pkt.len() < 9 {
                        terminator_len = row_pkt.len();
                        break;
                    }

                    let mut rpos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if row_pkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            row.push(Some(read_lenenc_str(&row_pkt, &mut rpos)));
                        }
                    }
                    assert_eq!(rpos, row_pkt.len());
                    rows.push(row);
                }

                WireResponse::ResultSet {
                    columns,
                    rows,
                    packet_count,
                    saw_intermediate_eof,
                    terminator_len,
                }
            }
        }
    }

    fn query(&mut self, sql: &str) -> WireResponse {
        self.send_command(COM_QUERY, sql.as_bytes())
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

fn default_client_caps(found_rows: bool, deprecate_eof: bool) -> u32 {
    let mut caps = CLIENT_LONG_PASSWORD
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_CONNECT_ATTRS
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
    if found_rows {
        caps |= CLIENT_FOUND_ROWS;
    }
    if deprecate_eof {
        caps |= CLIENT_DEPRECATE_EOF;
    }
    caps
}

#[test]
fn wire_handshake_first_script_failures_and_reconnect() {
    let secret = "stage2-super-secret-pw-991";
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", secret, "lab_db")).unwrap();
    let port = server.port();

    let mut c1 = WireClient::connect(
        port,
        "lab",
        secret,
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .expect("handshake succeeds");

    // Verify HandshakeV10 fields.
    assert_eq!(c1.greeting.protocol_version, 10);
    assert_eq!(c1.greeting.server_version, SERVER_VERSION);
    assert_eq!(c1.greeting.connection_id, 1);
    assert_eq!(c1.greeting.charset, 255);
    assert_eq!(c1.greeting.status_flags, SERVER_STATUS_AUTOCOMMIT);
    assert_eq!(c1.greeting.capabilities, SERVER_CAPABILITIES);
    assert_eq!(
        c1.greeting.auth_plugin_name,
        AUTH_PLUGIN_CACHING_SHA2_PASSWORD
    );
    assert!(
        c1.greeting
            .nonce
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b))
    );

    // 1. SELECT 1 with column metadata check.
    let WireResponse::ResultSet { columns, rows, .. } = c1.query("SELECT 1;") else {
        panic!("expected resultset");
    };
    assert_eq!(columns.len(), 1);
    assert_eq!(columns[0].catalog, "def");
    assert_eq!(columns[0].schema, "");
    assert_eq!(columns[0].table, "");
    assert_eq!(columns[0].name, "1");
    assert_eq!(columns[0].charset, CHARSET_BINARY);
    assert_eq!(columns[0].column_length, 20);
    assert_eq!(columns[0].col_type, MYSQL_TYPE_LONGLONG);
    assert_eq!(columns[0].flags, FIELD_FLAG_NOT_NULL | FIELD_FLAG_NUM);
    assert_eq!(rows, vec![vec![Some("1".to_owned())]]);

    // 2..8. Rest of FIRST.md acceptance script.
    assert!(matches!(
        c1.query(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);"
        ),
        WireResponse::Ok {
            affected_rows: 0,
            ..
        }
    ));
    assert!(matches!(
        c1.query("INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);"),
        WireResponse::Ok {
            affected_rows: 1,
            ..
        }
    ));
    assert!(matches!(
        c1.query("INSERT INTO stock (id, item, qty) VALUES (2, 'Tea', 5);"),
        WireResponse::Ok {
            affected_rows: 1,
            ..
        }
    ));
    assert_eq!(
        c1.query("UPDATE stock SET qty = qty - 3 WHERE id = 1;"),
        WireResponse::Ok {
            affected_rows: 1,
            last_insert_id: 0,
            status_flags: SERVER_STATUS_AUTOCOMMIT,
            warnings: 0,
            info: "Rows matched: 1  Changed: 1  Warnings: 0".to_owned(),
        }
    );

    let WireResponse::ResultSet { columns, rows, .. } =
        c1.query("SELECT item, qty FROM stock WHERE id = 1;")
    else {
        panic!("expected resultset");
    };
    assert_eq!(columns.len(), 2);
    assert_eq!(columns[0].schema, "lab_db");
    assert_eq!(columns[0].table, "stock");
    assert_eq!(columns[0].name, "item");
    assert_eq!(columns[0].col_type, MYSQL_TYPE_VAR_STRING);
    assert_eq!(columns[0].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(columns[0].column_length, 256);
    assert_eq!(columns[0].flags, FIELD_FLAG_NOT_NULL | FIELD_FLAG_BINARY);
    assert_eq!(columns[1].schema, "lab_db");
    assert_eq!(columns[1].table, "stock");
    assert_eq!(columns[1].name, "qty");
    assert_eq!(columns[1].col_type, MYSQL_TYPE_LONG);
    assert_eq!(columns[1].charset, CHARSET_BINARY);
    assert_eq!(columns[1].column_length, 11);
    assert_eq!(columns[1].flags, FIELD_FLAG_NOT_NULL | FIELD_FLAG_NUM);
    assert_eq!(
        rows,
        vec![vec![Some("Coffee".to_owned()), Some("7".to_owned())]]
    );

    assert!(matches!(
        c1.query("DELETE FROM stock WHERE id = 2;"),
        WireResponse::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // Empty SELECT must preserve both column definitions.
    let WireResponse::ResultSet { columns, rows, .. } =
        c1.query("SELECT item, qty FROM stock WHERE id = 2;")
    else {
        panic!("expected empty resultset");
    };
    assert_eq!(columns.len(), 2);
    assert_eq!(columns[0].name, "item");
    assert_eq!(columns[1].name, "qty");
    assert!(rows.is_empty());

    // All 4 FIRST.md failure statements.
    assert!(matches!(
        c1.query("INSERT INTO stock (id, item, qty) VALUES (1, 'Duplicate', 99);"),
        WireResponse::Err {
            errno: 1062,
            ref sqlstate,
            ..
        } if sqlstate == "23000"
    ));
    // SHOW WARNINGS captures the last error, then clears after clean query.
    let WireResponse::ResultSet { columns, rows, .. } = c1.query("SHOW WARNINGS") else {
        panic!("expected SHOW WARNINGS resultset");
    };
    assert_eq!(columns.len(), 3);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_deref(), Some("Error"));
    assert_eq!(rows[0][1].as_deref(), Some("1062"));

    assert!(matches!(
        c1.query("UPDATE stock SET qty = 2147483648 WHERE id = 1;"),
        WireResponse::Err {
            errno: 1264,
            ref sqlstate,
            ..
        } if sqlstate == "22003"
    ));
    assert!(matches!(
        c1.query("SELECT missing FROM stock WHERE id = 1;"),
        WireResponse::Err {
            errno: 1054,
            ref sqlstate,
            ..
        } if sqlstate == "42S22"
    ));
    assert!(matches!(
        c1.query("DELETE FROM stock WHERE id = 1 unexpected;"),
        WireResponse::Err {
            errno: 1064,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));

    // Clean execution clears SHOW WARNINGS.
    assert!(matches!(
        c1.query("SELECT 1"),
        WireResponse::ResultSet { .. }
    ));
    let WireResponse::ResultSet { rows, .. } = c1.query("SHOW WARNINGS") else {
        panic!("expected SHOW WARNINGS");
    };
    assert!(rows.is_empty());

    c1.quit();

    // Second connection sees committed Coffee / 7 via SharedCatalog.
    let mut c2 = WireClient::connect(
        port,
        "lab",
        secret,
        Some("lab_db"),
        default_client_caps(true, false),
    )
    .expect("reconnect succeeds");
    assert_eq!(c2.greeting.connection_id, 2);

    let WireResponse::ResultSet { columns, rows, .. } =
        c2.query("SELECT id, item, qty FROM stock ORDER BY id")
    else {
        panic!("expected reconnect rows");
    };
    assert_eq!(
        columns[0].flags,
        FIELD_FLAG_NOT_NULL | FIELD_FLAG_PRI_KEY | FIELD_FLAG_NUM
    );
    assert_eq!(
        rows,
        vec![vec![
            Some("1".to_owned()),
            Some("Coffee".to_owned()),
            Some("7".to_owned()),
        ]]
    );

    // SHOW CREATE TABLE returns valid DDL.
    let WireResponse::ResultSet { columns, rows, .. } = c2.query("SHOW CREATE TABLE stock") else {
        panic!("expected SHOW CREATE TABLE resultset");
    };
    assert_eq!(columns[0].name, "Table");
    assert_eq!(columns[1].name, "Create Table");
    assert_eq!(rows[0][0].as_deref(), Some("stock"));
    let ddl = rows[0][1].as_deref().unwrap();
    assert!(ddl.contains("CREATE TABLE `stock`"));
    assert!(ddl.contains("PRIMARY KEY (`id`)"));

    c2.quit();

    // Verify telemetry never leaks password bytes.
    let snap = server.telemetry().snapshot();
    let dbg = format!("{snap:?}");
    assert!(!dbg.contains(secret), "password leaked into telemetry!");
    assert_eq!(snap.total_connections, 2);
    assert_eq!(snap.rejected_connections, 0);
}

#[test]
fn wire_auth_switch_and_bad_credentials_and_empty_password_rejected() {
    // Server must refuse empty password / username / database at startup.
    assert!(LoopbackServer::bind(ServerConfig::new(0, "lab", "", "lab_db")).is_err());
    assert!(LoopbackServer::bind(ServerConfig::new(0, "", "pw", "lab_db")).is_err());
    assert!(LoopbackServer::bind(ServerConfig::new(0, "lab", "pw", "")).is_err());

    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "correct-pw", "lab_db")).unwrap();
    let port = server.port();

    // Wrong password -> 1045 / 28000.
    let err = WireClient::connect(
        port,
        "lab",
        "wrong-pw",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .err()
    .expect("wrong password must fail");
    assert!(matches!(
        err,
        WireResponse::Err {
            errno: 1045,
            ref sqlstate,
            ..
        } if sqlstate == "28000"
    ));

    // Wrong username -> 1045 / 28000.
    let err = WireClient::connect(
        port,
        "intruder",
        "correct-pw",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .err()
    .expect("wrong user must fail");
    assert!(matches!(
        err,
        WireResponse::Err {
            errno: 1045,
            ref sqlstate,
            ..
        } if sqlstate == "28000"
    ));

    // AuthSwitchRequest flow when client advertises mysql_native_password initially.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (seq, greeting_bytes) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(seq, 0);
    let greeting = parse_greeting(&greeting_bytes);

    let init_resp = build_handshake_response(
        default_client_caps(false, true),
        "lab",
        &[0xAA; 20],
        Some("lab_db"),
        Some("mysql_native_password"),
    );
    write_packet(&mut stream, 1, &init_resp).unwrap();
    stream.flush().unwrap();

    // Server sends AuthSwitchRequest (0xFE + "caching_sha2_password\0" + 20-byte nonce + \0).
    let (seq, switch_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(seq, 2);
    assert_eq!(switch_pkt[0], 0xFE);
    let mut pos = 1;
    let plugin = read_nul_str(&switch_pkt, &mut pos);
    assert_eq!(plugin, AUTH_PLUGIN_CACHING_SHA2_PASSWORD);
    assert_eq!(&switch_pkt[pos..pos + 20], &greeting.nonce);

    let sha2_token = compute_caching_sha2_scramble("correct-pw", &greeting.nonce);
    write_packet(&mut stream, 3, &sha2_token).unwrap();
    stream.flush().unwrap();

    let (seq, more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(seq, 4);
    assert_eq!(more, vec![0x01, 0x03]);
    let (seq, ok) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
    assert_eq!(seq, 5);
    assert_eq!(ok[0], 0x00);

    // Send COM_QUIT cleanly.
    write_packet(&mut stream, 0, &[COM_QUIT]).unwrap();
}

#[test]
fn wire_rejects_unsupported_capabilities_and_commands_cleanly() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "pw123", "lab_db")).unwrap();
    let port = server.port();

    // Test every transport-breaking rejected capability flag (including 32-byte SSLRequest).
    for &(bad_flag, expected_name) in &[
        (CLIENT_SSL, "SSL"),
        (CLIENT_COMPRESS, "COMPRESS"),
        (
            CLIENT_ZSTD_COMPRESSION_ALGORITHM,
            "ZSTD_COMPRESSION_ALGORITHM",
        ),
    ] {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();

        let caps = default_client_caps(false, true) | bad_flag;
        let payload = if bad_flag == CLIENT_SSL {
            // Real clients send a 32-byte SSLRequest packet with no username/auth.
            let mut b = Vec::with_capacity(32);
            b.extend_from_slice(&caps.to_le_bytes());
            b.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
            b.push(46);
            b.extend_from_slice(&[0u8; 23]);
            b
        } else {
            build_handshake_response(caps, "lab", &[0u8; 32], Some("lab_db"), None)
        };
        write_packet(&mut stream, 1, &payload).unwrap();
        stream.flush().unwrap();

        let (seq, err_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 2);
        let WireResponse::Err {
            errno,
            sqlstate,
            message,
        } = parse_err(&err_pkt)
        else {
            panic!("expected ERR packet");
        };
        assert_eq!(errno, 1235);
        assert_eq!(sqlstate, "42000");
        assert!(
            message.contains(expected_name),
            "expected '{expected_name}' in error message, got: {message}"
        );
    }

    // 1. Unnegotiated client (no CLIENT_MULTI_STATEMENTS) keeps negotiated bit cleared and
    // strictly rejects multi-statement COM_QUERY payloads with 1064 / 42000 (SQLi defense).
    let mut single_client = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .unwrap();
    assert!(matches!(
        single_client.query("SELECT 1; SELECT 2;"),
        WireResponse::Err {
            errno: 1064,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));
    let snap = server.telemetry().snapshot();
    let single_entry = snap.connections.last().unwrap();
    assert_eq!(
        single_entry.client_capabilities & CLIENT_MULTI_STATEMENTS,
        0
    );
    assert_eq!(
        single_entry.negotiated_capabilities & CLIENT_MULTI_STATEMENTS,
        0
    );
    single_client.quit();

    // 2. Negotiated client (with CLIENT_MULTI_STATEMENTS) receives both resultsets with
    // continuous wrapping sequence numbers and SERVER_MORE_RESULTS_EXISTS on the first terminator.
    let mut multi_client = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true) | CLIENT_MULTI_STATEMENTS,
    )
    .unwrap();
    let mut cmd = vec![COM_QUERY];
    cmd.extend_from_slice(b"SELECT 1; SELECT 2;");
    write_packet(&mut multi_client.stream, 0, &cmd).unwrap();
    multi_client.stream.flush().unwrap();
    let mut expected_seq = 1u8;
    let mut read_next_rs = |expected_val: &str| -> u16 {
        let (s, cnt_pkt) = read_packet(&mut multi_client.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(s, expected_seq);
        expected_seq = expected_seq.wrapping_add(1);
        let mut p = 0;
        assert_eq!(read_lenenc_int(&cnt_pkt, &mut p).unwrap(), 1);
        let (s, _col_pkt) = read_packet(&mut multi_client.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(s, expected_seq);
        expected_seq = expected_seq.wrapping_add(1);
        let (s, row_pkt) = read_packet(&mut multi_client.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(s, expected_seq);
        expected_seq = expected_seq.wrapping_add(1);
        let mut rp = 0;
        assert_eq!(read_lenenc_str(&row_pkt, &mut rp), expected_val);
        let (s, term_pkt) = read_packet(&mut multi_client.stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(s, expected_seq);
        expected_seq = expected_seq.wrapping_add(1);
        assert_eq!(term_pkt[0], 0xFE);
        // DEPRECATE_EOF OK terminator: [0xFE][0x00][0x00][status:2][warnings:2].
        u16::from_le_bytes([term_pkt[3], term_pkt[4]])
    };
    let st1 = read_next_rs("1");
    let st2 = read_next_rs("2");
    assert_ne!(st1 & SERVER_MORE_RESULTS_EXISTS, 0);
    assert_eq!(st2 & SERVER_MORE_RESULTS_EXISTS, 0);
    let snap2 = server.telemetry().snapshot();
    let multi_entry = snap2.connections.last().unwrap();
    assert_ne!(multi_entry.client_capabilities & CLIENT_MULTI_STATEMENTS, 0);
    assert_ne!(
        multi_entry.negotiated_capabilities & CLIENT_MULTI_STATEMENTS,
        0
    );
    multi_client.quit();

    // Valid connection: COM_PING, COM_INIT_DB, USE, and unsupported command keep session alive.
    let mut client = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .unwrap();

    assert!(matches!(
        client.send_command(COM_PING, &[]),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        client.send_command(COM_INIT_DB, b"lab_db"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        client.send_command(COM_INIT_DB, b"missing_db"),
        WireResponse::Err {
            errno: 1049,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));
    assert!(matches!(
        client.query("USE lab_db"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        client.query("USE unknown_db"),
        WireResponse::Err {
            errno: 1049,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));

    // Stage 7: 0x16 (COM_STMT_PREPARE) is now supported; test genuinely unsupported 0x04 (COM_FIELD_LIST) -> 1235/42000, connection stays alive!
    assert!(matches!(
        client.send_command(0x04, b"stock\0"),
        WireResponse::Err {
            errno: 1235,
            ref sqlstate,
            ref message,
        } if sqlstate == "42000" && message.contains("0x04")
    ));
    assert!(matches!(
        client.query("SELECT 1"),
        WireResponse::ResultSet { .. }
    ));

    client.quit();
}

#[test]
fn wire_found_rows_and_deprecate_eof_negotiation() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "pw123", "lab_db")).unwrap();
    let port = server.port();

    // Connection 1: FOUND_ROWS = 0, DEPRECATE_EOF = 0 (classic 5-byte EOF packets).
    let mut c_cli = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, false),
    )
    .unwrap();

    // SELECT 1 with DEPRECATE_EOF=0 -> [count, col_def, 5-byte EOF, row, 5-byte EOF] = 5 packets.
    let WireResponse::ResultSet {
        packet_count,
        saw_intermediate_eof,
        terminator_len,
        ..
    } = c_cli.query("SELECT 1")
    else {
        panic!("expected resultset");
    };
    assert_eq!(packet_count, 5);
    assert!(saw_intermediate_eof);
    assert_eq!(terminator_len, 5);

    c_cli.query("CREATE TABLE items (id INT PRIMARY KEY, qty INT NOT NULL)");
    c_cli.query("INSERT INTO items (id, qty) VALUES (1, 10)");

    // No-op UPDATE with FOUND_ROWS=0 -> affected_rows = 0.
    let WireResponse::Ok {
        affected_rows,
        info,
        ..
    } = c_cli.query("UPDATE items SET qty = qty WHERE id = 1")
    else {
        panic!("expected OK");
    };
    assert_eq!(affected_rows, 0);
    assert_eq!(info, "Rows matched: 1  Changed: 0  Warnings: 0");
    c_cli.quit();

    // Connection 2: FOUND_ROWS = 1, DEPRECATE_EOF = 1 (7-byte 0xFE OK terminator, no mid EOF).
    let mut c_driver = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(true, true),
    )
    .unwrap();

    // SELECT 1 with DEPRECATE_EOF=1 -> [count, col_def, row, 7-byte 0xFE OK] = 4 packets.
    let WireResponse::ResultSet {
        packet_count,
        saw_intermediate_eof,
        terminator_len,
        ..
    } = c_driver.query("SELECT 1")
    else {
        panic!("expected resultset");
    };
    assert_eq!(packet_count, 4);
    assert!(!saw_intermediate_eof);
    assert_eq!(terminator_len, 7);

    // No-op UPDATE with FOUND_ROWS=1 -> affected_rows = 1.
    let WireResponse::Ok {
        affected_rows,
        info,
        ..
    } = c_driver.query("UPDATE items SET qty = qty WHERE id = 1")
    else {
        panic!("expected OK");
    };
    assert_eq!(affected_rows, 1);
    assert_eq!(info, "Rows matched: 1  Changed: 0  Warnings: 0");
    c_driver.quit();

    // Connection 3: client sets CLIENT_SESSION_TRACK (as Oracle mysql.exe 8.4.9 does) ->
    // OK.info is length-encoded so libmysqlclient does not swallow the first character 'R'.
    let mut c_track = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true) | CLIENT_SESSION_TRACK,
    )
    .unwrap();
    let WireResponse::Ok {
        affected_rows,
        info,
        ..
    } = c_track.query("UPDATE items SET qty = qty WHERE id = 1")
    else {
        panic!("expected OK");
    };
    assert_eq!(affected_rows, 0);
    let info_bytes = info.as_bytes();
    let expected_info = "Rows matched: 1  Changed: 0  Warnings: 0";
    assert_eq!(info_bytes[0] as usize, expected_info.len());
    assert_eq!(&info_bytes[1..], expected_info.as_bytes());
    c_track.quit();
}

#[test]
fn wire_startup_session_queries_and_strict_mode_rejections() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "pw123", "lab_db")).unwrap();
    let port = server.port();

    let mut c = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(true, true),
    )
    .unwrap();

    // Exact Wave A E01 mysql.exe & mysql2 startup sequence.
    let WireResponse::ResultSet { columns, rows, .. } = c.query("select @@version_comment limit 1")
    else {
        panic!("expected version_comment");
    };
    assert_eq!(columns[0].name, "@@version_comment");
    assert_eq!(rows, vec![vec![Some(SERVER_VERSION_COMMENT.to_owned())]]);

    assert!(matches!(
        c.query("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET SESSION time_zone = '+00:00'"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET SESSION time_zone = 'UTC'"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET NAMES utf8mb4 COLLATE utf8mb4_bin"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        WireResponse::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET SESSION autocommit = 1"),
        WireResponse::Ok { .. }
    ));

    let WireResponse::ResultSet { columns, rows, .. } = c.query(
        "SELECT @@sql_mode, @@time_zone, @@character_set_connection, @@collation_connection, \
         @@transaction_isolation, @@autocommit, @@default_storage_engine",
    ) else {
        panic!("expected 7 session vars");
    };
    assert_eq!(columns.len(), 7);
    assert_eq!(
        rows,
        vec![vec![
            Some("STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION".to_owned()),
            Some("+00:00".to_owned()),
            Some("utf8mb4".to_owned()),
            Some("utf8mb4_bin".to_owned()),
            Some("REPEATABLE-READ".to_owned()),
            Some("1".to_owned()),
            Some("RustSQL".to_owned()),
        ]]
    );

    let WireResponse::ResultSet { rows, .. } = c.query("SELECT @@version, @@port") else {
        panic!("expected version/port");
    };
    assert_eq!(
        rows,
        vec![vec![
            Some(SERVER_VERSION.to_owned()),
            Some(port.to_string())
        ]]
    );

    // mysql2 3.27.0 automatically queries @@character_set_client after SET NAMES.
    let WireResponse::ResultSet { rows, .. } =
        c.query("SELECT @@character_set_client, @@character_set_results")
    else {
        panic!("expected client/results charsets");
    };
    assert_eq!(
        rows,
        vec![vec![Some("utf8mb4".to_owned()), Some("utf8mb4".to_owned())]]
    );

    // Enabling NO_BACKSLASH_ESCAPES takes real semantic effect!
    assert!(matches!(
        c.query(
            "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_BACKSLASH_ESCAPES'"
        ),
        WireResponse::Ok { .. }
    ));
    let WireResponse::ResultSet { rows, .. } = c.query(r"SELECT 'abc\'") else {
        panic!("expected literal backslash string");
    };
    assert_eq!(rows, vec![vec![Some(r"abc\".to_owned())]]);

    // Semantic-changing unsupported settings MUST fail explicitly (never silently ignored).
    for bad_sql in [
        "SET SESSION sql_mode = 'ANSI_QUOTES'",
        "SET SESSION sql_mode = 'STRICT_ALL_TABLES,REAL_AS_FLOAT'",
        "SET SESSION sql_mode = ''",
        "SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION'",
        "SET SESSION time_zone = '+02:00'",
        "SET NAMES latin1",
        "SET NAMES utf8mb4 COLLATE utf8mb4_bogus_ci",
        "SET SESSION TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
        "SET SESSION autocommit = 2",
        "SET SESSION autocommit = 'bogus'",
    ] {
        assert!(
            matches!(
                c.query(bad_sql),
                WireResponse::Err {
                    errno: 1231,
                    ref sqlstate,
                    ..
                } if sqlstate == "42000"
            ),
            "expected 1231/42000 for {bad_sql}"
        );
    }

    c.quit();

    // Telemetry records startup queries and negotiated capability masks cleanly.
    let snap = server.telemetry().snapshot();
    assert_eq!(snap.connections.len(), 1);
    let entry = &snap.connections[0];
    assert_eq!(entry.offered_capabilities, SERVER_CAPABILITIES);
    assert!(
        entry
            .startup_queries
            .iter()
            .any(|q| q.eq_ignore_ascii_case("select @@version_comment limit 1"))
    );
    assert!(
        entry
            .startup_queries
            .iter()
            .any(|q| q.starts_with("SET SESSION sql_mode"))
    );
}

#[test]
fn wire_enforces_max_connections_and_max_packet_bytes() {
    let config = ServerConfig::new(0, "lab", "pw123", "lab_db")
        .with_max_connections(2)
        .with_max_packet_bytes(256);
    let server = LoopbackServer::bind(config).unwrap();
    let port = server.port();

    let c1 = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .unwrap();
    let mut c2 = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .unwrap();

    // 3rd concurrent connection exceeds max_connections=2 -> ERR 1040/08004 immediately on seq 0.
    let mut s3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (seq, pkt) = read_packet(&mut s3, 1024).unwrap().unwrap();
    assert_eq!(seq, 0);
    assert!(matches!(
        parse_err(&pkt),
        WireResponse::Err {
            errno: 1040,
            ref sqlstate,
            ..
        } if sqlstate == "08004"
    ));
    drop(s3);

    // Oversized packet (> 256 bytes) on c2 -> ERR 1153/08S01.
    let big_payload = vec![b'A'; 300];
    write_packet(&mut c2.stream, 0, &big_payload).unwrap();
    c2.stream.flush().unwrap();
    let (seq, err_pkt) = read_packet(&mut c2.stream, 1024).unwrap().unwrap();
    assert_eq!(seq, 1);
    assert!(matches!(
        parse_err(&err_pkt),
        WireResponse::Err {
            errno: 1153,
            ref sqlstate,
            ..
        } if sqlstate == "08S01"
    ));
    drop(c2);

    // Once c2 disconnected, wait for the worker thread to release its connection slot.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while server.active_connections() >= 2 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut c3 = WireClient::connect(
        port,
        "lab",
        "pw123",
        Some("lab_db"),
        default_client_caps(false, true),
    )
    .unwrap();
    assert!(matches!(
        c3.query("SELECT 1"),
        WireResponse::ResultSet { .. }
    ));
    c3.quit();
    c1.quit();
}

#[test]
fn cli_serve_requires_env_password_and_emits_ready_json() {
    let bin = env!("CARGO_BIN_EXE_rustsql");

    // Missing RUSTSQL_PASSWORD -> exits non-zero.
    let missing = Command::new(bin)
        .args(["serve", "--port", "0", "--user", "lab", "--database", "lab"])
        .env_remove("RUSTSQL_PASSWORD")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("RUSTSQL_PASSWORD"));

    // Passing --password in argv -> explicitly rejected!
    let argv_pw = Command::new(bin)
        .args([
            "serve",
            "--port",
            "0",
            "--user",
            "lab",
            "--database",
            "lab",
            "--password",
            "nope",
        ])
        .env("RUSTSQL_PASSWORD", "env-pw")
        .output()
        .unwrap();
    assert!(!argv_pw.status.success());
    assert!(String::from_utf8_lossy(&argv_pw.stderr).contains("RUSTSQL_PASSWORD"));

    // Valid launch prints single ready JSON line and accepts a real wire connection.
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--port",
            "0",
            "--user",
            "lab",
            "--database",
            "stage2db",
            "--max-connections",
            "16",
        ])
        .env("RUSTSQL_PASSWORD", "cli-secret-pw")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    let ready_trimmed = ready_line.trim();
    assert!(
        ready_trimmed.contains("\"ready\":true")
            && ready_trimmed.contains("\"host\":\"127.0.0.1\"")
            && ready_trimmed.contains("\"database\":\"stage2db\""),
        "unexpected ready JSON: {ready_trimmed}"
    );
    let port_marker = "\"port\":";
    let port_start = ready_trimmed.find(port_marker).unwrap() + port_marker.len();
    let port_end = ready_trimmed[port_start..].find(',').unwrap() + port_start;
    let bound_port: u16 = ready_trimmed[port_start..port_end].parse().unwrap();
    assert!(bound_port > 0);

    let mut client = WireClient::connect(
        bound_port,
        "lab",
        "cli-secret-pw",
        Some("stage2db"),
        default_client_caps(true, true),
    )
    .unwrap();
    let WireResponse::ResultSet { rows, .. } = client.query("SELECT 1") else {
        panic!("expected SELECT 1 resultset");
    };
    assert_eq!(rows, vec![vec![Some("1".to_owned())]]);
    client.quit();

    let _ = child.kill();
    let _ = child.wait();
}
