use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use rustsql::binary_proto::{
    COM_RESET_CONNECTION, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET,
    DEFAULT_MAX_PREPARED_STMTS, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_FLOAT, MYSQL_TYPE_LONG,
    MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT, MYSQL_TYPE_TINY,
    MYSQL_TYPE_VAR_STRING, TlsServerConfig,
};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_ATTRS, CLIENT_CONNECT_WITH_DB,
    CLIENT_DEPRECATE_EOF, CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, CLIENT_SSL, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    SERVER_CAPABILITIES, SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS,
    compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_lenenc_int,
    write_lenenc_str, write_packet,
};
use rustsql::{LoopbackServer, ServerConfig};

// Ephemeral loopback-only test CA, leaf cert (SAN=IP:127.0.0.1,DNS:localhost), and untrusted CA
// generated specifically for Stage 7 TLS verification tests.
const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmDCCAT+gAwIBAgIUbtRS80dyfBYLzbXLvJt8aJlkzWIwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPUnVzdFNRTCBUZXN0IENBMB4XDTI2MTIxNzAwMzkwNFoXDTM2
MTIxNDAwMzkwNFowGjEYMBYGA1UEAwwPUnVzdFNRTCBUZXN0IENBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEql5WSOGRokQmivPBmfA+RP75QkeHMsVF1SCwbB1y
9R/J4Vv604ONDV2X9tM2QEs1GTSAOIUhuj1ugFx36kI7EaNjMGEwHQYDVR0OBBYE
FLhvA9+jsd5iHZjVFSviC6AuHiriMB8GA1UdIwQYMBaAFLhvA9+jsd5iHZjVFSvi
C6AuHiriMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0cAMEQCIESvGTxVqtufW5X2r59Hkvn3Okn57QaMK5Oob8LzUHo8AiAwdVX6
IJK1zDymWi7s3tJ6Lm7Qk4BJ1DeLqE3MPdQDlQ==
-----END CERTIFICATE-----
";

const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBvzCCAWagAwIBAgIUJc3BK5ML9RN7jA546VkeEFOFCgQwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPUnVzdFNRTCBUZXN0IENBMB4XDTI2MTIxNzAwMzkwNFoXDTM2
MTIxNDAwMzkwNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAExAVju+kJVuqjJYySWUs1WIHZlLhqCUJ891AUpWmRn2hkVUnG
xyMzBewJJM2/XDQPI97ptjQhmcsJvpDPWo1eB6OBjzCBjDAJBgNVHRMEAjAAMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARhwR/
AAABgglsb2NhbGhvc3QwHQYDVR0OBBYEFC073DEFRK6jDrUFHbiloUwst2sYMB8G
A1UdIwQYMBaAFLhvA9+jsd5iHZjVFSviC6AuHiriMAoGCCqGSM49BAMCA0cAMEQC
IG32F9gT8ARE66VyboX8BLWXZphpPSWCartO+YPQLB/jAiA2a0UtNBcm39Z1WaBN
PXMzcxHUJs+59zDYL0u7oQxXsg==
-----END CERTIFICATE-----
";

const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGz0zX8dqeCX+6OyY
s0QRT0b9ySzj0ln6au9mBhoXSNmhRANCAATEBWO76QlW6qMljJJZSzVYgdmUuGoJ
Qnz3UBSlaZGfaGRVScbHIzMF7Akkzb9cNA8j3um2NCGZywm+kM9ajV4H
-----END PRIVATE KEY-----
";

const TEST_UNTRUSTED_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBozCCAUmgAwIBAgIUXiAtmxdf11sPHuTKkVpP5fsHz/MwCgYIKoZIzj0EAwIw
HzEdMBsGA1UEAwwUUnVzdFNRTCBVbnRydXN0ZWQgQ0EwHhcNMjYxMjE3MDAzOTA0
WhcNMzYxMjE0MDAzOTA0WjAfMR0wGwYDVQQDDBRSdXN0U1FMIFVudHJ1c3RlZCBD
QTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABO58WVuGN7c3dvnN8dgj8rVIjvVu
nCPqNz5o5shn/M3bTqqIuiDVej2jJ1HEMtgZQuSWYKoycSfgbA9PbhTVm0yjYzBh
MB0GA1UdDgQWBBT9l+N70AmrmEuMO2SAj3TZnFpBLDAfBgNVHSMEGDAWgBT9l+N7
0AmrmEuMO2SAj3TZnFpBLDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
BjAKBggqhkjOPQQDAgNIADBFAiASPHxlBhGDbK9mdEpZxWALzImk7rf4MGIn1iGk
ic9d7AIhAKKvvxegbZff7H1QYNXCfW9kMpzCilpMzMzjJr9ZbtSz
-----END CERTIFICATE-----
";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rustsql_stage7_{tag}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug)]
struct Greeting {
    connection_id: u32,
    nonce: [u8; 20],
    capabilities: u32,
}

#[derive(Debug, Clone, PartialEq)]
enum BinVal {
    Null,
    Int(i32),
    BigInt(i64),
    Double(f64),
    Text(String),
}

#[derive(Debug)]
struct WireCol {
    name: String,
    col_type: u8,
}

#[derive(Debug)]
#[allow(dead_code)]
enum TextReply {
    Ok {
        affected_rows: u64,
        status_flags: u16,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    Rows {
        columns: Vec<WireCol>,
        rows: Vec<Vec<Option<String>>>,
    },
}

#[derive(Debug)]
#[allow(dead_code)]
enum PrepareReply {
    Ok {
        stmt_id: u32,
        num_cols: u16,
        num_params: u16,
        param_defs: Vec<WireCol>,
        col_defs: Vec<WireCol>,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
}

#[derive(Debug)]
#[allow(dead_code)]
enum BinReply {
    Ok {
        affected_rows: u64,
        status_flags: u16,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    Rows {
        columns: Vec<WireCol>,
        rows: Vec<Vec<BinVal>>,
        raw_row_packets: Vec<Vec<u8>>,
    },
}

#[derive(Debug, Clone)]
enum BindParam {
    Null,
    Tiny(i8),
    Short(i16),
    Long(i32),
    LongLong(i64),
    Float(f32),
    Double(f64),
    NewDecimal(String),
    VarString(String),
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

fn parse_greeting(payload: &[u8]) -> Greeting {
    let mut pos = 1; // protocol_version
    let _ver = read_nul_str(payload, &mut pos);
    let connection_id = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let mut nonce = [0u8; 20];
    nonce[..8].copy_from_slice(&payload[pos..pos + 8]);
    pos += 8 + 1; // salt1 + filler
    let cap_lo = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2 + 1 + 2; // cap_lo + charset + status
    let cap_hi = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2 + 1 + 10; // cap_hi + auth_len + reserved
    nonce[8..20].copy_from_slice(&payload[pos..pos + 12]);
    Greeting {
        connection_id,
        nonce,
        capabilities: u32::from(cap_lo) | (u32::from(cap_hi) << 16),
    }
}

fn parse_col_def(payload: &[u8]) -> WireCol {
    let mut pos = 0;
    let _catalog = read_lenenc_str(payload, &mut pos);
    let _schema = read_lenenc_str(payload, &mut pos);
    let _table = read_lenenc_str(payload, &mut pos);
    let _org_table = read_lenenc_str(payload, &mut pos);
    let name = read_lenenc_str(payload, &mut pos);
    let _org_name = read_lenenc_str(payload, &mut pos);
    assert_eq!(payload[pos], 0x0C);
    pos += 1 + 2 + 4; // 0x0C + charset + col_len
    let col_type = payload[pos];
    WireCol { name, col_type }
}

fn parse_err_tuple(payload: &[u8]) -> (u16, String, String) {
    assert_eq!(payload[0], 0xFF);
    let errno = u16::from_le_bytes([payload[1], payload[2]]);
    assert_eq!(payload[3], b'#');
    let sqlstate = std::str::from_utf8(&payload[4..9]).unwrap().to_owned();
    let message = std::str::from_utf8(&payload[9..]).unwrap().to_owned();
    (errno, sqlstate, message)
}

fn parse_ok_tuple(payload: &[u8]) -> (u64, u16) {
    assert_eq!(payload[0], 0x00);
    let mut pos = 1;
    let affected_rows = read_lenenc_int(payload, &mut pos).unwrap();
    let _last_insert_id = read_lenenc_int(payload, &mut pos).unwrap();
    let status_flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    (affected_rows, status_flags)
}

fn build_handshake_resp(
    caps: u32,
    user: &str,
    auth_token: &[u8],
    database: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&caps.to_le_bytes());
    buf.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
    buf.push(46);
    buf.extend_from_slice(&[0u8; 23]);
    buf.extend_from_slice(user.as_bytes());
    buf.push(0);
    write_lenenc_int(&mut buf, auth_token.len() as u64);
    buf.extend_from_slice(auth_token);
    if let Some(db) = database {
        buf.extend_from_slice(db.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    buf.push(0);
    buf.push(0); // connect_attrs len = 0
    buf
}

fn base_caps(deprecate_eof: bool, use_ssl: bool) -> u32 {
    let mut c = CLIENT_LONG_PASSWORD
        | CLIENT_FOUND_ROWS
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_CONNECT_ATTRS
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
    if deprecate_eof {
        c |= CLIENT_DEPRECATE_EOF;
    }
    if use_ssl {
        c |= CLIENT_SSL;
    }
    c
}

fn make_tls_client_config(ca_pem: &str) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let mut cursor = Cursor::new(ca_pem.as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut cursor).unwrap() {
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            roots.add(CertificateDer::from(der)).unwrap();
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

struct Stage7Client {
    stream: ClientStream,
    deprecate_eof: bool,
    greeting: Greeting,
}

impl Stage7Client {
    fn connect_plain(
        port: u16,
        user: &str,
        password: &str,
        database: &str,
        deprecate_eof: bool,
    ) -> Result<Self, (u16, String, String)> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        // `write_packet` writes twice; on Linux the delayed ACK would add 40 ms to every request.
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut stream = ClientStream::Plain(tcp);

        let (seq, g_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 0);
        let greeting = parse_greeting(&g_pkt);

        let token = compute_caching_sha2_scramble(password, &greeting.nonce);
        let resp = build_handshake_resp(
            base_caps(deprecate_eof, false),
            user,
            &token,
            Some(database),
        );
        write_packet(&mut stream, 1, &resp).unwrap();
        stream.flush().unwrap();

        let (seq, pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 2);
        if pkt[0] == 0xFF {
            return Err(parse_err_tuple(&pkt));
        }
        assert_eq!(pkt, vec![0x01, 0x03]);

        let (seq, ok_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 3);
        if ok_pkt[0] == 0xFF {
            return Err(parse_err_tuple(&ok_pkt));
        }
        assert_eq!(ok_pkt[0], 0x00);

        Ok(Self {
            stream,
            deprecate_eof,
            greeting,
        })
    }

    fn connect_tls(
        port: u16,
        user: &str,
        password: &str,
        database: &str,
        ca_pem: &str,
        deprecate_eof: bool,
    ) -> Result<Self, String> {
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        let (seq, g_pkt) = read_packet(&mut tcp, 1024 * 1024)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "EOF reading greeting".to_owned())?;
        assert_eq!(seq, 0);
        let greeting = parse_greeting(&g_pkt);
        assert_ne!(
            greeting.capabilities & CLIENT_SSL,
            0,
            "server must advertise CLIENT_SSL when TLS is configured"
        );

        let caps = base_caps(deprecate_eof, true);
        // Send 32-byte SSLRequest (seq 1).
        let mut ssl_req = Vec::with_capacity(32);
        ssl_req.extend_from_slice(&caps.to_le_bytes());
        ssl_req.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        ssl_req.push(46);
        ssl_req.extend_from_slice(&[0u8; 23]);
        write_packet(&mut tcp, 1, &ssl_req).map_err(|e| e.to_string())?;
        tcp.flush().map_err(|e| e.to_string())?;

        // Upgrade TCP socket to rustls TLS.
        let tls_cfg = make_tls_client_config(ca_pem);
        let server_name = ServerName::try_from("localhost").unwrap();
        let client_conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| e.to_string())?;
        let mut tls_stream = StreamOwned::new(client_conn, tcp);

        // Send encrypted HandshakeResponse41 on seq 2 (drives TLS handshake!).
        let token = compute_caching_sha2_scramble(password, &greeting.nonce);
        let resp = build_handshake_resp(caps, user, &token, Some(database));
        write_packet(&mut tls_stream, 2, &resp).map_err(|e| e.to_string())?;
        tls_stream.flush().map_err(|e| e.to_string())?;

        let (seq, pkt) = read_packet(&mut tls_stream, 1024 * 1024)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "EOF reading auth result over TLS".to_owned())?;
        assert_eq!(seq, 3);
        if pkt[0] == 0xFF {
            let (errno, state, msg) = parse_err_tuple(&pkt);
            return Err(format!("ERR {errno} ({state}): {msg}"));
        }
        assert_eq!(pkt, vec![0x01, 0x03]);

        let (seq, ok_pkt) = read_packet(&mut tls_stream, 1024 * 1024)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "EOF reading handshake OK over TLS".to_owned())?;
        assert_eq!(seq, 4);
        if ok_pkt[0] == 0xFF {
            let (errno, state, msg) = parse_err_tuple(&ok_pkt);
            return Err(format!("ERR {errno} ({state}): {msg}"));
        }
        assert_eq!(ok_pkt[0], 0x00);

        Ok(Self {
            stream: ClientStream::Tls(Box::new(tls_stream)),
            deprecate_eof,
            greeting,
        })
    }

    fn query(&mut self, sql: &str) -> TextReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        match first[0] {
            0x00 => {
                let (affected_rows, status_flags) = parse_ok_tuple(&first);
                TextReply::Ok {
                    affected_rows,
                    status_flags,
                }
            }
            0xFF => {
                let (errno, sqlstate, message) = parse_err_tuple(&first);
                TextReply::Err {
                    errno,
                    sqlstate,
                    message,
                }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    columns.push(parse_col_def(&col_pkt));
                }
                if !self.deprecate_eof {
                    let (_, eof) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    assert_eq!(eof[0], 0xFE);
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                        break;
                    }
                    let mut rpos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if pkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            row.push(Some(read_lenenc_str(&pkt, &mut rpos)));
                        }
                    }
                    rows.push(row);
                }
                TextReply::Rows { columns, rows }
            }
        }
    }

    fn prepare(&mut self, sql: &str) -> PrepareReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_STMT_PREPARE);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        if first[0] == 0xFF {
            let (errno, sqlstate, message) = parse_err_tuple(&first);
            return PrepareReply::Err {
                errno,
                sqlstate,
                message,
            };
        }
        assert_eq!(first[0], 0x00);
        assert_eq!(first.len(), 12);
        let stmt_id = u32::from_le_bytes(first[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(first[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(first[7..9].try_into().unwrap());
        assert_eq!(first[9], 0x00);

        let mut expected_seq = 2u8;
        let mut param_defs = Vec::with_capacity(num_params as usize);
        if num_params > 0 {
            for _ in 0..num_params {
                let (s, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                assert_eq!(s, expected_seq);
                expected_seq = expected_seq.wrapping_add(1);
                param_defs.push(parse_col_def(&pkt));
            }
            if !self.deprecate_eof {
                let (s, eof) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                assert_eq!(s, expected_seq);
                expected_seq = expected_seq.wrapping_add(1);
                assert_eq!(eof[0], 0xFE);
            }
        }

        let mut col_defs = Vec::with_capacity(num_cols as usize);
        if num_cols > 0 {
            for _ in 0..num_cols {
                let (s, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                assert_eq!(s, expected_seq);
                expected_seq = expected_seq.wrapping_add(1);
                col_defs.push(parse_col_def(&pkt));
            }
            if !self.deprecate_eof {
                let (s, eof) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                assert_eq!(s, expected_seq);
                assert_eq!(eof[0], 0xFE);
            }
        }

        PrepareReply::Ok {
            stmt_id,
            num_cols,
            num_params,
            param_defs,
            col_defs,
        }
    }

    fn execute(&mut self, stmt_id: u32, params: &[BindParam], send_types: bool) -> BinReply {
        let mut payload = Vec::new();
        payload.push(COM_STMT_EXECUTE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        payload.push(0x00); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iteration_count

        if !params.is_empty() {
            let bitmap_len = params.len().div_ceil(8);
            let bitmap_start = payload.len();
            payload.resize(bitmap_start + bitmap_len, 0u8);
            for (i, p) in params.iter().enumerate() {
                if matches!(p, BindParam::Null) {
                    payload[bitmap_start + (i / 8)] |= 1u8 << (i % 8);
                }
            }
            payload.push(u8::from(send_types));
            if send_types {
                for p in params {
                    let ft = match p {
                        BindParam::Null => MYSQL_TYPE_NULL,
                        BindParam::Tiny(_) => MYSQL_TYPE_TINY,
                        BindParam::Short(_) => MYSQL_TYPE_SHORT,
                        BindParam::Long(_) => MYSQL_TYPE_LONG,
                        BindParam::LongLong(_) => MYSQL_TYPE_LONGLONG,
                        BindParam::Float(_) => MYSQL_TYPE_FLOAT,
                        BindParam::Double(_) => MYSQL_TYPE_DOUBLE,
                        BindParam::NewDecimal(_) => MYSQL_TYPE_NEWDECIMAL,
                        BindParam::VarString(_) => MYSQL_TYPE_VAR_STRING,
                    };
                    payload.push(ft);
                    payload.push(0x00); // signed
                }
            }
            for p in params {
                match p {
                    BindParam::Null => {}
                    BindParam::Tiny(v) => payload.push(*v as u8),
                    BindParam::Short(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BindParam::Long(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BindParam::LongLong(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BindParam::Float(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BindParam::Double(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BindParam::NewDecimal(s) | BindParam::VarString(s) => {
                        write_lenenc_str(&mut payload, s.as_bytes());
                    }
                }
            }
        }

        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        match first[0] {
            0x00 => {
                let (affected_rows, status_flags) = parse_ok_tuple(&first);
                BinReply::Ok {
                    affected_rows,
                    status_flags,
                }
            }
            0xFF => {
                let (errno, sqlstate, message) = parse_err_tuple(&first);
                BinReply::Err {
                    errno,
                    sqlstate,
                    message,
                }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    columns.push(parse_col_def(&col_pkt));
                }
                if !self.deprecate_eof {
                    let (_, eof) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    assert_eq!(eof[0], 0xFE);
                }

                let mut rows = Vec::new();
                let mut raw_row_packets = Vec::new();
                let bitmap_len = (col_count + 2).div_ceil(8);
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                        break;
                    }
                    assert_eq!(pkt[0], 0x00, "binary row must start with 0x00 header");
                    raw_row_packets.push(pkt.clone());
                    let bitmap = &pkt[1..1 + bitmap_len];
                    let mut rpos = 1 + bitmap_len;
                    let mut row = Vec::with_capacity(col_count);
                    for (i, col) in columns.iter().enumerate() {
                        let bit_pos = i + 2;
                        let is_null = (bitmap[bit_pos / 8] & (1u8 << (bit_pos % 8))) != 0;
                        if is_null {
                            row.push(BinVal::Null);
                            continue;
                        }
                        let val = match col.col_type {
                            MYSQL_TYPE_LONG => {
                                let v = i32::from_le_bytes(pkt[rpos..rpos + 4].try_into().unwrap());
                                rpos += 4;
                                BinVal::Int(v)
                            }
                            MYSQL_TYPE_LONGLONG => {
                                let v = i64::from_le_bytes(pkt[rpos..rpos + 8].try_into().unwrap());
                                rpos += 8;
                                BinVal::BigInt(v)
                            }
                            MYSQL_TYPE_DOUBLE => {
                                let v = f64::from_le_bytes(pkt[rpos..rpos + 8].try_into().unwrap());
                                rpos += 8;
                                BinVal::Double(v)
                            }
                            MYSQL_TYPE_VAR_STRING => BinVal::Text(read_lenenc_str(&pkt, &mut rpos)),
                            other => panic!("unexpected binary column type {other}"),
                        };
                        row.push(val);
                    }
                    assert_eq!(rpos, pkt.len(), "binary row trailing bytes");
                    rows.push(row);
                }
                BinReply::Rows {
                    columns,
                    rows,
                    raw_row_packets,
                }
            }
        }
    }

    fn stmt_reset(&mut self, stmt_id: u32) -> TextReply {
        let mut payload = Vec::with_capacity(5);
        payload.push(COM_STMT_RESET);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();
        let (seq, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        if pkt[0] == 0xFF {
            let (errno, sqlstate, message) = parse_err_tuple(&pkt);
            TextReply::Err {
                errno,
                sqlstate,
                message,
            }
        } else {
            let (affected_rows, status_flags) = parse_ok_tuple(&pkt);
            TextReply::Ok {
                affected_rows,
                status_flags,
            }
        }
    }

    fn stmt_close(&mut self, stmt_id: u32) {
        let mut payload = Vec::with_capacity(5);
        payload.push(COM_STMT_CLOSE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();
    }

    fn reset_connection(&mut self) -> (u64, u16) {
        write_packet(&mut self.stream, 0, &[COM_RESET_CONNECTION]).unwrap();
        self.stream.flush().unwrap();
        let (seq, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        assert_eq!(pkt[0], 0x00, "COM_RESET_CONNECTION must reply OK");
        parse_ok_tuple(&pkt)
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

#[test]
fn binary_prepared_statements_full_lifecycle_types_nulls_and_errors() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "secret-7", "appdb")).unwrap();
    let port = server.port();

    // Verify both DEPRECATE_EOF=true and DEPRECATE_EOF=false framing!
    for deprecate_eof in [true, false] {
        let mut c = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", deprecate_eof)
            .expect("connect");

        // 1. SELECT 1 via binary prepared statement.
        let PrepareReply::Ok {
            stmt_id,
            num_cols,
            num_params,
            col_defs,
            ..
        } = c.prepare("SELECT 1")
        else {
            panic!("prepare SELECT 1 failed");
        };
        assert_eq!(num_cols, 1);
        assert_eq!(num_params, 0);
        assert_eq!(col_defs[0].name, "1");
        let BinReply::Rows { rows, .. } = c.execute(stmt_id, &[], true) else {
            panic!("execute SELECT 1 failed");
        };
        assert_eq!(rows, vec![vec![BinVal::BigInt(1)]]);
        c.stmt_close(stmt_id);

        // Executing closed stmt_id -> 1243 / HY000.
        assert!(matches!(
            c.execute(stmt_id, &[], true),
            BinReply::Err {
                errno: 1243,
                ref sqlstate,
                ..
            } if sqlstate == "HY000"
        ));
        c.quit();
    }

    let mut c = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", true).unwrap();
    assert!(matches!(
        c.query(
            "CREATE TABLE items ( \
                id INT PRIMARY KEY, \
                big BIGINT, \
                ratio DOUBLE, \
                label VARCHAR(64), \
                opt_a INT, \
                opt_b INT, \
                opt_c INT \
            )"
        ),
        TextReply::Ok { .. }
    ));

    // 2. Prepare-time errors (E01 phase: "prepare" parity!).
    assert!(matches!(
        c.prepare("SELECT missing_col FROM items WHERE id = ?"),
        PrepareReply::Err {
            errno: 1054,
            ref sqlstate,
            ..
        } if sqlstate == "42S22"
    ));
    assert!(matches!(
        c.prepare("SELECT FROM items BROKEN SYNTAX"),
        PrepareReply::Err {
            errno: 1064,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));
    assert!(matches!(
        c.prepare("SELECT id FROM no_such_table WHERE id = ?"),
        PrepareReply::Err {
            errno: 1146,
            ref sqlstate,
            ..
        } if sqlstate == "42S02"
    ));

    // 3. INSERT with 7 typed binary params (TINY, LONGLONG, DOUBLE, VAR_STRING, SHORT, NULL, NEWDECIMAL).
    let PrepareReply::Ok {
        stmt_id: ins_id,
        num_cols,
        num_params,
        param_defs,
        ..
    } = c.prepare(
        "INSERT INTO items (id, big, ratio, label, opt_a, opt_b, opt_c) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    else {
        panic!("prepare INSERT failed");
    };
    assert_eq!(num_cols, 0);
    assert_eq!(num_params, 7);
    assert_eq!(param_defs.len(), 7);

    // Row 1: NULL at col 5 (bit 7 of byte 0) and non-null at col 6.
    assert!(matches!(
        c.execute(
            ins_id,
            &[
                BindParam::Tiny(1),
                BindParam::LongLong(9_000_000_000),
                BindParam::Double(12.75),
                BindParam::VarString("Coffee".to_owned()),
                BindParam::Short(-320),
                BindParam::Null,
                BindParam::NewDecimal("42".to_owned()),
            ],
            true
        ),
        BinReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // Row 2: Reuse cached param types (send_types = false!) with NULLs at col 1, col 5, col 6!
    assert!(matches!(
        c.execute(
            ins_id,
            &[
                BindParam::Tiny(2),
                BindParam::Null,
                BindParam::Double(-0.5),
                BindParam::VarString("Tea".to_owned()),
                BindParam::Short(7),
                BindParam::Null,
                BindParam::Null,
            ],
            false
        ),
        BinReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // Row 3: FLOAT param into DOUBLE column + LONG param.
    assert!(matches!(
        c.execute(
            ins_id,
            &[
                BindParam::Long(3),
                BindParam::LongLong(-42),
                BindParam::Float(2.5),
                BindParam::Null,
                BindParam::Null,
                BindParam::Long(55),
                BindParam::Null,
            ],
            true
        ),
        BinReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // Execute-time errors: duplicate PK (1062/23000) and INT overflow (1264/22003)!
    assert!(matches!(
        c.execute(
            ins_id,
            &[
                BindParam::Long(1),
                BindParam::LongLong(1),
                BindParam::Double(1.0),
                BindParam::VarString("Dup".to_owned()),
                BindParam::Long(0),
                BindParam::Null,
                BindParam::Null,
            ],
            true
        ),
        BinReply::Err {
            errno: 1062,
            ref sqlstate,
            ..
        } if sqlstate == "23000"
    ));
    assert!(matches!(
        c.execute(
            ins_id,
            &[
                BindParam::Long(4),
                BindParam::LongLong(1),
                BindParam::Double(1.0),
                BindParam::VarString("Big".to_owned()),
                BindParam::LongLong(2_147_483_648), // INT overflow!
                BindParam::Null,
                BindParam::Null,
            ],
            true
        ),
        BinReply::Err {
            errno: 1264,
            ref sqlstate,
            ..
        } if sqlstate == "22003"
    ));

    // 4. UPDATE with ? params + COM_STMT_RESET verification.
    let PrepareReply::Ok {
        stmt_id: upd_id, ..
    } = c.prepare("UPDATE items SET opt_a = ? WHERE id = ?")
    else {
        panic!("prepare UPDATE failed");
    };
    assert!(matches!(
        c.execute(upd_id, &[BindParam::Long(777), BindParam::Long(1)], true),
        BinReply::Ok {
            affected_rows: 1,
            ..
        }
    ));
    // Reset statement clears cached param types -> send_types=false must return 1210/HY000.
    assert!(matches!(c.stmt_reset(upd_id), TextReply::Ok { .. }));
    assert!(matches!(
        c.execute(upd_id, &[BindParam::Long(888), BindParam::Long(1)], false),
        BinReply::Err {
            errno: 1210,
            ref sqlstate,
            ..
        } if sqlstate == "HY000"
    ));
    // Rebinding with send_types=true after reset succeeds!
    assert!(matches!(
        c.execute(upd_id, &[BindParam::Long(888), BindParam::Long(1)], true),
        BinReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // 5. SELECT returning all 7 columns in binary protocol -> verify NULL bitmap offset +2!
    let PrepareReply::Ok {
        stmt_id: sel_id,
        num_cols,
        num_params,
        ..
    } = c.prepare("SELECT id, big, ratio, label, opt_a, opt_b, opt_c FROM items ORDER BY id")
    else {
        panic!("prepare SELECT failed");
    };
    assert_eq!(num_cols, 7);
    assert_eq!(num_params, 0);
    let BinReply::Rows {
        rows,
        raw_row_packets,
        ..
    } = c.execute(sel_id, &[], true)
    else {
        panic!("execute SELECT failed");
    };
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[0],
        vec![
            BinVal::Int(1),
            BinVal::BigInt(9_000_000_000),
            BinVal::Double(12.75),
            BinVal::Text("Coffee".to_owned()),
            BinVal::Int(888),
            BinVal::Null,
            BinVal::Int(42),
        ]
    );
    // Row 2 has NULL at col 1 (bit 3 -> 0x08), col 5 (bit 7 -> 0x80), col 6 (bit 8 -> byte 1 bit 0 = 0x01)!
    assert_eq!(raw_row_packets[1][0], 0x00);
    assert_eq!(raw_row_packets[1][1], 0x08 | 0x80);
    assert_eq!(raw_row_packets[1][2], 0x01);
    assert_eq!(
        rows[1],
        vec![
            BinVal::Int(2),
            BinVal::Null,
            BinVal::Double(-0.5),
            BinVal::Text("Tea".to_owned()),
            BinVal::Int(7),
            BinVal::Null,
            BinVal::Null,
        ]
    );
    assert_eq!(
        rows[2],
        vec![
            BinVal::Int(3),
            BinVal::BigInt(-42),
            BinVal::Double(2.5),
            BinVal::Null,
            BinVal::Null,
            BinVal::Int(55),
            BinVal::Null,
        ]
    );

    c.stmt_close(ins_id);
    c.stmt_close(upd_id);
    c.stmt_close(sel_id);

    // 6. Enforce per-connection max prepared statement cap (default 256).
    let mut ids = Vec::with_capacity(DEFAULT_MAX_PREPARED_STMTS);
    for _ in 0..DEFAULT_MAX_PREPARED_STMTS {
        let PrepareReply::Ok { stmt_id, .. } = c.prepare("SELECT 1") else {
            panic!("expected prepare within cap");
        };
        ids.push(stmt_id);
    }
    assert!(matches!(
        c.prepare("SELECT 1"),
        PrepareReply::Err {
            errno: 1461,
            ref sqlstate,
            ..
        } if sqlstate == "42000"
    ));
    // Closing one frees a slot.
    c.stmt_close(ids[0]);
    assert!(matches!(c.prepare("SELECT 1"), PrepareReply::Ok { .. }));

    c.quit();
}

#[test]
fn com_reset_connection_rolls_back_tx_resets_session_and_clears_prepared_stmts() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "secret-7", "appdb")).unwrap();
    let port = server.port();

    let mut c = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", true).unwrap();
    assert!(matches!(
        c.query("CREATE TABLE kv (k INT PRIMARY KEY, v VARCHAR(32) NOT NULL)"),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("INSERT INTO kv (k, v) VALUES (1, 'committed')"),
        TextReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // Mutate session settings, open an uncommitted tx, prepare a statement, and trigger a warning.
    assert!(matches!(
        c.query("SET SESSION autocommit = 0"),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED"),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query(
            "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_BACKSLASH_ESCAPES'"
        ),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("INSERT INTO kv (k, v) VALUES (2, 'uncommitted')"),
        TextReply::Ok {
            affected_rows: 1,
            ..
        }
    ));
    let PrepareReply::Ok { stmt_id, .. } = c.prepare("SELECT v FROM kv WHERE k = ?") else {
        panic!("prepare failed");
    };
    assert!(matches!(
        c.query("SELECT missing FROM kv"),
        TextReply::Err { errno: 1054, .. }
    ));

    // Send COM_RESET_CONNECTION -> OK with AUTOCOMMIT=1 and IN_TRANS=0!
    let (affected, status) = c.reset_connection();
    assert_eq!(affected, 0);
    assert_ne!(status & SERVER_STATUS_AUTOCOMMIT, 0);
    assert_eq!(status & SERVER_STATUS_IN_TRANS, 0);

    // Verify uncommitted row (2) was rolled back!
    let TextReply::Rows { rows, .. } = c.query("SELECT k, v FROM kv ORDER BY k") else {
        panic!("select failed");
    };
    assert_eq!(
        rows,
        vec![vec![Some("1".to_owned()), Some("committed".to_owned())]]
    );

    // Verify session settings reset to defaults!
    let TextReply::Rows { rows, .. } =
        c.query("SELECT @@autocommit, @@transaction_isolation, @@sql_mode, CURRENT_USER()")
    else {
        panic!("sysvar select failed");
    };
    assert_eq!(
        rows,
        vec![vec![
            Some("1".to_owned()),
            Some("REPEATABLE-READ".to_owned()),
            Some("STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION".to_owned()),
            Some("lab@127.0.0.1".to_owned()),
        ]]
    );

    // Warnings cleared.
    let TextReply::Rows { rows, .. } = c.query("SHOW WARNINGS") else {
        panic!("show warnings failed");
    };
    assert!(rows.is_empty());

    // Old prepared statement was cleared -> 1243 / HY000.
    assert!(matches!(
        c.execute(stmt_id, &[BindParam::Long(1)], true),
        BinReply::Err {
            errno: 1243,
            ref sqlstate,
            ..
        } if sqlstate == "HY000"
    ));

    // Socket remains usable for fresh statements.
    assert!(matches!(
        c.query("INSERT INTO kv (k, v) VALUES (3, 'after-reset')"),
        TextReply::Ok {
            affected_rows: 1,
            ..
        }
    ));
    c.quit();
}

#[test]
fn accounts_grants_privilege_enforcement_and_persistence_across_restart() {
    let data_dir = temp_test_dir("auth_persist");
    let admin_pw = "AdminBootstrapSecret99!";
    let alice_pw1 = "AlicePasswordOne11!";
    let alice_pw2 = "AlicePasswordTwo22!";

    {
        let cfg = ServerConfig::new(0, "admin", admin_pw, "shopdb").with_data_dir(&data_dir);
        let server = LoopbackServer::bind(cfg).unwrap();
        let port = server.port();

        let mut admin =
            Stage7Client::connect_plain(port, "admin", admin_pw, "shopdb", true).unwrap();

        let TextReply::Rows { rows, .. } = admin.query("SELECT CURRENT_USER()") else {
            panic!("CURRENT_USER failed");
        };
        assert_eq!(rows, vec![vec![Some("admin@127.0.0.1".to_owned())]]);

        assert!(matches!(
            admin.query("CREATE TABLE orders (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL)"),
            TextReply::Ok { .. }
        ));
        assert!(matches!(
            admin.query("INSERT INTO orders (id, item) VALUES (1, 'Widget')"),
            TextReply::Ok {
                affected_rows: 1,
                ..
            }
        ));

        let TextReply::Rows { columns, rows } = admin.query("SHOW TABLES") else {
            panic!("SHOW TABLES failed");
        };
        assert_eq!(columns[0].name, "Tables_in_shopdb");
        assert_eq!(rows, vec![vec![Some("orders".to_owned())]]);

        // Empty password must be rejected!
        assert!(matches!(
            admin.query("CREATE USER 'empty_pw'@'127.0.0.1' IDENTIFIED BY ''"),
            TextReply::Err {
                errno: 1819,
                ref sqlstate,
                ..
            } if sqlstate == "HY000"
        ));

        // Create alice and verify IF NOT EXISTS idempotence.
        assert!(matches!(
            admin.query(&format!(
                "CREATE USER 'alice'@'127.0.0.1' IDENTIFIED BY '{alice_pw1}'"
            )),
            TextReply::Ok { .. }
        ));
        assert!(matches!(
            admin.query("CREATE USER IF NOT EXISTS 'alice'@'127.0.0.1' IDENTIFIED BY 'ignored'"),
            TextReply::Ok { .. }
        ));

        // Alice connects with zero privileges: as in MySQL she cannot open the database, and every
        // statement on it, on accounts or on grants is refused.
        assert!(matches!(
            Stage7Client::connect_plain(port, "alice", alice_pw1, "shopdb", true),
            Err((1044, ref s, _)) if s == "42000"
        ));
        let mut alice =
            Stage7Client::connect_plain(port, "alice", alice_pw1, "information_schema", true)
                .unwrap();
        let TextReply::Rows { rows, .. } = alice.query("SELECT CURRENT_USER()") else {
            panic!("alice CURRENT_USER failed");
        };
        assert_eq!(rows, vec![vec![Some("alice@127.0.0.1".to_owned())]]);

        let command_denied = "command denied to user 'alice'@'127.0.0.1'";
        let access_denied = "Access denied for user 'alice'@'127.0.0.1'";
        for (denied_sql, expected, state, text) in [
            ("SELECT * FROM shopdb.orders", 1142, "42000", command_denied),
            (
                "INSERT INTO shopdb.orders (id, item) VALUES (2, 'Nope')",
                1142,
                "42000",
                command_denied,
            ),
            (
                "UPDATE shopdb.orders SET item = 'Hack' WHERE id = 1",
                1142,
                "42000",
                command_denied,
            ),
            (
                "DELETE FROM shopdb.orders WHERE id = 1",
                1142,
                "42000",
                command_denied,
            ),
            (
                "CREATE TABLE shopdb.sneaky (id INT PRIMARY KEY)",
                1142,
                "42000",
                command_denied,
            ),
            (
                "CREATE USER 'bob' IDENTIFIED BY 'bob-pw'",
                1227,
                "42000",
                "CREATE USER",
            ),
            (
                "GRANT SELECT ON *.* TO 'alice'@'127.0.0.1'",
                1045,
                "28000",
                access_denied,
            ),
            (
                "GRANT SELECT ON shopdb.* TO 'alice'@'127.0.0.1'",
                1044,
                "42000",
                access_denied,
            ),
            ("USE shopdb", 1044, "42000", access_denied),
            ("SHOW TABLES FROM shopdb", 1044, "42000", access_denied),
        ] {
            let reply = alice.query(denied_sql);
            assert!(
                matches!(
                    reply,
                    TextReply::Err {
                        errno,
                        ref sqlstate,
                        ref message,
                    } if errno == expected && sqlstate == state && message.contains(text)
                ),
                "expected {expected}/{state} for `{denied_sql}`, got {reply:?}"
            );
        }

        // Admin grants SELECT on shopdb.* to alice.
        assert!(matches!(
            admin.query("GRANT SELECT ON shopdb.* TO 'alice'@'127.0.0.1'"),
            TextReply::Ok { .. }
        ));

        // Alice can now SELECT and see orders in SHOW TABLES and SHOW GRANTS, but INSERT/DELETE/CREATE still fail 1142!
        assert!(matches!(alice.query("USE shopdb"), TextReply::Ok { .. }));
        let TextReply::Rows { rows, .. } = alice.query("SELECT id, item FROM orders") else {
            panic!("alice SELECT after GRANT failed");
        };
        assert_eq!(
            rows,
            vec![vec![Some("1".to_owned()), Some("Widget".to_owned())]]
        );
        let TextReply::Rows { rows, .. } = alice.query("SHOW TABLES") else {
            panic!("alice SHOW TABLES after GRANT failed");
        };
        assert_eq!(rows, vec![vec![Some("orders".to_owned())]]);

        let TextReply::Rows { columns, rows } = alice.query("SHOW GRANTS") else {
            panic!("alice SHOW GRANTS failed");
        };
        assert_eq!(columns[0].name, "Grants for alice@127.0.0.1");
        assert!(
            rows.iter().any(|r| {
                r[0].as_deref().is_some_and(|s| {
                    s.contains("GRANT SELECT ON `shopdb`.* TO `alice`@`127.0.0.1`")
                })
            }),
            "unexpected SHOW GRANTS rows: {rows:?}"
        );

        for still_denied in [
            "INSERT INTO orders (id, item) VALUES (2, 'No')",
            "DELETE FROM orders WHERE id = 1",
            "CREATE TABLE nope (id INT PRIMARY KEY)",
        ] {
            assert!(matches!(
                alice.query(still_denied),
                TextReply::Err {
                    errno: 1142,
                    ref sqlstate,
                    ..
                } if sqlstate == "42000"
            ));
        }

        // Grant INSERT -> INSERT succeeds; then REVOKE INSERT -> INSERT denied again!
        assert!(matches!(
            admin.query("GRANT INSERT ON shopdb.* TO 'alice'@'127.0.0.1'"),
            TextReply::Ok { .. }
        ));
        assert!(matches!(
            alice.query("INSERT INTO orders (id, item) VALUES (2, 'Gadget')"),
            TextReply::Ok {
                affected_rows: 1,
                ..
            }
        ));
        assert!(matches!(
            admin.query("REVOKE INSERT ON shopdb.* FROM 'alice'@'127.0.0.1'"),
            TextReply::Ok { .. }
        ));
        assert!(matches!(
            alice.query("INSERT INTO orders (id, item) VALUES (3, 'DeniedAgain')"),
            TextReply::Err {
                errno: 1142,
                ref sqlstate,
                ..
            } if sqlstate == "42000"
        ));

        // Rotate alice password via ALTER USER.
        assert!(matches!(
            admin.query(&format!(
                "ALTER USER 'alice'@'127.0.0.1' IDENTIFIED BY '{alice_pw2}'"
            )),
            TextReply::Ok { .. }
        ));
        alice.quit();

        // Old password must fail; new password must succeed.
        assert!(matches!(
            Stage7Client::connect_plain(port, "alice", alice_pw1, "shopdb", true),
            Err((1045, ref s, _)) if s == "28000"
        ));
        let alice_new =
            Stage7Client::connect_plain(port, "alice", alice_pw2, "shopdb", true).unwrap();
        alice_new.quit();
        admin.quit();
    }

    // Verify rustsql.auth exists and contains ZERO plaintext passwords!
    let auth_bytes = fs::read(data_dir.join("rustsql.auth")).unwrap();
    let auth_str = String::from_utf8_lossy(&auth_bytes);
    assert!(!auth_str.contains(admin_pw));
    assert!(!auth_str.contains(alice_pw1));
    assert!(!auth_str.contains(alice_pw2));

    // Restart server on the same data_dir and verify accounts + grants persisted!
    {
        let cfg = ServerConfig::new(0, "admin", admin_pw, "shopdb").with_data_dir(&data_dir);
        let server = LoopbackServer::bind(cfg).unwrap();
        let port = server.port();

        let mut alice = Stage7Client::connect_plain(port, "alice", alice_pw2, "shopdb", true)
            .expect("alice survives restart");
        let TextReply::Rows { rows, .. } = alice.query("SELECT id, item FROM orders ORDER BY id")
        else {
            panic!("alice SELECT after restart failed");
        };
        assert_eq!(rows.len(), 2);
        assert!(matches!(
            alice.query("DELETE FROM orders WHERE id = 1"),
            TextReply::Err {
                errno: 1142,
                ref sqlstate,
                ..
            } if sqlstate == "42000"
        ));
        alice.quit();

        // Admin drops alice -> login fails afterwards.
        let mut admin =
            Stage7Client::connect_plain(port, "admin", admin_pw, "shopdb", true).unwrap();
        assert!(matches!(
            admin.query("DROP USER 'alice'@'127.0.0.1'"),
            TextReply::Ok { .. }
        ));
        assert!(matches!(
            Stage7Client::connect_plain(port, "alice", alice_pw2, "shopdb", true),
            Err((1045, ref s, _)) if s == "28000"
        ));
        admin.quit();
    }

    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn tls_end_to_end_trusted_ca_succeeds_and_untrusted_ca_fails() {
    // 1. In-memory TLS config via TlsServerConfig::from_pem_bytes.
    let tls_cfg = TlsServerConfig::from_pem_bytes(
        TEST_SERVER_CERT_PEM.as_bytes(),
        TEST_SERVER_KEY_PEM.as_bytes(),
    )
    .expect("load test PEMs");
    let cfg = ServerConfig::new(0, "lab", "tls-secret-7", "tlsdb").with_tls_config(tls_cfg);
    let server = LoopbackServer::bind(cfg).unwrap();
    assert!(server.tls_enabled());
    let port = server.port();

    // Trusted CA -> full TLS + MySQL handshake + text query + binary prepared statement + reset!
    let mut tls_client =
        Stage7Client::connect_tls(port, "lab", "tls-secret-7", "tlsdb", TEST_CA_CERT_PEM, true)
            .expect("TLS connection with trusted CA must succeed");

    assert_eq!(
        tls_client.greeting.capabilities,
        SERVER_CAPABILITIES | CLIENT_SSL
    );

    let TextReply::Rows { rows, .. } = tls_client.query("SELECT 1, CURRENT_USER()") else {
        panic!("SELECT over TLS failed");
    };
    assert_eq!(
        rows,
        vec![vec![Some("1".to_owned()), Some("lab@127.0.0.1".to_owned())]]
    );

    // Binary prepared statement over TLS!
    let PrepareReply::Ok { stmt_id, .. } = tls_client.prepare("SELECT ? + ?") else {
        panic!("COM_STMT_PREPARE over TLS failed");
    };
    let BinReply::Rows { rows, .. } =
        tls_client.execute(stmt_id, &[BindParam::Long(19), BindParam::Long(23)], true)
    else {
        panic!("COM_STMT_EXECUTE over TLS failed");
    };
    assert_eq!(rows, vec![vec![BinVal::BigInt(42)]]);
    tls_client.reset_connection();
    tls_client.quit();

    // Verify telemetry recorded tls_active == true.
    let snap = server.telemetry().snapshot();
    assert!(
        snap.connections
            .iter()
            .any(|c| c.authenticated && c.tls_active)
    );

    // Wrong / untrusted CA -> TLS handshake MUST fail explicitly!
    let untrusted = Stage7Client::connect_tls(
        port,
        "lab",
        "tls-secret-7",
        "tlsdb",
        TEST_UNTRUSTED_CA_CERT_PEM,
        true,
    );
    assert!(
        untrusted.is_err(),
        "TLS handshake with untrusted CA must fail explicitly"
    );

    // 2. CLI `--tls-cert` + `--tls-key` smoke verification.
    let dir = temp_test_dir("cli_tls");
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    fs::write(&cert_path, TEST_SERVER_CERT_PEM).unwrap();
    fs::write(&key_path, TEST_SERVER_KEY_PEM).unwrap();

    let bin = env!("CARGO_BIN_EXE_rustsql");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--port",
            "0",
            "--user",
            "lab",
            "--database",
            "clitlsdb",
            "--tls-cert",
            cert_path.to_str().unwrap(),
            "--tls-key",
            key_path.to_str().unwrap(),
        ])
        .env("RUSTSQL_PASSWORD", "cli-tls-pw")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    assert!(
        ready_line.contains("\"tls\":true"),
        "expected tls:true in ready JSON: {ready_line}"
    );
    let port_marker = "\"port\":";
    let port_start = ready_line.find(port_marker).unwrap() + port_marker.len();
    let port_end = ready_line[port_start..].find(',').unwrap() + port_start;
    let cli_port: u16 = ready_line[port_start..port_end].parse().unwrap();

    let mut cli_tls = Stage7Client::connect_tls(
        cli_port,
        "lab",
        "cli-tls-pw",
        "clitlsdb",
        TEST_CA_CERT_PEM,
        true,
    )
    .expect("CLI TLS server connection succeeds");
    let TextReply::Rows { rows, .. } = cli_tls.query("SELECT 1") else {
        panic!("SELECT 1 on CLI TLS failed");
    };
    assert_eq!(rows, vec![vec![Some("1".to_owned())]]);
    cli_tls.quit();

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

/// Waits until the connection runs a query.
fn wait_for_query(client: &mut Stage7Client, connection_id: u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let id = Some(connection_id.to_string());
    loop {
        let reply = client.query("SHOW PROCESSLIST");
        let TextReply::Rows { rows, .. } = &reply else {
            panic!("{reply:?}");
        };
        if (rows.iter()).any(|row| row[0] == id && row[4].as_deref() == Some("Query")) {
            return;
        }
        assert!(Instant::now() < deadline, "the query did not start");
        thread::sleep(Duration::from_millis(1));
    }
}

/// MySQL 8.4.10 ignores a `KILL QUERY` for a connection that runs nothing. It must not hit the next
/// statement, least of all one that ends the transaction.
#[test]
fn kill_query_does_nothing_to_an_idle_connection() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "secret-7", "appdb")).unwrap();
    let connect =
        || Stage7Client::connect_plain(server.port(), "lab", "secret-7", "appdb", true).unwrap();
    let (mut idle, mut killer) = (connect(), connect());
    let is_ok = |reply: &TextReply| !matches!(reply, TextReply::Err { .. });
    let create = "CREATE TABLE t (id INT PRIMARY KEY)";
    assert!(is_ok(&idle.query(create)));
    let kill = format!("KILL QUERY {}", idle.greeting.connection_id);
    let PrepareReply::Ok { stmt_id, .. } = idle.prepare("SELECT COUNT(*) FROM t") else {
        panic!("not prepared");
    };

    for (sql, is_kept) in [
        ("ROLLBACK", false),
        ("COMMIT", true),
        ("ROLLBACK TO SAVEPOINT s", false),
        ("INSERT INTO t VALUES (2)", true),
        ("SELECT * FROM t", true),
        ("SET @a = 1", true),
        ("BEGIN", true),
    ] {
        for before in [
            "DELETE FROM t",
            "BEGIN",
            "SAVEPOINT s",
            "INSERT INTO t VALUES (1)",
        ] {
            assert!(is_ok(&idle.query(before)), "{before}");
        }
        assert!(is_ok(&killer.query(&kill)));
        let reply = idle.query(sql);
        assert!(is_ok(&reply), "{sql}: {reply:?}");
        assert!(is_ok(&killer.query(&kill)));
        let reply = idle.execute(stmt_id, &[], true);
        let BinReply::Rows { rows, .. } = reply else {
            panic!("{sql}: {reply:?}");
        };
        let count = 1 + i64::from(sql.starts_with("INSERT"));
        assert_eq!(
            rows,
            [[BinVal::BigInt(if is_kept { count } else { 0 })]],
            "{sql}"
        );
        assert!(is_ok(&idle.query("COMMIT")));
    }

    // The same for a KILL QUERY that comes when a statement has just ended.
    let stop = Arc::new(AtomicBool::new(false));
    let killing = thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            let mut kills = 0;
            while !stop.load(Ordering::Relaxed) {
                assert!(is_ok(&killer.query(&kill)));
                kills += 1;
            }
            kills
        }
    });
    for _ in 0..300 {
        // This one may be interrupted.
        idle.query("INSERT INTO t VALUES (3)");
        for sql in [
            "BEGIN",
            "SAVEPOINT s",
            "ROLLBACK TO SAVEPOINT s",
            "SET @a = 1",
            "ROLLBACK",
        ] {
            let reply = idle.query(sql);
            assert!(is_ok(&reply), "{sql}: {reply:?}");
        }
    }
    stop.store(true, Ordering::Relaxed);
    assert!(killing.join().unwrap() > 0);
}

#[test]
fn kill_query_and_max_execution_time_cancel_long_queries_cleanly() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "secret-7", "appdb")).unwrap();
    let port = server.port();

    let mut setup = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", true).unwrap();
    assert!(matches!(
        setup.query("CREATE TABLE nums (id INT PRIMARY KEY)"),
        TextReply::Ok { .. }
    ));
    // Insert 240 rows: a 3-way inequality self-join evaluates ~2.3M tuples so cancellation catches
    // it deterministically on both debug and release builds.
    let mut batch = String::from("INSERT INTO nums (id) VALUES ");
    for i in 1..=240 {
        if i > 1 {
            batch.push_str(", ");
        }
        batch.push_str(&format!("({i})"));
    }
    assert!(matches!(
        setup.query(&batch),
        TextReply::Ok {
            affected_rows: 240,
            ..
        }
    ));

    // Unknown connection ID -> 1094 / HY000.
    assert!(matches!(
        setup.query("KILL QUERY 999999"),
        TextReply::Err {
            errno: 1094,
            ref sqlstate,
            ..
        } if sqlstate == "HY000"
    ));

    // 1. Live KILL QUERY cancellation of an active heavy query on connection A from connection B.
    let mut victim = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", true).unwrap();
    let victim_conn_id = victim.greeting.connection_id;
    let TextReply::Rows { rows, .. } = victim.query("SELECT CONNECTION_ID()") else {
        panic!("CONNECTION_ID failed");
    };
    assert_eq!(rows, vec![vec![Some(victim_conn_id.to_string())]]);

    let heavy_sql =
        "SELECT COUNT(*) FROM nums a JOIN nums b ON a.id <= b.id JOIN nums c ON b.id <= c.id";

    let victim_handle = thread::spawn(move || {
        let reply = victim.query(heavy_sql);
        // After interruption, the connection MUST remain alive and execute subsequent queries!
        let follow_up = victim.query("SELECT 1");
        victim.quit();
        (reply, follow_up)
    });

    // A KILL QUERY does nothing before the query is there.
    wait_for_query(&mut setup, victim_conn_id);
    let killer_reply = setup.query(&format!("KILL QUERY {victim_conn_id}"));
    assert!(
        matches!(killer_reply, TextReply::Ok { .. }),
        "KILL QUERY failed: {killer_reply:?}"
    );

    let (victim_reply, follow_up) = victim_handle.join().unwrap();
    assert!(
        matches!(
            victim_reply,
            TextReply::Err {
                errno: 1317,
                ref sqlstate,
                ref message,
            } if sqlstate == "70100" && message.contains("Query execution was interrupted")
        ),
        "expected 1317/70100 interruption on killed query, got {victim_reply:?}"
    );
    assert!(
        matches!(follow_up, TextReply::Rows { ref rows, .. } if rows == &vec![vec![Some("1".to_owned())]]),
        "connection should stay usable after KILL QUERY, got {follow_up:?}"
    );
    setup.quit();

    // 2. Server-level `max_execution_time_ms` timeout budget.
    let bounded_server = LoopbackServer::bind(
        ServerConfig::new(0, "lab", "secret-7", "appdb").with_max_execution_time_ms(Some(15)),
    )
    .unwrap();
    let bport = bounded_server.port();
    let mut bc = Stage7Client::connect_plain(bport, "lab", "secret-7", "appdb", true).unwrap();

    // Fast queries complete well within the 15 ms budget.
    assert!(matches!(
        bc.query("SELECT 1, @@max_execution_time"),
        TextReply::Rows { ref rows, .. } if rows == &vec![vec![Some("1".to_owned()), Some("15".to_owned())]]
    ));

    assert!(matches!(
        bc.query("CREATE TABLE big (id INT PRIMARY KEY)"),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        bc.query(&batch.replace("nums", "big")),
        TextReply::Ok { .. }
    ));

    let started = Instant::now();
    let timeout_reply = bc
        .query("SELECT COUNT(*) FROM big a JOIN big b ON a.id <= b.id JOIN big c ON b.id <= c.id");
    let elapsed = started.elapsed();
    assert!(
        matches!(
            timeout_reply,
            TextReply::Err {
                errno: 1317,
                ref sqlstate,
                ref message,
            } if sqlstate == "70100" && message.contains("Query execution was interrupted")
        ),
        "expected 1317/70100 on max_execution_time_ms budget, got {timeout_reply:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took unexpectedly long: {elapsed:?}"
    );
    bc.quit();
}

#[test]
fn prisma_binary_prepared_limit_and_multi_alter_over_tcp() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "lab", "secret-7", "appdb")).unwrap();
    let port = server.port();
    let mut c = Stage7Client::connect_plain(port, "lab", "secret-7", "appdb", true).unwrap();

    assert!(matches!(
        c.query(
            "CREATE TABLE User ( \
                id INT PRIMARY KEY AUTO_INCREMENT, \
                name VARCHAR(64) NOT NULL, \
                active BOOLEAN NOT NULL DEFAULT false, \
                createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP \
             )"
        ),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("INSERT INTO User (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol')"),
        TextReply::Ok {
            affected_rows: 3,
            ..
        }
    ));

    // 1. Prisma 6 multi-action ALTER TABLE over TCP.
    assert!(matches!(
        c.query(
            "ALTER TABLE User \
                MODIFY COLUMN active BOOLEAN NOT NULL DEFAULT true, \
                MODIFY COLUMN createdAt DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
        ),
        TextReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("INSERT INTO User (id, name) VALUES (4, 'dave')"),
        TextReply::Ok {
            affected_rows: 1,
            ..
        }
    ));

    // 2. INFORMATION_SCHEMA.COLUMNS reports tinyint(1) for BOOLEAN/TINYINT.
    let TextReply::Rows { rows, .. } = c.query(
        "SELECT DATA_TYPE, COLUMN_TYPE FROM INFORMATION_SCHEMA.COLUMNS \
         WHERE TABLE_SCHEMA = 'appdb' AND TABLE_NAME = 'User' AND COLUMN_NAME = 'active'",
    ) else {
        panic!("expected INFORMATION_SCHEMA.COLUMNS rows");
    };
    assert_eq!(
        rows,
        vec![vec![
            Some("tinyint".to_owned()),
            Some("tinyint(1)".to_owned())
        ]]
    );

    // 3. Prisma 6 binary prepared statement `WHERE id = ? LIMIT ? OFFSET ?` with [1, 1, 0].
    let PrepareReply::Ok {
        stmt_id,
        num_cols,
        num_params,
        ..
    } = c.prepare("SELECT id, name FROM User WHERE id = ? LIMIT ? OFFSET ?")
    else {
        panic!("prepare LIMIT ? OFFSET ? failed");
    };
    assert_eq!(num_cols, 2);
    assert_eq!(num_params, 3);

    let BinReply::Rows { rows, .. } = c.execute(
        stmt_id,
        &[
            BindParam::LongLong(1),
            BindParam::LongLong(1),
            BindParam::LongLong(0),
        ],
        true,
    ) else {
        panic!("execute [1, 1, 0] failed");
    };
    assert_eq!(
        rows,
        vec![vec![BinVal::Int(1), BinVal::Text("alice".to_owned())]]
    );

    // Re-execute with OFFSET 1 -> 0 rows.
    let BinReply::Rows { rows, .. } = c.execute(
        stmt_id,
        &[
            BindParam::LongLong(1),
            BindParam::LongLong(1),
            BindParam::LongLong(1),
        ],
        false,
    ) else {
        panic!("execute [1, 1, 1] failed");
    };
    assert!(rows.is_empty());

    // Negative LIMIT param -> 1690 / 22003, as in MySQL 8.4.
    assert!(matches!(
        c.execute(
            stmt_id,
            &[
                BindParam::LongLong(1),
                BindParam::LongLong(-1),
                BindParam::LongLong(0),
            ],
            true,
        ),
        BinReply::Err {
            errno: 1690,
            ref sqlstate,
            ..
        } if sqlstate == "22003"
    ));

    // NULL LIMIT param -> no rows, as in MySQL 8.4.
    assert!(matches!(
        c.execute(
            stmt_id,
            &[BindParam::LongLong(1), BindParam::Null, BindParam::LongLong(0)],
            true,
        ),
        BinReply::Rows { ref rows, .. } if rows.is_empty()
    ));
    c.stmt_close(stmt_id);

    // 4. `LIMIT ?, ?` (offset first, count second) over binary protocol.
    let PrepareReply::Ok {
        stmt_id: comma_id,
        num_params,
        ..
    } = c.prepare("SELECT id FROM User ORDER BY id LIMIT ?, ?")
    else {
        panic!("prepare LIMIT ?, ? failed");
    };
    assert_eq!(num_params, 2);
    let BinReply::Rows { rows, .. } = c.execute(
        comma_id,
        &[BindParam::LongLong(1), BindParam::LongLong(2)],
        true,
    ) else {
        panic!("execute LIMIT ?, ? failed");
    };
    assert_eq!(rows, vec![vec![BinVal::Int(2)], vec![BinVal::Int(3)]]);
    c.stmt_close(comma_id);

    // 5. BUG_0004: Node `mysql2` / Prisma wire encoding sends JS numbers as `MYSQL_TYPE_DOUBLE`
    //    for `LIMIT ? OFFSET ?`. Exact non-negative integral doubles must succeed; fractional or
    //    negative doubles must still return 1210 / HY000.
    let PrepareReply::Ok {
        stmt_id: dbl_id,
        num_params,
        ..
    } = c.prepare("SELECT id, name FROM User ORDER BY id LIMIT ? OFFSET ?")
    else {
        panic!("prepare DOUBLE LIMIT ? OFFSET ? failed");
    };
    assert_eq!(num_params, 2);

    let BinReply::Rows { rows, .. } = c.execute(
        dbl_id,
        &[BindParam::Double(25.0), BindParam::Double(0.0)],
        true,
    ) else {
        panic!("execute DOUBLE [25.0, 0.0] failed");
    };
    assert_eq!(
        rows,
        vec![
            vec![BinVal::Int(1), BinVal::Text("alice".to_owned())],
            vec![BinVal::Int(2), BinVal::Text("bob".to_owned())],
            vec![BinVal::Int(3), BinVal::Text("carol".to_owned())],
            vec![BinVal::Int(4), BinVal::Text("dave".to_owned())],
        ]
    );

    let BinReply::Rows { rows, .. } = c.execute(
        dbl_id,
        &[BindParam::Double(2.0), BindParam::Double(1.0)],
        false,
    ) else {
        panic!("execute DOUBLE [2.0, 1.0] failed");
    };
    assert_eq!(
        rows,
        vec![
            vec![BinVal::Int(2), BinVal::Text("bob".to_owned())],
            vec![BinVal::Int(3), BinVal::Text("carol".to_owned())],
        ]
    );

    assert!(matches!(
        c.execute(
            dbl_id,
            &[BindParam::Double(1.5), BindParam::Double(0.0)],
            true,
        ),
        BinReply::Err {
            errno: 1210,
            ref sqlstate,
            ..
        } if sqlstate == "HY000"
    ));
    assert!(matches!(
        c.execute(
            dbl_id,
            &[BindParam::Double(-1.0), BindParam::Double(0.0)],
            true,
        ),
        BinReply::Err {
            errno: 1210,
            ref sqlstate,
            ..
        } if sqlstate == "HY000"
    ));
    c.stmt_close(dbl_id);

    c.quit();
}
