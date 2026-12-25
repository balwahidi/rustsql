//! Comprehensive Block R3 integration tests: async WAL-streaming read replicas,
//! seeding, startup guards, live DML/DDL/ANALYZE/checkpoint/archive catch-up,
//! concurrent reads, double-crash FPI re-encoding, reconnect/resume, TLS + auth,
//! timeline mismatch & WAL gap fail-closed, read_only/super_read_only (incl. LOAD DATA LOCAL
//! before 0xFB and mid-tx COMMIT), online + offline promotion, CLI tools, and observability.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LOCAL_FILES, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_lenenc_str, write_packet,
};
use rustsql::storage::format::{PAGE_SIZE, Superblock, format_timeline_id_hex};
use rustsql::storage::pager::{DB_FILE_NAME, FilePageStore, PageStore};
use rustsql::storage::wal::{
    FileWalStore, WAL_FILE_NAME, WAL_HEADER_SIZE, WalFrameKind, WalFrameScan, WalHeader, WalStore,
    encode_checkpoint_with_timeline_frame, encode_commit_timed_with_timeline_frame,
    recover_with_expected_timeline, scan_wal_frame,
};
use rustsql::{
    LoopbackServer, REPL_MAGIC, REPL_PROTO_VERSION, ReplErrorCode, ServerConfig, restore_backup,
    seed_replica_from_backup,
};

// Reused loopback test CA + leaf cert (SAN=IP:127.0.0.1,DNS:localhost) from `stage7_server.rs`.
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

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rustsql_r3_{tag}_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// Minimal MySQL Classic Wire Client
// ============================================================================

struct WireClient {
    stream: TcpStream,
}

#[derive(Debug)]
enum QueryReply {
    Ok {
        info: String,
    },
    Err {
        errno: u16,
        msg: String,
    },
    Rows {
        cols: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
    LocalInfileRequest,
}

impl WireClient {
    fn connect(port: u16, user: &str, password: &str, db: &str, local_infile: bool) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect mysql");
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .unwrap();

        let (_seq, greeting) = read_packet(&mut stream, 16 * 1024 * 1024)
            .expect("greeting")
            .expect("eof");
        assert_eq!(greeting[0], 10);
        let nul = greeting[1..].iter().position(|&b| b == 0).unwrap();
        let mut pos = 1 + nul + 1 + 4;
        let mut auth_data = Vec::with_capacity(20);
        auth_data.extend_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        let part2_len = greeting.len().saturating_sub(pos).min(12);
        auth_data.extend_from_slice(&greeting[pos..pos + part2_len]);
        let nonce: [u8; 20] = auth_data[..20].try_into().unwrap();
        let scramble = compute_caching_sha2_scramble(password, &nonce);

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        if local_infile {
            caps |= CLIENT_LOCAL_FILES;
        }
        let mut pkt = Vec::with_capacity(128);
        pkt.extend_from_slice(&caps.to_le_bytes());
        pkt.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        pkt.push(45);
        pkt.extend_from_slice(&[0u8; 23]);
        pkt.extend_from_slice(user.as_bytes());
        pkt.push(0);
        pkt.push(scramble.len() as u8);
        pkt.extend_from_slice(&scramble);
        pkt.extend_from_slice(db.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        pkt.push(0);

        write_packet(&mut stream, 1, &pkt).expect("send handshake");
        let (_s, mut resp) = read_packet(&mut stream, 16 * 1024 * 1024)
            .expect("handshake reply")
            .expect("eof");
        if resp == [0x01, 0x03] {
            let (_s2, ok) = read_packet(&mut stream, 16 * 1024 * 1024)
                .expect("fast auth ok")
                .expect("eof");
            resp = ok;
        }
        assert_eq!(
            resp[0],
            0x00,
            "auth failed: {:?}",
            String::from_utf8_lossy(&resp)
        );
        Self { stream }
    }

    fn query(&mut self, sql: &str) -> QueryReply {
        let mut req = Vec::with_capacity(1 + sql.len());
        req.push(COM_QUERY);
        req.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &req).expect("write COM_QUERY");
        let (_seq, first) = read_packet(&mut self.stream, 16 * 1024 * 1024)
            .expect("read reply")
            .expect("eof");
        match first[0] {
            0x00 => {
                let mut pos = 1usize;
                let _ = read_lenenc_int(&first, &mut pos);
                let _ = read_lenenc_int(&first, &mut pos);
                pos += 4;
                let info = if pos < first.len() {
                    String::from_utf8_lossy(&first[pos..]).into_owned()
                } else {
                    String::new()
                };
                QueryReply::Ok { info }
            }
            0xFF => {
                let errno = u16::from_le_bytes([first[1], first[2]]);
                let msg = String::from_utf8_lossy(&first[9..]).into_owned();
                QueryReply::Err { errno, msg }
            }
            0xFB => QueryReply::LocalInfileRequest,
            _ => {
                let mut pos0 = 0usize;
                let col_count = read_lenenc_int(&first, &mut pos0).unwrap() as usize;
                let mut cols = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_s, pkt) = read_packet(&mut self.stream, 16 * 1024 * 1024)
                        .unwrap()
                        .expect("eof");
                    let mut p = 0usize;
                    // skip catalog, schema, table, org_table, read name
                    for idx in 0..5 {
                        let len = read_lenenc_int(&pkt, &mut p).unwrap() as usize;
                        if idx == 4 {
                            cols.push(String::from_utf8_lossy(&pkt[p..p + len]).into_owned());
                        }
                        p += len;
                    }
                }
                let mut rows = Vec::new();
                loop {
                    let (_s, pkt) = read_packet(&mut self.stream, 16 * 1024 * 1024)
                        .unwrap()
                        .expect("eof");
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        break;
                    }
                    if pkt[0] == 0xFF {
                        let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
                        let msg = String::from_utf8_lossy(&pkt[9..]).into_owned();
                        return QueryReply::Err { errno, msg };
                    }
                    let mut p = 0usize;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if pkt[p] == 0xFB {
                            row.push(None);
                            p += 1;
                        } else {
                            let len = read_lenenc_int(&pkt, &mut p).unwrap() as usize;
                            row.push(Some(String::from_utf8_lossy(&pkt[p..p + len]).into_owned()));
                            p += len;
                        }
                    }
                    rows.push(row);
                }
                QueryReply::Rows { cols, rows }
            }
        }
    }

    fn exec_ok(&mut self, sql: &str) -> String {
        match self.query(sql) {
            QueryReply::Ok { info } => info,
            QueryReply::Err { errno, msg } => panic!("SQL '{sql}' failed ({errno}): {msg}"),
            _other => panic!("SQL '{sql}' returned unexpected reply"),
        }
    }

    fn query_rows(&mut self, sql: &str) -> (Vec<String>, Vec<Vec<Option<String>>>) {
        match self.query(sql) {
            QueryReply::Rows { cols, rows } => (cols, rows),
            QueryReply::Err { errno, msg } => panic!("SQL '{sql}' failed ({errno}): {msg}"),
            _ => panic!("SQL '{sql}' did not return rows"),
        }
    }

    fn expect_err(&mut self, sql: &str, expected_errno: u16) -> String {
        match self.query(sql) {
            QueryReply::Err { errno, msg } => {
                assert_eq!(
                    errno, expected_errno,
                    "SQL '{sql}': expected {expected_errno}, got {errno}: {msg}"
                );
                msg
            }
            QueryReply::LocalInfileRequest => {
                panic!("SQL '{sql}' unexpectedly sent 0xFB before rejecting!")
            }
            _ => panic!("SQL '{sql}' unexpectedly succeeded"),
        }
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = write_lenenc_str;
    }

    fn prepare_and_exec_err(&mut self, sql: &str, expected_errno: u16) -> String {
        let mut req = Vec::with_capacity(1 + sql.len());
        req.push(0x16); // COM_STMT_PREPARE
        req.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &req).expect("write COM_STMT_PREPARE");
        let (_seq, first) = read_packet(&mut self.stream, 16 * 1024 * 1024)
            .expect("prepare reply")
            .expect("eof");
        if first[0] == 0xFF {
            let errno = u16::from_le_bytes([first[1], first[2]]);
            let msg = String::from_utf8_lossy(&first[9..]).into_owned();
            assert_eq!(errno, expected_errno, "PREPARE '{sql}': {msg}");
            return msg;
        }
        assert_eq!(first[0], 0x00, "unexpected PREPARE reply");
        let stmt_id = u32::from_le_bytes([first[1], first[2], first[3], first[4]]);
        let num_cols = u16::from_le_bytes([first[5], first[6]]) as usize;
        let num_params = u16::from_le_bytes([first[7], first[8]]) as usize;
        for _ in 0..num_params {
            let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                .unwrap()
                .expect("eof");
        }
        if num_params > 0 {
            let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                .unwrap()
                .expect("eof");
        }
        for _ in 0..num_cols {
            let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                .unwrap()
                .expect("eof");
        }
        if num_cols > 0 {
            let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                .unwrap()
                .expect("eof");
        }
        assert_eq!(num_params, 0, "helper expects zero-param prepared stmt");
        let mut exec = Vec::with_capacity(10);
        exec.push(0x17); // COM_STMT_EXECUTE
        exec.extend_from_slice(&stmt_id.to_le_bytes());
        exec.push(0); // flags
        exec.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        write_packet(&mut self.stream, 0, &exec).expect("write COM_STMT_EXECUTE");
        let (_s, reply) = read_packet(&mut self.stream, 16 * 1024 * 1024)
            .expect("exec reply")
            .expect("eof");
        assert_eq!(
            reply[0], 0xFF,
            "COM_STMT_EXECUTE '{sql}' unexpectedly succeeded"
        );
        let errno = u16::from_le_bytes([reply[1], reply[2]]);
        let msg = String::from_utf8_lossy(&reply[9..]).into_owned();
        assert_eq!(errno, expected_errno, "EXECUTE '{sql}': {msg}");
        msg
    }
}

fn parse_prom_metric(body: &str, name: &str) -> String {
    body.lines()
        .find_map(|line| {
            let rest = line.strip_prefix(name)?;
            rest.strip_prefix(' ').map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("missing Prometheus sample '{name}' in:\n{body}"))
}

#[allow(clippy::too_many_arguments)]
fn raw_repl_open_stream(
    repl_port: u16,
    user: &str,
    password: &str,
    replica_id: &str,
    expected_tid: [u8; 16],
    start_gen: u64,
    start_lsn: u64,
    extra_trailing: &[u8],
) -> (TcpStream, u8, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", repl_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let read_f = |s: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut h = [0u8; 5];
        s.read_exact(&mut h).unwrap();
        let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let mut p = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut p).unwrap();
        }
        (h[0], p)
    };
    let (k, hello) = read_f(&mut s);
    assert_eq!(k, 1, "expected ServerHello");
    assert_eq!(&hello[0..8], &REPL_MAGIC);
    let mut nonce = [0u8; 20];
    nonce.copy_from_slice(&hello[10..30]);
    let scramble = compute_caching_sha2_scramble(password, &nonce);

    let mut auth = Vec::new();
    auth.extend_from_slice(&REPL_MAGIC);
    auth.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
    auth.extend_from_slice(&(user.len() as u16).to_le_bytes());
    auth.extend_from_slice(user.as_bytes());
    auth.extend_from_slice(&scramble);
    auth.extend_from_slice(&(replica_id.len() as u16).to_le_bytes());
    auth.extend_from_slice(replica_id.as_bytes());
    auth.extend_from_slice(&expected_tid);
    auth.extend_from_slice(&start_gen.to_le_bytes());
    auth.extend_from_slice(&start_lsn.to_le_bytes());
    auth.extend_from_slice(extra_trailing);

    let mut hdr = [0u8; 5];
    hdr[0] = 2;
    hdr[1..5].copy_from_slice(&(auth.len() as u32).to_le_bytes());
    s.write_all(&hdr).unwrap();
    s.write_all(&auth).unwrap();
    s.flush().unwrap();

    let (rk, rp) = read_f(&mut s);
    (s, rk, rp)
}

fn read_repl_error_until_forbidden(s: &mut TcpStream) -> (ReplErrorCode, String) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut h = [0u8; 5];
        s.read_exact(&mut h).expect("expected frame before close");
        let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let mut p = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut p).expect("read frame payload");
        }
        if h[0] == 4 {
            let code = match p[0] {
                1 => ReplErrorCode::AuthFailed,
                2 => ReplErrorCode::Forbidden,
                3 => ReplErrorCode::TooManyReplicas,
                4 => ReplErrorCode::TimelineMismatch,
                5 => ReplErrorCode::WalGap,
                7 => ReplErrorCode::Halted,
                _ => ReplErrorCode::ProtocolError,
            };
            let mlen = u16::from_le_bytes([p[1], p[2]]) as usize;
            let msg = String::from_utf8_lossy(&p[3..3 + mlen]).into_owned();
            return (code, msg);
        }
    }
    panic!("timed out waiting for FRAME_ERROR on active replication stream");
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect metrics");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut body = String::new();
    s.read_to_string(&mut body).unwrap();
    body
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut cond: F) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for: {desc}");
}

fn read_wal_gen(dir: &Path) -> u64 {
    let bytes = fs::read(dir.join(WAL_FILE_NAME)).expect("read rustsql.wal");
    WalHeader::decode_and_verify(&bytes).unwrap().wal_generation
}

fn read_db_tid(dir: &Path) -> [u8; 16] {
    let mut ps = FilePageStore::open(dir).unwrap();
    let mut p0 = Box::new([0u8; PAGE_SIZE]);
    ps.read_page(0, &mut p0).unwrap();
    Superblock::decode_without_size_check(&p0)
        .unwrap()
        .0
        .timeline_id
}

fn read_db_checkpoint_lsn(dir: &Path) -> u64 {
    let mut ps = FilePageStore::open(dir).unwrap();
    let mut p0 = Box::new([0u8; PAGE_SIZE]);
    ps.read_page(0, &mut p0).unwrap();
    Superblock::decode_without_size_check(&p0)
        .unwrap()
        .0
        .checkpoint_lsn
}

fn raw_repl_handshake_error(
    repl_port: u16,
    user: &str,
    password: &str,
    expected_tid: [u8; 16],
    start_gen: u64,
    start_lsn: u64,
) -> (ReplErrorCode, String) {
    let mut s = TcpStream::connect(("127.0.0.1", repl_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let read_f = |s: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut h = [0u8; 5];
        s.read_exact(&mut h).unwrap();
        let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let mut p = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut p).unwrap();
        }
        (h[0], p)
    };
    let (k, hello) = read_f(&mut s);
    assert_eq!(k, 1, "expected ServerHello");
    assert_eq!(&hello[0..8], &REPL_MAGIC);
    let mut nonce = [0u8; 20];
    nonce.copy_from_slice(&hello[10..30]);
    let scramble = compute_caching_sha2_scramble(password, &nonce);

    let mut auth = Vec::new();
    auth.extend_from_slice(&REPL_MAGIC);
    auth.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
    auth.extend_from_slice(&(user.len() as u16).to_le_bytes());
    auth.extend_from_slice(user.as_bytes());
    auth.extend_from_slice(&scramble);
    let rid = b"raw-probe";
    auth.extend_from_slice(&(rid.len() as u16).to_le_bytes());
    auth.extend_from_slice(rid);
    auth.extend_from_slice(&expected_tid);
    auth.extend_from_slice(&start_gen.to_le_bytes());
    auth.extend_from_slice(&start_lsn.to_le_bytes());

    let mut hdr = [0u8; 5];
    hdr[0] = 2;
    hdr[1..5].copy_from_slice(&(auth.len() as u32).to_le_bytes());
    s.write_all(&hdr).unwrap();
    s.write_all(&auth).unwrap();
    s.flush().unwrap();

    let (ek, ep) = read_f(&mut s);
    assert_eq!(ek, 4, "expected FRAME_ERROR, got {ek}");
    let code = match ep[0] {
        1 => ReplErrorCode::AuthFailed,
        2 => ReplErrorCode::Forbidden,
        3 => ReplErrorCode::TooManyReplicas,
        4 => ReplErrorCode::TimelineMismatch,
        5 => ReplErrorCode::WalGap,
        7 => ReplErrorCode::Halted,
        _ => ReplErrorCode::ProtocolError,
    };
    let mlen = u16::from_le_bytes([ep[1], ep[2]]) as usize;
    let msg = String::from_utf8_lossy(&ep[3..3 + mlen]).into_owned();
    (code, msg)
}

#[test]
fn end_to_end_wal_streaming_ddl_dml_analyze_checkpoint_archive_double_crash_and_observability() {
    let root = TempDir::new("e2e");
    let prim_dir = root.path().join("primary");
    let arch_dir = root.path().join("archive");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();
    fs::create_dir_all(&arch_dir).unwrap();

    // 1. Start Primary with WAL archiving + replication + metrics.
    let prim_cfg = ServerConfig::new(0, "root", "secretpw", "app")
        .with_data_dir(&prim_dir)
        .with_wal_archive_dir(&arch_dir)
        .with_replication_port(0)
        .with_wal_keep_bytes(0) // Force archive catch-up when replica falls behind a checkpoint!
        .with_metrics_port(0);
    let mut primary = LoopbackServer::bind(prim_cfg).expect("bind primary");
    let prim_port = primary.port();
    let repl_port = primary.replication_port().unwrap();
    let prim_metrics_addr = primary.metrics_addr().unwrap();

    let mut pc = WireClient::connect(prim_port, "root", "secretpw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(64), qty INT)");
    pc.exec_ok("INSERT INTO items VALUES (1, 'alpha', 10), (2, 'beta', 20)");
    pc.exec_ok("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'readerpw'");
    pc.exec_ok("GRANT SELECT ON app.* TO 'reader'@'127.0.0.1'");

    // Verify contextual keywords remain usable as table/column identifiers!
    pc.exec_ok("CREATE TABLE replica (status INT, start INT, stop INT, promote INT, replicas INT)");
    pc.exec_ok("INSERT INTO replica VALUES (1, 2, 3, 4, 5)");

    // 2. Take hot backup on live primary & seed replica WITHOUT forking timeline_id!
    let bkp_report = primary.hot_backup(&bkp_dir).expect("hot backup");
    assert!(bkp_report.manifest.backup_lsn.unwrap_or(0) > 0);
    let seed_report = seed_replica_from_backup(&bkp_dir, &rep_dir).expect("seed replica");
    assert_eq!(seed_report.total_rows, 3);
    assert!(
        !rep_dir.join("rustsql.auth").exists(),
        "standby must not inherit primary grants"
    );
    // Verify seed preserved rustsql.db and rustsql.wal bit-for-bit with source backup!
    assert_eq!(
        fs::read(bkp_dir.join(DB_FILE_NAME)).unwrap(),
        fs::read(rep_dir.join(DB_FILE_NAME)).unwrap(),
        "seed_replica_from_backup must not mutate rustsql.db"
    );
    assert_eq!(
        fs::read(bkp_dir.join(WAL_FILE_NAME)).unwrap(),
        fs::read(rep_dir.join(WAL_FILE_NAME)).unwrap(),
        "seed_replica_from_backup must not mutate rustsql.wal"
    );

    // Verify standby startup guard refuses --wal-archive-dir!
    let bad_cfg = ServerConfig::new(0, "root", "secretpw", "app")
        .with_data_dir(&rep_dir)
        .with_wal_archive_dir(root.path().join("bad_arch"))
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "secretpw");
    assert!(
        LoopbackServer::bind(bad_cfg).is_err(),
        "standby must refuse --wal-archive-dir"
    );

    // 3. Start Standby replica (note different startup `--database` name `otherdb` to verify
    //    bind_with_catalog passes `persist_if_new = false` and never writes a local CREATE DATABASE!).
    let rep_cfg = ServerConfig::new(0, "root", "secretpw", "otherdb")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "secretpw")
        .with_metrics_port(0);
    let mut replica = LoopbackServer::bind(rep_cfg).expect("bind replica");
    let rep_port = replica.port();
    let rep_metrics_addr = replica.metrics_addr().unwrap();

    // Standby must NOT have created `otherdb` locally!
    let mut rc = WireClient::connect(rep_port, "root", "secretpw", "app", false);
    rc.exec_ok("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'readerpw'");
    rc.exec_ok("GRANT SELECT ON app.* TO 'reader'@'127.0.0.1'");
    rc.exec_ok("CREATE USER 'manager'@'127.0.0.1' IDENTIFIED BY 'managerpw'");
    rc.exec_ok("GRANT ALL PRIVILEGES ON *.* TO 'manager'@'127.0.0.1' WITH GRANT OPTION");
    let mut manager = WireClient::connect(rep_port, "manager", "managerpw", "app", false);
    manager.expect_err(
        "CREATE USER 'other_reader'@'127.0.0.1' IDENTIFIED BY 'readerpw'",
        1290,
    );
    manager.quit();
    let (_, dbs) = rc.query_rows("SHOW DATABASES");
    assert!(
        !dbs.iter().any(|r| r[0].as_deref() == Some("otherdb")),
        "standby startup must NOT persist a local CREATE DATABASE commit: {dbs:?}"
    );

    // Wait for connected status.
    wait_until(Duration::from_secs(5), "standby connected", || {
        replica.replica_controller().status().connected
    });

    // 4. Stream live DML, DDL, ANALYZE TABLE, and multiple UPDATEs (generating PageDeltas on primary!).
    for i in 3..=20 {
        pc.exec_ok(&format!("INSERT INTO items VALUES ({i}, 'item-{i}', {i})"));
    }
    pc.exec_ok("UPDATE items SET qty = 999 WHERE id = 1");
    pc.exec_ok("UPDATE items SET qty = 1000 WHERE id = 1");
    pc.exec_ok("UPDATE items SET qty = 1001 WHERE id = 1");
    pc.exec_ok("CREATE INDEX idx_items_qty ON items (qty)");
    pc.exec_ok("ALTER TABLE items ADD COLUMN note VARCHAR(32) DEFAULT 'ok'");
    pc.exec_ok("CREATE VIEW v_items AS SELECT id, name, qty FROM items WHERE qty >= 1000");
    let (_, _analyze_rows) = pc.query_rows("ANALYZE TABLE items");
    pc.exec_ok("CREATE TABLE extra_tbl (k INT PRIMARY KEY, v VARCHAR(32))");
    pc.exec_ok("INSERT INTO extra_tbl VALUES (42, 'hello')");

    // Verify standby catches up completely (including ANALYZE TABLE statistics!).
    wait_until(
        Duration::from_secs(10),
        "replica caught up DML/DDL/ANALYZE",
        || {
            let count_ok = matches!(
                rc.query("SELECT COUNT(*) FROM app.items"),
                QueryReply::Rows { ref rows, .. }
                    if rows.first().and_then(|r| r[0].as_deref()) == Some("20")
            );
            let extra_ok = matches!(
                rc.query("SHOW TABLES FROM app LIKE 'extra_tbl'"),
                QueryReply::Rows { ref rows, .. } if !rows.is_empty()
            );
            let view_ok = matches!(
                rc.query("SELECT qty FROM app.v_items WHERE id = 1"),
                QueryReply::Rows { ref rows, .. }
                    if rows.first().and_then(|r| r[0].as_deref()) == Some("1001")
            );
            let prim_stats = {
                let pcat = primary.catalog().lock();
                pcat.table_stats("items")
                    .or_else(|| pcat.table_stats("app.items"))
            };
            let rep_stats = {
                let rcat = replica.catalog().lock();
                rcat.table_stats("items")
                    .or_else(|| rcat.table_stats("app.items"))
            };
            let cache_ok = replica
                .catalog()
                .cached_table_stats("items")
                .or_else(|| replica.catalog().cached_table_stats("app.items"))
                .is_some_and(|st| st.row_count == 20);
            let stats_ok = prim_stats
                .zip(rep_stats)
                .is_some_and(|(p, r)| p.row_count == 20 && r == p);
            count_ok && extra_ok && view_ok && stats_ok && cache_ok
        },
    );

    // 5. Verify standby local WAL re-encoded first touch of modified pages as FpiPage!
    let rep_wal_bytes = fs::read(rep_dir.join(WAL_FILE_NAME)).unwrap();
    let rep_wal_gen = WalHeader::decode_and_verify(&rep_wal_bytes)
        .unwrap()
        .wal_generation;
    let mut fpi_seen = 0usize;
    let mut pos = WAL_HEADER_SIZE;
    while pos < rep_wal_bytes.len() {
        match scan_wal_frame(&rep_wal_bytes, pos, rep_wal_gen) {
            WalFrameScan::Valid(f) => {
                if f.kind == WalFrameKind::FpiPage {
                    fpi_seen += 1;
                }
                pos += f.total_len;
            }
            _ => break,
        }
    }
    assert!(
        fpi_seen > 0,
        "standby local WAL must re-encode first-touch pages as full 8 KiB FpiPage frames"
    );

    // 6. Test `SHOW REPLICAS`, `SHOW REPLICA STATUS`, Prometheus `/metrics`, `SHOW GLOBAL STATUS`,
    //    and `performance_schema.rustsql_storage_metrics`!
    let (_, prim_replicas) = pc.query_rows("SHOW REPLICAS");
    assert_eq!(
        prim_replicas.len(),
        1,
        "expected 1 connected replica: {prim_replicas:?}"
    );

    let (_, rep_status) = rc.query_rows("SHOW REPLICA STATUS");
    assert_eq!(rep_status.len(), 1);
    assert_eq!(rep_status[0][0].as_deref(), Some("STANDBY"));
    assert_eq!(rep_status[0][1].as_deref(), Some("ON"));
    assert_eq!(rep_status[0][2].as_deref(), Some("YES"));

    // Wait for standby to report caught-up lag == 0 against idle primary, then check all 10 values!
    wait_until(Duration::from_secs(5), "standby lag caught up to 0", || {
        let st = replica.replica_controller().status();
        st.connected && st.lag_lsn == 0 && st.lag_us == 0
    });
    let metrics_body = http_get(rep_metrics_addr, "/metrics");
    let repl_names: Vec<&str> = metrics_body
        .lines()
        .filter_map(|line| line.strip_prefix("# TYPE rustsql_"))
        .map(|rest| rest.split_whitespace().next().unwrap())
        .collect();
    let mut sorted = repl_names.clone();
    sorted.sort();
    assert_eq!(
        repl_names, sorted,
        "Prometheus metric families must be strictly ASCII sorted!"
    );
    for expected in [
        "replication_applied_lsn",
        "replication_bytes_received_total",
        "replication_bytes_sent_total",
        "replication_connected",
        "replication_connected_replicas",
        "replication_is_replica",
        "replication_lag_lsn",
        "replication_lag_seconds",
        "replication_received_lsn",
        "replication_reconnects_total",
    ] {
        assert!(
            repl_names.contains(&expected),
            "missing Prometheus metric rustsql_{expected}"
        );
    }
    let applied_v: u64 = parse_prom_metric(&metrics_body, "rustsql_replication_applied_lsn")
        .parse()
        .unwrap();
    let recv_v: u64 = parse_prom_metric(&metrics_body, "rustsql_replication_received_lsn")
        .parse()
        .unwrap();
    let rx_bytes: u64 =
        parse_prom_metric(&metrics_body, "rustsql_replication_bytes_received_total")
            .parse()
            .unwrap();
    let tx_bytes: u64 = parse_prom_metric(&metrics_body, "rustsql_replication_bytes_sent_total")
        .parse()
        .unwrap();
    let lag_secs: f64 = parse_prom_metric(&metrics_body, "rustsql_replication_lag_seconds")
        .parse()
        .unwrap();
    assert_eq!(
        parse_prom_metric(&metrics_body, "rustsql_replication_is_replica"),
        "1"
    );
    assert_eq!(
        parse_prom_metric(&metrics_body, "rustsql_replication_connected"),
        "1"
    );
    assert_eq!(
        parse_prom_metric(&metrics_body, "rustsql_replication_connected_replicas"),
        "0"
    );
    assert_eq!(
        parse_prom_metric(&metrics_body, "rustsql_replication_lag_lsn"),
        "0"
    );
    assert_eq!(lag_secs, 0.0, "idle caught-up standby must report lag 0");
    assert_eq!(
        parse_prom_metric(&metrics_body, "rustsql_replication_reconnects_total"),
        "0"
    );
    assert!(applied_v > 0 && recv_v >= applied_v);
    assert!(rx_bytes > 0 && tx_bytes > 0);
    let prim_metrics = http_get(prim_metrics_addr, "/metrics");
    assert!(prim_metrics.contains("rustsql_replication_connected_replicas 1"));

    // `SHOW GLOBAL STATUS` and `performance_schema.rustsql_storage_metrics`
    let (_, gstatus) = rc.query_rows("SHOW GLOBAL STATUS LIKE 'Rustsql_replication_%'");
    assert!(
        gstatus.iter().any(
            |r| r[0].as_deref() == Some("Rustsql_replication_is_replica")
                && r[1].as_deref() == Some("1")
        ),
        "missing Rustsql_replication_is_replica in SHOW GLOBAL STATUS: {gstatus:?}"
    );
    let (_, pfs_rows) = rc.query_rows(
        "SELECT metric_name, metric_value FROM performance_schema.rustsql_storage_metrics WHERE subsystem = 'replication'",
    );
    assert!(
        pfs_rows.len() >= 10,
        "expected >= 10 replication rows in rustsql_storage_metrics, got {pfs_rows:?}"
    );

    // Non-SUPER user rejected with 1227 on replication commands!
    let mut non_super = WireClient::connect(rep_port, "reader", "readerpw", "app", false);
    non_super.expect_err("SHOW REPLICA STATUS", 1227);
    non_super.expect_err("SHOW REPLICAS", 1227);
    non_super.expect_err("START REPLICA", 1227);
    non_super.expect_err("STOP REPLICA", 1227);
    non_super.expect_err("PROMOTE REPLICA", 1227);
    non_super.quit();

    // 7. Concurrent standby reads while primary writes continuously + idle explicit `BEGIN`!
    let mut idle_tx_reader = WireClient::connect(rep_port, "root", "secretpw", "app", false);
    idle_tx_reader.exec_ok("BEGIN");
    let (_, _snap) = idle_tx_reader.query_rows("SELECT COUNT(*) FROM items");
    // Autocommit reader must NOT be starved by standby applier waiting on idle explicit BEGIN!
    let stop_readers = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop_readers);
    let reader_handle = thread::spawn(move || {
        let mut c = WireClient::connect(rep_port, "root", "secretpw", "app", false);
        let mut reads = 0u64;
        while !reader_stop.load(Ordering::Acquire) {
            let (_, rows) = c.query_rows("SELECT COUNT(*) FROM items");
            assert!(rows[0][0].as_deref().unwrap().parse::<u64>().unwrap() >= 20);
            reads += 1;
            if reads >= 5 {
                break;
            }
        }
        c.quit();
        reads
    });
    pc.exec_ok("INSERT INTO items VALUES (21, 'during-idle-begin', 21, 'ok')");
    let reads_done = reader_handle.join().unwrap();
    assert!(
        reads_done >= 5,
        "autocommit reader was starved during idle BEGIN!"
    );
    idle_tx_reader.exec_ok("ROLLBACK");
    idle_tx_reader.quit();
    wait_until(
        Duration::from_secs(5),
        "row 21 replicated after idle BEGIN ended",
        || {
            let (_, rows) = rc.query_rows("SELECT COUNT(*) FROM items WHERE id = 21");
            rows[0][0].as_deref() == Some("1")
        },
    );

    // 8. Stop replica, trigger primary checkpoint + WAL recycle (archiving completed segment!),
    //    write more rows, restart replica -> MUST catch up seamlessly via WAL archive!
    rc.exec_ok("STOP REPLICA");
    wait_until(Duration::from_secs(5), "standby stopped", || {
        !replica.replica_controller().status().running
    });
    let stopped_st = replica.replica_controller().status();
    assert_eq!(stopped_st.lag_lsn, 0);
    assert_eq!(stopped_st.lag_us, 0);
    let gen_before = primary
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .0;
    primary.catalog().checkpoint().expect("primary checkpoint");
    pc.exec_ok("INSERT INTO items VALUES (22, 'after-cp-1', 22, 'ok')");
    primary
        .catalog()
        .checkpoint()
        .expect("primary checkpoint 2");
    pc.exec_ok("INSERT INTO items VALUES (23, 'after-cp-2', 23, 'ok')");
    let gen_after = primary
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .0;
    assert!(gen_after >= gen_before + 2, "expected >= 2 WAL recycles");

    rc.exec_ok("START REPLICA");
    wait_until(Duration::from_secs(10), "catch-up via WAL archive", || {
        let (_, rows) = rc.query_rows("SELECT COUNT(*) FROM items WHERE id IN (22, 23)");
        rows[0][0].as_deref() == Some("2")
    });

    // 9. Verify standby local WAL double-crash recovery after shutting down cleanly and reopening.
    rc.quit();
    replica.shutdown();
    drop(replica);
    {
        let mut ps = FilePageStore::open(&rep_dir).unwrap();
        let mut ws = FileWalStore::open(&rep_dir).unwrap();
        let rec =
            recover_with_expected_timeline(&mut ps, &mut ws, None).expect("standby wal recover");
        assert!(
            rec.wal_generation >= 1,
            "unexpected recovery wal_generation: {}",
            rec.wal_generation
        );
        assert!(
            rec.last_lsn > 0 || rec.checkpoint_lsn > 0,
            "expected positive LSN after recovery: {rec:?}"
        );
        assert_eq!(rec.discarded_uncommitted_txs, 0);
    }

    // 10. Reopen standby, verify data survives, test PROMOTE REPLICA rejection inside tx,
    //     then promote online, verify timeline forked + writes allowed + old primary isolated!
    let rep_cfg2 = ServerConfig::new(0, "root", "secretpw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "secretpw");
    let mut replica2 = LoopbackServer::bind(rep_cfg2).expect("reopen replica");
    let rep_port2 = replica2.port();
    let mut rc2 = WireClient::connect(rep_port2, "root", "secretpw", "app", false);
    wait_until(
        Duration::from_secs(5),
        "reopened replica sees row 23",
        || {
            let (_, rows) = rc2.query_rows("SELECT COUNT(*) FROM items WHERE id = 23");
            rows[0][0].as_deref() == Some("1")
        },
    );

    // Unpromoted standby MUST refuse clearing read_only / super_read_only!
    rc2.expect_err("SET GLOBAL super_read_only = OFF", 1290);
    rc2.expect_err("SET GLOBAL read_only = OFF", 1290);
    // BACKUP DATABASE TO remains allowed for SUPER even on standbys!
    let standby_bkp = root.path().join("standby_backup");
    let (_, bkp_res) = rc2.query_rows(&format!(
        "BACKUP DATABASE TO '{}'",
        standby_bkp.display().to_string().replace('\\', "/")
    ));
    assert_eq!(bkp_res.len(), 1);

    // PROMOTE REPLICA rejected inside active transaction!
    rc2.exec_ok("BEGIN");
    rc2.expect_err("PROMOTE REPLICA", 1235);
    rc2.exec_ok("ROLLBACK");

    let old_tid = replica2
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;
    rc2.exec_ok("PROMOTE REPLICA");
    let new_tid = replica2
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;
    assert_ne!(old_tid, new_tid, "PROMOTE REPLICA must fork timeline_id!");
    assert!(!replica2.runtime_config().super_read_only());
    assert!(!replica2.runtime_config().read_only());
    assert_eq!(replica2.replica_controller().status().lag_lsn, 0);
    assert_eq!(replica2.replica_controller().status().lag_us, 0);

    // Promoted replica now accepts writes, isolated from primary!
    rc2.exec_ok("INSERT INTO items VALUES (99, 'promoted-only', 99, 'ok')");
    pc.exec_ok("INSERT INTO items VALUES (100, 'primary-only', 100, 'ok')");
    thread::sleep(Duration::from_millis(200));
    let (_, r99) = rc2.query_rows("SELECT COUNT(*) FROM items WHERE id = 99");
    let (_, r100) = rc2.query_rows("SELECT COUNT(*) FROM items WHERE id = 100");
    let (_, p99) = pc.query_rows("SELECT COUNT(*) FROM items WHERE id = 99");
    assert_eq!(r99[0][0].as_deref(), Some("1"));
    assert_eq!(r100[0][0].as_deref(), Some("0"));
    assert_eq!(p99[0][0].as_deref(), Some("0"));

    rc2.quit();
    pc.quit();
    replica2.shutdown();
    primary.shutdown();
}

#[test]
fn tls_auth_rejection_timeline_mismatch_and_wal_gap_fail_closed() {
    let root = TempDir::new("tls_sec");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    let forked_dir = root.path().join("forked");
    fs::create_dir_all(&prim_dir).unwrap();

    let ca_path = root.path().join("ca.pem");
    let bad_ca_path = root.path().join("bad_ca.pem");
    let cert_path = root.path().join("server.pem");
    let key_path = root.path().join("server.key");
    fs::write(&ca_path, TEST_CA_CERT_PEM).unwrap();
    fs::write(&bad_ca_path, TEST_UNTRUSTED_CA_CERT_PEM).unwrap();
    fs::write(&cert_path, TEST_SERVER_CERT_PEM).unwrap();
    fs::write(&key_path, TEST_SERVER_KEY_PEM).unwrap();

    // 1. Plain primary for auth/timeline/gap error code probes (no WAL archive, wal_keep_bytes=0).
    let plain_cfg = ServerConfig::new(0, "root", "rootpw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0)
        .with_wal_keep_bytes(0);
    let mut plain_prim = LoopbackServer::bind(plain_cfg).unwrap();
    let repl_port = plain_prim.replication_port().unwrap();
    let mut pc = WireClient::connect(plain_prim.port(), "root", "rootpw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE t (id INT PRIMARY KEY)");
    pc.exec_ok("INSERT INTO t VALUES (1)");
    pc.exec_ok("CREATE USER 'non_super'@'127.0.0.1' IDENTIFIED BY 'ns_pw'");
    pc.exec_ok("GRANT SELECT ON app.* TO 'non_super'@'127.0.0.1'");

    let tid = plain_prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;

    // Wrong password -> AuthFailed.
    let (code, _) = raw_repl_handshake_error(repl_port, "root", "wrongpw", tid, 1, 0);
    assert_eq!(code, ReplErrorCode::AuthFailed);

    // Non-SUPER user -> Forbidden.
    let (code, _) = raw_repl_handshake_error(repl_port, "non_super", "ns_pw", tid, 1, 0);
    assert_eq!(code, ReplErrorCode::Forbidden);

    // Timeline mismatch -> TimelineMismatch (also verify restored backup forks timeline!).
    plain_prim.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();
    restore_backup(&bkp_dir, &forked_dir).unwrap();
    let forked_tid = read_db_tid(&forked_dir);
    assert_ne!(tid, forked_tid);
    let (code, _) = raw_repl_handshake_error(repl_port, "root", "rootpw", forked_tid, 1, 0);
    assert_eq!(code, ReplErrorCode::TimelineMismatch);

    // Checkpoint & recycle with wal_keep_bytes = 0 and no archive -> WalGap!
    let old_gen = plain_prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .0;
    pc.exec_ok("INSERT INTO t VALUES (2)");
    plain_prim.catalog().checkpoint().unwrap();
    let new_gen = plain_prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .0;
    assert!(new_gen > old_gen);
    let (code, msg) = raw_repl_handshake_error(repl_port, "root", "rootpw", tid, old_gen, 1);
    assert_eq!(code, ReplErrorCode::WalGap, "expected WalGap, got {msg}");

    pc.quit();
    plain_prim.shutdown();

    // 2. TLS replication: primary with TLS cert/key, standby with trusted CA succeeds, untrusted CA fails!
    let tls_prim_dir = root.path().join("tls_prim");
    let tls_bkp_dir = root.path().join("tls_bkp");
    let tls_rep_dir = root.path().join("tls_rep");
    let tls_bad_rep_dir = root.path().join("tls_bad_rep");
    fs::create_dir_all(&tls_prim_dir).unwrap();

    let tls_prim_cfg = ServerConfig::new(0, "root", "rootpw", "app")
        .with_data_dir(&tls_prim_dir)
        .with_tls_files(&cert_path, &key_path)
        .with_replication_port(0)
        .with_max_replicas(1);
    let mut tls_prim = LoopbackServer::bind(tls_prim_cfg).unwrap();
    let tls_repl_port = tls_prim.replication_port().unwrap();
    let mut tpc = WireClient::connect(tls_prim.port(), "root", "rootpw", "app", false);
    tpc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    tpc.exec_ok("CREATE TABLE sec (id INT PRIMARY KEY, v VARCHAR(32))");
    tpc.exec_ok("INSERT INTO sec VALUES (1, 'encrypted')");
    tls_prim.hot_backup(&tls_bkp_dir).unwrap();
    seed_replica_from_backup(&tls_bkp_dir, &tls_rep_dir).unwrap();
    seed_replica_from_backup(&tls_bkp_dir, &tls_bad_rep_dir).unwrap();

    // Untrusted CA must fail to connect with a TLS/certificate error!
    let bad_cfg = ServerConfig::new(0, "root", "rootpw", "app")
        .with_data_dir(&tls_bad_rep_dir)
        .with_replica_of(format!("127.0.0.1:{tls_repl_port}"), "root", "rootpw")
        .with_replica_tls_ca(&bad_ca_path);
    let mut bad_rep = LoopbackServer::bind(bad_cfg).unwrap();
    wait_until(
        Duration::from_secs(5),
        "untrusted CA error recorded",
        || bad_rep.replica_controller().status().last_error.is_some(),
    );
    let bad_err = bad_rep
        .replica_controller()
        .status()
        .last_error
        .unwrap()
        .to_ascii_lowercase();
    assert!(!bad_rep.replica_controller().status().connected);
    assert!(
        bad_err.contains("certificate")
            || bad_err.contains("tls")
            || bad_err.contains("unknown issuer")
            || bad_err.contains("invalid"),
        "expected TLS/cert error in last_error, got: {bad_err}"
    );
    bad_rep.shutdown();

    // Slot must have been recovered cleanly after failed TLS connection so trusted CA connects!
    let good_cfg = ServerConfig::new(0, "root", "rootpw", "app")
        .with_data_dir(&tls_rep_dir)
        .with_replica_of(format!("127.0.0.1:{tls_repl_port}"), "root", "rootpw")
        .with_replica_tls_ca(&ca_path);
    let mut good_rep = LoopbackServer::bind(good_cfg).unwrap();
    wait_until(Duration::from_secs(5), "TLS replica connected", || {
        good_rep.replica_controller().status().connected
    });
    assert!(good_rep.replica_controller().status().tls);

    // TooManyReplicas on TLS primary must close cleanly WITHOUT emitting plaintext FRAME_ERROR!
    let mut overflow = TcpStream::connect(("127.0.0.1", tls_repl_port)).unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 64];
    let n = overflow.read(&mut buf).unwrap_or(0);
    assert_eq!(
        n,
        0,
        "TLS primary must NOT send plaintext bytes on TooManyReplicas, got {:?}",
        &buf[..n]
    );

    tpc.exec_ok("INSERT INTO sec VALUES (2, 'streamed-tls')");
    let mut trc = WireClient::connect(good_rep.port(), "root", "rootpw", "app", false);
    wait_until(Duration::from_secs(5), "TLS row replicated", || {
        let (_, rows) = trc.query_rows("SELECT v FROM sec WHERE id = 2");
        rows.first().and_then(|r| r[0].as_deref()) == Some("streamed-tls")
    });

    tpc.quit();
    trc.quit();
    good_rep.shutdown();
    tls_prim.shutdown();
}

#[test]
fn read_only_and_super_read_only_coupling_load_data_before_0xfb_and_mid_tx_commit() {
    let root = TempDir::new("readonly");
    let data_dir = root.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let cfg = ServerConfig::new(0, "root", "rootpw", "app")
        .with_data_dir(&data_dir)
        .with_local_infile(true);
    let mut srv = LoopbackServer::bind(cfg).unwrap();
    let port = srv.port();

    let mut admin = WireClient::connect(port, "root", "rootpw", "app", true);
    admin.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    admin.exec_ok("CREATE TABLE ro_t (id INT PRIMARY KEY, v VARCHAR(32))");
    admin.exec_ok("INSERT INTO ro_t VALUES (1, 'init')");
    admin.exec_ok("CREATE USER 'writer'@'127.0.0.1' IDENTIFIED BY 'wpw'");
    admin.exec_ok("GRANT ALL PRIVILEGES ON app.* TO 'writer'@'127.0.0.1'");

    let mut writer = WireClient::connect(port, "writer", "wpw", "app", true);

    // Enable read_only = ON: non-SUPER blocked on DML/DDL/ANALYZE/LOCK WRITE/LOAD DATA LOCAL (before 0xFB!),
    // while SUPER can still write.
    admin.exec_ok("SET GLOBAL read_only = ON");
    writer.expect_err("INSERT INTO ro_t VALUES (2, 'no')", 1290);
    writer.expect_err("UPDATE ro_t SET v = 'no' WHERE id = 1", 1290);
    writer.expect_err("DELETE FROM ro_t WHERE id = 1", 1290);
    writer.expect_err("CREATE TABLE ro_t2 (id INT PRIMARY KEY)", 1290);
    writer.expect_err("ANALYZE TABLE ro_t", 1290);
    writer.expect_err("LOCK TABLES ro_t WRITE", 1290);
    // Crucial: expect_err panics if 0xFB is sent!
    writer.expect_err("LOAD DATA LOCAL INFILE 'dummy.csv' INTO TABLE ro_t", 1290);
    // COM_STMT_EXECUTE, MultiUpdate, MultiDelete, and account DDL must also be rejected with 1290!
    writer.prepare_and_exec_err("INSERT INTO ro_t VALUES (99, 'prep')", 1290);
    writer.expect_err(
        "UPDATE ro_t a JOIN ro_t b ON a.id = b.id SET a.v = 'no'",
        1290,
    );
    writer.expect_err("DELETE a FROM ro_t a JOIN ro_t b ON a.id = b.id", 1290);
    // Grant CREATE USER to a non-SUPER admin user so privilege check passes and 1290 is hit!
    admin.exec_ok("SET GLOBAL read_only = OFF");
    admin.exec_ok("CREATE USER 'user_mgr'@'127.0.0.1' IDENTIFIED BY 'umpw'");
    admin.exec_ok("GRANT ALL PRIVILEGES ON *.* TO 'user_mgr'@'127.0.0.1' WITH GRANT OPTION");
    admin.exec_ok("REVOKE SUPER ON *.* FROM 'user_mgr'@'127.0.0.1'");
    admin.exec_ok("SET GLOBAL read_only = ON");
    let mut user_mgr = WireClient::connect(port, "user_mgr", "umpw", "app", false);
    user_mgr.expect_err("CREATE USER 'ro_u'@'127.0.0.1' IDENTIFIED BY 'pw'", 1290);
    user_mgr.quit();
    // SUPER still allowed when only read_only = ON.
    admin.exec_ok("INSERT INTO ro_t VALUES (2, 'super-ok')");

    // Coupling: super_read_only = ON forces read_only = ON; blocks even SUPER!
    admin.exec_ok("SET GLOBAL read_only = OFF");
    admin.exec_ok("SET GLOBAL super_read_only = ON");
    let (_, ro_val) = admin.query_rows("SELECT @@read_only, @@super_read_only");
    assert_eq!(ro_val[0][0].as_deref(), Some("1"));
    assert_eq!(ro_val[0][1].as_deref(), Some("1"));
    admin.expect_err("INSERT INTO ro_t VALUES (3, 'no-super')", 1290);
    admin.expect_err("LOAD DATA LOCAL INFILE 'dummy.csv' INTO TABLE ro_t", 1290);
    admin.prepare_and_exec_err("INSERT INTO ro_t VALUES (98, 'prep-super')", 1290);
    admin.expect_err("CREATE USER 'sro_u'@'127.0.0.1' IDENTIFIED BY 'pw'", 1290);
    // BACKUP DATABASE TO remains allowed for SUPER even under super_read_only!
    let bkp = root.path().join("ro_bkp");
    let (_, bkp_rows) = admin.query_rows(&format!(
        "BACKUP DATABASE TO '{}'",
        bkp.display().to_string().replace('\\', "/")
    ));
    assert_eq!(bkp_rows.len(), 1);

    // Coupling: read_only = OFF clears super_read_only = OFF.
    admin.exec_ok("SET GLOBAL read_only = OFF");
    let (_, ro_val2) = admin.query_rows("SELECT @@read_only, @@super_read_only");
    assert_eq!(ro_val2[0][0].as_deref(), Some("0"));
    assert_eq!(ro_val2[0][1].as_deref(), Some("0"));

    // Mid-tx COMMIT rejected with 1290 if read_only turned ON after buffered writes!
    writer.exec_ok("BEGIN");
    writer.exec_ok("INSERT INTO ro_t VALUES (4, 'buffered')");
    admin.exec_ok("SET GLOBAL read_only = ON");
    writer.expect_err("COMMIT", 1290);
    writer.exec_ok("ROLLBACK");
    let (_, cnt) = admin.query_rows("SELECT COUNT(*) FROM ro_t WHERE id = 4");
    assert_eq!(cnt[0][0].as_deref(), Some("0"));

    // Mid-tx COMMIT rejected with 1290 even for SUPER when super_read_only turns ON mid-tx!
    admin.exec_ok("BEGIN");
    admin.exec_ok("INSERT INTO ro_t VALUES (5, 'super-buffered')");
    admin.exec_ok("SET GLOBAL super_read_only = ON");
    admin.expect_err("COMMIT", 1290);
    admin.exec_ok("ROLLBACK");
    let (_, cnt5) = admin.query_rows("SELECT COUNT(*) FROM ro_t WHERE id = 5");
    assert_eq!(cnt5[0][0].as_deref(), Some("0"));

    writer.quit();
    admin.quit();
    srv.shutdown();
}

#[test]
fn offline_cli_replica_init_and_replica_promote() {
    let root = TempDir::new("cli");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    // Seed primary using LoopbackServer + hot backup.
    let prim_cfg = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&prim_dir);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("CREATE TABLE cli_t (id INT PRIMARY KEY)");
    pc.exec_ok("INSERT INTO cli_t VALUES (7)");
    prim.hot_backup(&bkp_dir).unwrap();
    pc.quit();
    prim.shutdown();

    let bin = env!("CARGO_BIN_EXE_rustsql");
    let init_out = Command::new(bin)
        .args([
            "replica-init",
            "--backup-dir",
            bkp_dir.to_str().unwrap(),
            "--target-dir",
            rep_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run replica-init");
    assert!(
        init_out.status.success(),
        "replica-init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert_eq!(read_db_tid(&bkp_dir), read_db_tid(&rep_dir));
    assert_eq!(read_wal_gen(&bkp_dir), read_wal_gen(&rep_dir));

    // Persist a standby guard before invoking offline promotion.
    {
        let config = ServerConfig::new(0, "root", "pw", "app")
            .with_data_dir(&rep_dir)
            .with_replica_of("127.0.0.1:1", "root", "pw");
        let mut standby = LoopbackServer::bind(config).unwrap();
        let mut client = WireClient::connect(standby.port(), "root", "pw", "app", false);
        client.exec_ok("SET PERSIST_ONLY super_read_only=ON");
        client.quit();
        standby.shutdown();
    }

    let pre_tid = read_db_tid(&rep_dir);
    let pre_gen = read_wal_gen(&rep_dir);
    let pre_lsn = read_db_checkpoint_lsn(&rep_dir);

    let cfg_path = rep_dir.join("rustsql.auto.cnf");
    let saved = fs::read(&cfg_path).unwrap();
    fs::write(&cfg_path, "not JSON").unwrap();
    let failed = Command::new(bin)
        .args(["replica-promote", "--data-dir", rep_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert_eq!(read_db_tid(&rep_dir), pre_tid);
    assert_eq!(read_wal_gen(&rep_dir), pre_gen);
    fs::write(&cfg_path, saved).unwrap();

    let promo_out = Command::new(bin)
        .args(["replica-promote", "--data-dir", rep_dir.to_str().unwrap()])
        .output()
        .expect("run replica-promote");
    assert!(
        promo_out.status.success(),
        "replica-promote failed: {}",
        String::from_utf8_lossy(&promo_out.stderr)
    );
    let post_tid = read_db_tid(&rep_dir);
    let post_gen = read_wal_gen(&rep_dir);
    let post_lsn = read_db_checkpoint_lsn(&rep_dir);
    assert_ne!(pre_tid, post_tid);
    assert_eq!(post_gen, pre_gen + 1);
    assert!(post_lsn >= pre_lsn);
    let stdout = String::from_utf8_lossy(&promo_out.stdout);
    assert!(stdout.contains(&format_timeline_id_hex(pre_tid).unwrap()));
    assert!(stdout.contains(&format_timeline_id_hex(post_tid).unwrap()));
    {
        let mut promoted =
            LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "app").with_data_dir(&rep_dir))
                .unwrap();
        let mut client = WireClient::connect(promoted.port(), "root", "pw", "app", false);
        assert_eq!(
            client.query_rows("SELECT @@read_only, @@super_read_only").1,
            vec![vec![Some("0".into()), Some("0".into())]]
        );
        client.exec_ok("INSERT INTO cli_t VALUES (8)");
        client.quit();
        promoted.shutdown();
    }

    // replica-init must refuse a non-empty target_dir!
    let nonempty = root.path().join("nonempty");
    fs::create_dir_all(&nonempty).unwrap();
    fs::write(nonempty.join("sentinel.txt"), b"keep").unwrap();
    let nonempty_out = Command::new(bin)
        .args([
            "replica-init",
            "--backup-dir",
            bkp_dir.to_str().unwrap(),
            "--target-dir",
            nonempty.to_str().unwrap(),
        ])
        .output()
        .expect("run replica-init on nonempty");
    assert!(
        !nonempty_out.status.success(),
        "replica-init must refuse non-empty target_dir"
    );

    // replica-init must refuse a symlink target_dir (best-effort when OS permits creating symlinks).
    let link_target = root.path().join("link_target");
    let link_path = root.path().join("symlink_dir");
    fs::create_dir_all(&link_target).unwrap();
    #[cfg(unix)]
    let made_link = std::os::unix::fs::symlink(&link_target, &link_path).is_ok();
    #[cfg(windows)]
    let made_link = std::os::windows::fs::symlink_dir(&link_target, &link_path).is_ok();
    if made_link {
        let sym_out = Command::new(bin)
            .args([
                "replica-init",
                "--backup-dir",
                bkp_dir.to_str().unwrap(),
                "--target-dir",
                link_path.to_str().unwrap(),
            ])
            .output()
            .expect("run replica-init on symlink");
        assert!(
            !sym_out.status.success(),
            "replica-init must refuse symlink target_dir"
        );
    }

    // replica-promote must refuse a live locked data_dir!
    let live_cfg = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&rep_dir);
    let mut live_srv = LoopbackServer::bind(live_cfg).unwrap();
    let locked_out = Command::new(bin)
        .args(["replica-promote", "--data-dir", rep_dir.to_str().unwrap()])
        .output()
        .expect("run replica-promote on live dir");
    assert!(
        !locked_out.status.success(),
        "replica-promote must refuse live locked data_dir"
    );
    live_srv.shutdown();

    // CLI flag & env validation: reject --replica-password, stray --replica-user/--replica-tls-ca,
    // and explicitly empty RUSTSQL_REPLICA_PASSWORD even when RUSTSQL_PASSWORD is set.
    let pw_flag = Command::new(bin)
        .args(["serve", "--replica-password=secret"])
        .output()
        .unwrap();
    assert!(!pw_flag.status.success());
    let stray_user = Command::new(bin)
        .args(["serve", "--replica-user", "repl"])
        .output()
        .unwrap();
    assert!(!stray_user.status.success());
    let stray_ca = Command::new(bin)
        .args(["serve", "--replica-tls-ca", "ca.pem"])
        .output()
        .unwrap();
    assert!(!stray_ca.status.success());
    let empty_env = Command::new(bin)
        .args(["serve", "--replica-of", "127.0.0.1:3307"])
        .env("RUSTSQL_REPLICA_PASSWORD", "")
        .env("RUSTSQL_PASSWORD", "fallback_must_not_be_used")
        .output()
        .unwrap();
    assert!(
        !empty_env.status.success(),
        "explicit empty RUSTSQL_REPLICA_PASSWORD must fail closed"
    );
}

#[test]
fn retained_segments_catchup_max_replicas_cap_and_double_crash_torn_page_healing() {
    let root = TempDir::new("retained_cap_crash");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    // Primary with NO archive dir, wal_keep_bytes = 8 MiB, max_replicas = 1!
    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0)
        .with_max_replicas(1)
        .with_wal_keep_bytes(8 * 1024 * 1024);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE dc (id INT PRIMARY KEY, val VARCHAR(64))");
    pc.exec_ok("INSERT INTO dc VALUES (1, 'v0')");

    prim.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();

    // Primary writes, updates same row repeatedly (PageDeltas), and checkpoints past 2 generations
    // BEFORE standby connects — standby must catch up purely from in-memory `retained_segments`!
    pc.exec_ok("UPDATE dc SET val = 'v1' WHERE id = 1");
    pc.exec_ok("UPDATE dc SET val = 'v2' WHERE id = 1");
    prim.catalog().checkpoint().unwrap();
    pc.exec_ok("UPDATE dc SET val = 'v3' WHERE id = 1");
    pc.exec_ok("INSERT INTO dc VALUES (2, 'second')");
    prim.catalog().checkpoint().unwrap();
    pc.exec_ok("UPDATE dc SET val = 'v4-final' WHERE id = 1");

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
    wait_until(
        Duration::from_secs(5),
        "standby caught up from retained_segments",
        || {
            let (_, r1) = rc.query_rows("SELECT val FROM dc WHERE id = 1");
            let (_, r2) = rc.query_rows("SELECT val FROM dc WHERE id = 2");
            r1.first().and_then(|r| r[0].as_deref()) == Some("v4-final")
                && r2.first().and_then(|r| r[0].as_deref()) == Some("second")
        },
    );

    // Enforce max_replicas = 1: a second concurrent replication client gets TooManyReplicas!
    let tid = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;
    let mut raw = TcpStream::connect(("127.0.0.1", repl_port)).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut hdr = [0u8; 5];
    raw.read_exact(&mut hdr).unwrap();
    assert_eq!(
        hdr[0], 4,
        "expected immediate FRAME_ERROR for max_replicas overflow"
    );
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut ep = vec![0u8; len];
    raw.read_exact(&mut ep).unwrap();
    assert_eq!(ep[0], ReplErrorCode::TooManyReplicas as u8);
    let _ = tid;

    // Now simulate double-crash torn data page on standby's `rustsql.db`:
    // Stop replica cleanly? No, flush-free drop via shutting down only after recording local WAL!
    // Write one more update in the current active WAL generation before shutting down `rep`
    // while keeping its local WAL intact so we can corrupt a data page on disk and verify FPI heals it!
    pc.exec_ok("UPDATE dc SET val = 'v5-after-torn' WHERE id = 1");
    wait_until(
        Duration::from_secs(5),
        "standby applied v5-after-torn",
        || {
            let (_, r1) = rc.query_rows("SELECT val FROM dc WHERE id = 1");
            r1.first().and_then(|r| r[0].as_deref()) == Some("v5-after-torn")
        },
    );
    rc.quit();
    // Copy raw DB + WAL before graceful shutdown checkpoints/recycles them!
    let pre_shutdown_db = fs::read(rep_dir.join(DB_FILE_NAME)).unwrap();
    let active_wal_snapshot = fs::read(rep_dir.join(WAL_FILE_NAME)).unwrap();
    let active_gen = WalHeader::decode_and_verify(&active_wal_snapshot)
        .unwrap()
        .wal_generation;
    let mut first_data_fpi_pid = None;
    let mut pos = WAL_HEADER_SIZE;
    while pos < active_wal_snapshot.len() {
        match scan_wal_frame(&active_wal_snapshot, pos, active_gen) {
            WalFrameScan::Valid(f) => {
                if f.kind == WalFrameKind::FpiPage && f.page_id > 0 {
                    first_data_fpi_pid = Some(f.page_id);
                    break;
                }
                pos += f.total_len;
            }
            _ => break,
        }
    }
    let torn_pid = first_data_fpi_pid.expect("standby local WAL must have a data-page FPI");
    rep.shutdown();
    drop(rep);

    // Restore the pre-shutdown DB + active WAL and zero-fill `torn_pid` inside `rustsql.db`!
    fs::write(rep_dir.join(DB_FILE_NAME), &pre_shutdown_db).unwrap();
    fs::write(rep_dir.join(WAL_FILE_NAME), &active_wal_snapshot).unwrap();
    {
        let mut ps = FilePageStore::open(&rep_dir).unwrap();
        let zeroed = [0u8; PAGE_SIZE];
        ps.write_page(torn_pid, &zeroed).unwrap();
        ps.sync_all().unwrap();
    }
    // Recovery MUST heal the torn page cleanly from standby's re-encoded FPI!
    {
        let mut ps = FilePageStore::open(&rep_dir).unwrap();
        let mut ws = FileWalStore::open(&rep_dir).unwrap();
        let rec = recover_with_expected_timeline(&mut ps, &mut ws, None)
            .expect("double-crash recovery must heal torn page from standby FPI");
        assert!(rec.replayed_pages > 0);
    }

    pc.quit();
    prim.shutdown();
}

#[test]
fn mid_gen_hot_backup_seed_page0_modification_no_crc_mismatch() {
    let root = TempDir::new("midgen_p0");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE p0_base (id INT PRIMARY KEY, v VARCHAR(64))");
    pc.exec_ok("INSERT INTO p0_base VALUES (1, 'a'), (2, 'b')");

    // Mid-generation hot backup (no manual checkpoint beforehand!).
    prim.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();

    // Primary allocates multiple new tables & pages (mutating Page 0 repeatedly in the same gen!).
    for idx in 1..=5 {
        pc.exec_ok(&format!(
            "CREATE TABLE p0_extra_{idx} (id INT PRIMARY KEY, v VARCHAR(64))"
        ));
        pc.exec_ok(&format!(
            "INSERT INTO p0_extra_{idx} VALUES ({idx}, 'page0-mod-{idx}')"
        ));
    }

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
    wait_until(
        Duration::from_secs(10),
        "standby replicated Page 0 changes with no CRC32 mismatch",
        || {
            matches!(
                rc.query("SELECT v FROM p0_extra_5 WHERE id = 5"),
                QueryReply::Rows { ref rows, .. }
                    if rows.first().and_then(|r| r[0].as_deref()) == Some("page0-mod-5")
            )
        },
    );
    assert!(
        rep.replica_controller().status().last_error.is_none(),
        "unexpected replica error: {:?}",
        rep.replica_controller().status().last_error
    );

    rc.quit();
    pc.quit();
    rep.shutdown();
    prim.shutdown();
}

#[test]
fn primary_checkpoint_restart_empty_gen_does_not_reuse_lsn() {
    let root = TempDir::new("cp_restart_lsn");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE cp_t (id INT PRIMARY KEY, v VARCHAR(32))");
    pc.exec_ok("INSERT INTO cp_t VALUES (1, 'before-cp')");

    // Trigger checkpoint so cp_frame_lsn must be persisted onto Page 0 before new empty gen!
    prim.catalog().checkpoint().unwrap();
    let pre_restart_lsn = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .1;

    // Hot backup right after checkpoint while new WAL gen is empty, then seed standby.
    prim.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();

    // Restart primary while new generation is completely empty (32-byte header).
    pc.quit();
    prim.shutdown();
    drop(prim);
    let pre_restart_cp_lsn = read_db_checkpoint_lsn(&prim_dir);
    assert_eq!(
        pre_restart_cp_lsn, pre_restart_lsn,
        "Page 0 checkpoint_lsn must persist cp_frame_lsn"
    );
    assert_eq!(
        fs::metadata(prim_dir.join(WAL_FILE_NAME)).unwrap().len(),
        WAL_HEADER_SIZE as u64
    );

    let prim_cfg2 = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim2 = LoopbackServer::bind(prim_cfg2).unwrap();
    let repl_port2 = prim2.replication_port().unwrap();
    let post_restart_lsn = prim2
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .1;
    assert!(
        post_restart_lsn >= pre_restart_lsn,
        "restart reused LSN! pre={pre_restart_lsn}, post={post_restart_lsn}"
    );

    let mut pc2 = WireClient::connect(prim2.port(), "root", "pw", "app", false);
    pc2.exec_ok("INSERT INTO cp_t VALUES (2, 'after-restart')");

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port2}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
    wait_until(
        Duration::from_secs(5),
        "standby catches up after primary checkpoint+restart with no LSN reuse",
        || {
            matches!(
                rc.query("SELECT v FROM cp_t WHERE id = 2"),
                QueryReply::Rows { ref rows, .. }
                    if rows.first().and_then(|r| r[0].as_deref()) == Some("after-restart")
            )
        },
    );

    rc.quit();
    pc2.quit();
    rep.shutdown();
    prim2.shutdown();
}

#[test]
fn mid_stream_revoke_super_drop_user_and_password_rotation_terminate_replicas() {
    let root = TempDir::new("midstream_auth");
    let prim_dir = root.path().join("primary");
    fs::create_dir_all(&prim_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE USER 'r1'@'127.0.0.1' IDENTIFIED BY 'p1'");
    pc.exec_ok("GRANT SUPER ON *.* TO 'r1'@'127.0.0.1'");
    pc.exec_ok("CREATE USER 'r2'@'127.0.0.1' IDENTIFIED BY 'p2'");
    pc.exec_ok("GRANT SUPER ON *.* TO 'r2'@'127.0.0.1'");
    pc.exec_ok("CREATE USER 'r3'@'127.0.0.1' IDENTIFIED BY 'p3'");
    pc.exec_ok("GRANT SUPER ON *.* TO 'r3'@'127.0.0.1'");

    let tid = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;

    let (mut s1, k1, _) = raw_repl_open_stream(repl_port, "r1", "p1", "rid-1", tid, 1, 0, &[]);
    assert_eq!(k1, 3, "expected AuthOk for r1");
    let (mut s2, k2, _) = raw_repl_open_stream(repl_port, "r2", "p2", "rid-2", tid, 1, 0, &[]);
    assert_eq!(k2, 3, "expected AuthOk for r2");
    let (mut s3, k3, _) = raw_repl_open_stream(repl_port, "r3", "p3", "rid-3", tid, 1, 0, &[]);
    assert_eq!(k3, 3, "expected AuthOk for r3");

    pc.exec_ok("REVOKE SUPER ON *.* FROM 'r1'@'127.0.0.1'");
    pc.exec_ok("ALTER USER 'r2'@'127.0.0.1' IDENTIFIED BY 'p2-rotated'");
    pc.exec_ok("DROP USER 'r3'@'127.0.0.1'");

    let (c1, _) = read_repl_error_until_forbidden(&mut s1);
    assert_eq!(c1, ReplErrorCode::Forbidden);
    let (c2, _) = read_repl_error_until_forbidden(&mut s2);
    assert_eq!(c2, ReplErrorCode::Forbidden);
    let (c3, _) = read_repl_error_until_forbidden(&mut s3);
    assert_eq!(c3, ReplErrorCode::Forbidden);

    pc.quit();
    prim.shutdown();
}

#[test]
fn reset_persist_and_persist_only_standby_lock_and_restart_coupling() {
    let root = TempDir::new("persist_ro");
    let data_dir = root.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // 1. Non-SUPER GRANT_OPTION user denied RESET PERSIST on read_only/super_read_only/bare!
    {
        let cfg = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&data_dir);
        let mut srv = LoopbackServer::bind(cfg).unwrap();
        let mut root_c = WireClient::connect(srv.port(), "root", "pw", "app", false);
        root_c.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
        root_c.exec_ok("CREATE USER 'grant_only'@'127.0.0.1' IDENTIFIED BY 'gp'");
        root_c.exec_ok("GRANT ALL PRIVILEGES ON *.* TO 'grant_only'@'127.0.0.1' WITH GRANT OPTION");
        root_c.exec_ok("REVOKE SUPER ON *.* FROM 'grant_only'@'127.0.0.1'");

        root_c.exec_ok("SET PERSIST super_read_only = ON");
        let mut go = WireClient::connect(srv.port(), "grant_only", "gp", "app", false);
        go.expect_err("RESET PERSIST read_only", 1227);
        go.expect_err("RESET PERSIST super_read_only", 1227);
        go.expect_err("RESET PERSIST", 1227);
        go.quit();

        // Coupling persisted across restart: super_read_only=ON then read_only=OFF -> OFF/OFF!
        root_c.exec_ok("SET PERSIST read_only = OFF");
        let (_, vals) = root_c.query_rows("SELECT @@read_only, @@super_read_only");
        assert_eq!(vals[0][0].as_deref(), Some("0"));
        assert_eq!(vals[0][1].as_deref(), Some("0"));
        root_c.quit();
        srv.shutdown();
    }

    {
        let cfg2 = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&data_dir);
        let mut srv2 = LoopbackServer::bind(cfg2).unwrap();
        let mut rc = WireClient::connect(srv2.port(), "root", "pw", "app", false);
        let (_, vals) = rc.query_rows("SELECT @@read_only, @@super_read_only");
        assert_eq!(vals[0][0].as_deref(), Some("0"));
        assert_eq!(vals[0][1].as_deref(), Some("0"));
        rc.quit();
        srv2.shutdown();
    }

    // 2. Unpromoted standby rejects SET PERSIST_ONLY read_only/super_read_only=OFF and RESET PERSIST;
    //    PROMOTE REPLICA clears persisted read_only/super_read_only so restart stays writable!
    let prim_dir = root.path().join("prim");
    let bkp_dir = root.path().join("bkp");
    let rep_dir = root.path().join("rep");
    fs::create_dir_all(&prim_dir).unwrap();
    let mut prim =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "app").with_data_dir(&prim_dir))
            .unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE p_t (id INT PRIMARY KEY)");
    prim.hot_backup(&bkp_dir).unwrap();
    pc.quit();
    prim.shutdown();

    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();
    {
        let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
            .with_data_dir(&rep_dir)
            .with_replica_of("127.0.0.1:1", "root", "pw");
        let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
        let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
        rc.exec_ok("SET PERSIST_ONLY super_read_only = ON");
        rc.expect_err("SET PERSIST_ONLY read_only = OFF", 1290);
        rc.expect_err("SET PERSIST_ONLY super_read_only = OFF", 1290);
        rc.expect_err("RESET PERSIST super_read_only", 1290);
        rc.expect_err("RESET PERSIST", 1290);
        rc.exec_ok("PROMOTE REPLICA");
        rc.quit();
        rep.shutdown();
    }
    // Restart promoted server WITHOUT --replica-of: must come up writable (OFF/OFF)!
    {
        let post_cfg = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&rep_dir);
        let mut post = LoopbackServer::bind(post_cfg).unwrap();
        let mut pc = WireClient::connect(post.port(), "root", "pw", "app", false);
        let (_, vals) = pc.query_rows("SELECT @@read_only, @@super_read_only");
        assert_eq!(vals[0][0].as_deref(), Some("0"));
        assert_eq!(vals[0][1].as_deref(), Some("0"));
        pc.exec_ok("INSERT INTO p_t VALUES (1)");
        pc.quit();
        post.shutdown();
    }
}

#[test]
fn seed_replica_rejects_disallowed_manifest_files_and_unsafe_names() {
    let root = TempDir::new("seed_allowlist");
    let prim_dir = root.path().join("prim");
    let bkp_dir = root.path().join("bkp");
    fs::create_dir_all(&prim_dir).unwrap();
    let mut prim =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "app").with_data_dir(&prim_dir))
            .unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("CREATE TABLE s_t (id INT PRIMARY KEY)");
    pc.quit();
    prim.hot_backup(&bkp_dir).unwrap();
    prim.shutdown();

    let orig_manifest = fs::read_to_string(bkp_dir.join("backup-manifest.json")).unwrap();
    for (bad_name, create_file) in [
        ("rustsql.archive.json", true),
        ("rustsql.auto.cnf", true),
        ("bad:stream", false),
    ] {
        let tweaked_bkp = root
            .path()
            .join(format!("bkp_{}", bad_name.replace(['.', ':'], "_")));
        fs::create_dir_all(&tweaked_bkp).unwrap();
        for entry in fs::read_dir(&bkp_dir).unwrap() {
            let entry = entry.unwrap();
            let dst = tweaked_bkp.join(entry.file_name());
            fs::copy(entry.path(), &dst).unwrap();
        }
        if create_file {
            fs::write(tweaked_bkp.join(bad_name), b"{}").unwrap();
        }
        let needle = "\"rustsql.db\":";
        let injected = orig_manifest.replacen(
            needle,
            &format!("\"{bad_name}\": \"0000000000000000000000000000000000000000000000000000000000000000\", {needle}"),
            1,
        );
        fs::write(tweaked_bkp.join("backup-manifest.json"), injected).unwrap();
        let target = root
            .path()
            .join(format!("rep_{}", bad_name.replace(['.', ':'], "_")));
        assert!(
            seed_replica_from_backup(&tweaked_bkp, &target).is_err(),
            "seed_replica_from_backup must reject '{bad_name}'"
        );
    }
}

#[test]
fn replica_id_validation_duplicate_rejection_trailing_bytes_and_oversized_auth() {
    let root = TempDir::new("rid_proto");
    let prim_dir = root.path().join("prim");
    fs::create_dir_all(&prim_dir).unwrap();
    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    let tid = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn()
        .2;

    // Empty, control-char, >128-byte replica_id, and trailing byte all rejected with ProtocolError!
    let long_id = "x".repeat(129);
    for (rid, trailing) in [
        ("", &[][..]),
        ("bad\nid", &[][..]),
        (long_id.as_str(), &[][..]),
        ("valid-trailing", &[0xAA][..]),
    ] {
        let (_s, k, p) = raw_repl_open_stream(repl_port, "root", "pw", rid, tid, 1, 0, trailing);
        assert_eq!(k, 4, "expected FRAME_ERROR for rid='{rid}'");
        assert_eq!(p[0], ReplErrorCode::ProtocolError as u8);
    }

    // Duplicate active replica_id rejected!
    let (s_active, k_ok, _) =
        raw_repl_open_stream(repl_port, "root", "pw", "dup-id", tid, 1, 0, &[]);
    assert_eq!(k_ok, 3, "expected AuthOk for first dup-id");
    let (_s_dup, k_dup, p_dup) =
        raw_repl_open_stream(repl_port, "root", "pw", "dup-id", tid, 1, 0, &[]);
    assert_eq!(k_dup, 4, "expected FRAME_ERROR for duplicate replica_id");
    assert_eq!(p_dup[0], ReplErrorCode::ProtocolError as u8);
    drop(s_active);

    // Oversized pre-auth FRAME_CLIENT_AUTH (> 4 KiB) closes connection cleanly!
    let mut s_big = TcpStream::connect(("127.0.0.1", repl_port)).unwrap();
    s_big
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut h = [0u8; 5];
    s_big.read_exact(&mut h).unwrap();
    let hlen = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
    let mut hp = vec![0u8; hlen];
    s_big.read_exact(&mut hp).unwrap();
    let mut big_hdr = [0u8; 5];
    big_hdr[0] = 2;
    big_hdr[1..5].copy_from_slice(&(8192u32).to_le_bytes());
    let _ = s_big.write_all(&big_hdr);
    let _ = s_big.write_all(&vec![0u8; 8192]);
    let mut eof_buf = [0u8; 16];
    let n = s_big.read(&mut eof_buf).unwrap_or(0);
    assert_eq!(n, 0, "oversized ClientAuth must close connection");

    pc.quit();
    prim.shutdown();
}

#[test]
fn non_archiving_primary_crash_at_checkpoint_step_3_to_4_finishes_recycle() {
    let root = TempDir::new("non_arch_cp34");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    // Start primary with NO wal_archive_dir (`archiving == false`).
    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE cp34_t (id INT PRIMARY KEY, v VARCHAR(32))");
    pc.exec_ok("INSERT INTO cp34_t VALUES (1, 'before-crash')");
    pc.quit();
    prim.shutdown();
    drop(prim);

    // Simulate exact crash between checkpoint step 3 and step 4 on the non-archiving primary:
    // Page 0 records `checkpoint_lsn = cp_frame_lsn`, while `rustsql.wal` (still at `gen = G`)
    // ends with the synced `Checkpoint(old_cp_lsn)` frame at `cp_frame_lsn`.
    let old_gen = read_wal_gen(&prim_dir);
    let (old_cp_lsn, tid, cp_frame_lsn) = {
        let mut ps = FilePageStore::open(&prim_dir).unwrap();
        let mut p0 = Box::new([0u8; PAGE_SIZE]);
        ps.read_page(0, &mut p0).unwrap();
        let (mut sb, _) = Superblock::decode_without_size_check(&p0).unwrap();
        let old_cp = sb.checkpoint_lsn;
        let tid = sb.timeline_id;
        let cp_frame_lsn = old_cp + 1;

        let mut cp_frame = Vec::new();
        encode_checkpoint_with_timeline_frame(&mut cp_frame, old_gen, cp_frame_lsn, old_cp, tid);
        let mut ws = FileWalStore::open(&prim_dir).unwrap();
        ws.append(&cp_frame).unwrap();
        ws.sync_data().unwrap();

        sb.checkpoint_lsn = cp_frame_lsn;
        sb.generation = sb.generation.saturating_add(1);
        let new_p0 = sb.encode_page();
        ps.write_page(0, &new_p0).unwrap();
        ps.sync_all().unwrap();
        (old_cp, tid, cp_frame_lsn)
    };
    let _ = old_cp_lsn;
    assert_eq!(read_wal_gen(&prim_dir), old_gen);
    assert_eq!(read_db_checkpoint_lsn(&prim_dir), cp_frame_lsn);

    // Restart non-archiving primary: MUST finish recycling WAL to `old_gen + 1`!
    let prim_cfg2 = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim2 = LoopbackServer::bind(prim_cfg2).unwrap();
    let repl_port2 = prim2.replication_port().unwrap();
    let (post_gen, post_lsn, post_tid, _) = prim2
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn();
    assert_eq!(
        post_gen,
        old_gen + 1,
        "non-archiving primary must finish recycling wal_gen after step 3->4 crash"
    );
    assert_eq!(post_tid, tid);
    assert!(post_lsn >= cp_frame_lsn);
    assert_eq!(read_wal_gen(&prim_dir), old_gen + 1);

    // Take a hot backup before writing post-restart rows, seed a standby, write post-restart row,
    // and verify standby replicates seamlessly AND a raw probe starting at `(old_gen + 1, cp_frame_lsn)`
    // succeeds with `AuthOk` in `old_gen + 1`.
    let (_probe_s, probe_kind, probe_payload) = raw_repl_open_stream(
        repl_port2,
        "root",
        "pw",
        "cp34-probe",
        tid,
        old_gen + 1,
        cp_frame_lsn,
        &[],
    );
    assert_eq!(probe_kind, 3, "expected AuthOk on gen {}", old_gen + 1);
    let auth_gen = u64::from_le_bytes(probe_payload[0..8].try_into().unwrap());
    assert_eq!(auth_gen, old_gen + 1);
    drop(_probe_s);

    prim2.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();
    let mut pc2 = WireClient::connect(prim2.port(), "root", "pw", "app", false);
    pc2.exec_ok("INSERT INTO cp34_t VALUES (2, 'after-cp34')");

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port2}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
    wait_until(
        Duration::from_secs(5),
        "standby replicates seamlessly after non-archiving primary step 3->4 crash",
        || {
            matches!(
                rc.query("SELECT v FROM cp34_t WHERE id = 2"),
                QueryReply::Rows { ref rows, .. }
                    if rows.first().and_then(|r| r[0].as_deref()) == Some("after-cp34")
            )
        },
    );

    rc.quit();
    pc2.quit();
    rep.shutdown();
    prim2.shutdown();
}

#[test]
fn stop_replica_inside_active_transaction_fails_with_1235_no_deadlock() {
    let root = TempDir::new("stop_in_tx");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE stx (id INT PRIMARY KEY)");
    pc.exec_ok("INSERT INTO stx VALUES (1)");
    prim.hot_backup(&bkp_dir).unwrap();
    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{repl_port}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);

    rc.exec_ok("BEGIN");
    assert!(matches!(
        rc.query("SELECT COUNT(*) FROM stx"),
        QueryReply::Rows { .. }
    ));
    match rc.query("STOP REPLICA") {
        QueryReply::Err { errno, msg } => {
            assert_eq!(errno, 1235, "expected 1235, got {errno}: {msg}");
            assert!(
                msg.contains("active transaction"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected error 1235 for STOP REPLICA inside tx, got {other:?}"),
    }
    rc.exec_ok("COMMIT");
    rc.exec_ok("STOP REPLICA");

    rc.quit();
    pc.quit();
    rep.shutdown();
    prim.shutdown();
}

#[test]
fn duplicate_replica_id_rejected_before_seeking_corrupt_archive() {
    let root = TempDir::new("dup_before_seek");
    let prim_dir = root.path().join("primary");
    let arch_dir = root.path().join("archive");
    fs::create_dir_all(&prim_dir).unwrap();
    fs::create_dir_all(&arch_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&prim_dir)
        .with_wal_archive_dir(&arch_dir)
        .with_wal_keep_bytes(0)
        .with_replication_port(0);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let repl_port = prim.replication_port().unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE da_t (id INT PRIMARY KEY)");
    pc.exec_ok("INSERT INTO da_t VALUES (1)");
    prim.catalog().checkpoint().unwrap();

    let (active_gen, _, tid, _) = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn();
    assert!(active_gen >= 2);

    // Connect active replica on live generation.
    let (s_active, k_ok, _) =
        raw_repl_open_stream(repl_port, "root", "pw", "dup-arch", tid, active_gen, 0, &[]);
    assert_eq!(k_ok, 3, "expected AuthOk for first dup-arch");

    // Corrupt archived gen 1 so seeking it would fail with `ReplErrorCode::Halted` instead of
    // `ReplErrorCode::ProtocolError`.
    let arch_seg1 = arch_dir.join("wal-00000000000000000001.wal");
    assert!(arch_seg1.exists(), "expected archived gen 1");
    fs::write(&arch_seg1, b"corrupted-archive-bytes").unwrap();

    let (_s_dup, k_dup, p_dup) =
        raw_repl_open_stream(repl_port, "root", "pw", "dup-arch", tid, 1, 0, &[]);
    assert_eq!(k_dup, 4, "expected FRAME_ERROR for duplicate replica_id");
    assert_eq!(
        p_dup[0],
        ReplErrorCode::ProtocolError as u8,
        "duplicate replica_id must be rejected BEFORE seeking archived gen 1"
    );
    let mlen = u16::from_le_bytes([p_dup[1], p_dup[2]]) as usize;
    let msg = String::from_utf8_lossy(&p_dup[3..3 + mlen]);
    assert!(
        msg.contains("duplicate active replica_id"),
        "unexpected error message: {msg}"
    );

    drop(s_active);
    pc.quit();
    prim.shutdown();
}

#[test]
fn standby_rejects_gapped_next_gen_chunk_without_bumping_wal_generation() {
    let root = TempDir::new("gap_gen_roll");
    let prim_dir = root.path().join("primary");
    let bkp_dir = root.path().join("backup");
    let rep_dir = root.path().join("replica");
    fs::create_dir_all(&prim_dir).unwrap();

    let prim_cfg = ServerConfig::new(0, "root", "pw", "app").with_data_dir(&prim_dir);
    let mut prim = LoopbackServer::bind(prim_cfg).unwrap();
    let mut pc = WireClient::connect(prim.port(), "root", "pw", "app", false);
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE gr_t (id INT PRIMARY KEY)");
    pc.exec_ok("INSERT INTO gr_t VALUES (1)");
    prim.hot_backup(&bkp_dir).unwrap();
    let (start_gen, start_lsn, tid, _) = prim
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn();
    pc.quit();
    prim.shutdown();

    seed_replica_from_backup(&bkp_dir, &rep_dir).unwrap();
    assert_eq!(read_wal_gen(&rep_dir), start_gen);

    // Minimal fake primary speaking ServerHello -> AuthOk -> gapped WAL chunk at `start_gen + 1`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let mut hello = Vec::with_capacity(64);
        hello.extend_from_slice(&REPL_MAGIC);
        hello.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
        hello.extend_from_slice(&[0x11u8; 20]);
        hello.extend_from_slice(&tid);
        hello.extend_from_slice(&start_gen.to_le_bytes());
        hello.extend_from_slice(&start_lsn.to_le_bytes());
        rustsql::replication::put_build(&mut hello);
        let mut h = [0u8; 5];
        h[0] = 1; // FRAME_SERVER_HELLO
        h[1..5].copy_from_slice(&(hello.len() as u32).to_le_bytes());
        sock.write_all(&h).unwrap();
        sock.write_all(&hello).unwrap();
        sock.flush().unwrap();

        // Read ClientAuth.
        let mut ah = [0u8; 5];
        sock.read_exact(&mut ah).unwrap();
        assert_eq!(ah[0], 2);
        let alen = u32::from_le_bytes([ah[1], ah[2], ah[3], ah[4]]) as usize;
        let mut abuf = vec![0u8; alen];
        sock.read_exact(&mut abuf).unwrap();

        // Send AuthOk.
        let mut ok = Vec::with_capacity(24);
        ok.extend_from_slice(&start_gen.to_le_bytes());
        ok.extend_from_slice(&start_lsn.to_le_bytes());
        ok.extend_from_slice(&0u64.to_le_bytes());
        let mut oh = [0u8; 5];
        oh[0] = 3; // FRAME_AUTH_OK
        oh[1..5].copy_from_slice(&(ok.len() as u32).to_le_bytes());
        sock.write_all(&oh).unwrap();
        sock.write_all(&ok).unwrap();

        // Send valid-CRC CommitTimed frame for `start_gen + 1` with gapped LSN (`start_lsn + 5`).
        let mut bad_frame_bytes = Vec::new();
        encode_commit_timed_with_timeline_frame(
            &mut bad_frame_bytes,
            start_gen + 1,
            start_lsn + 5,
            99,
            1_000_000,
            tid,
        );
        let mut chunk = Vec::with_capacity(17 + bad_frame_bytes.len());
        chunk.extend_from_slice(&(start_gen + 1).to_le_bytes());
        chunk.extend_from_slice(&(WAL_HEADER_SIZE as u64).to_le_bytes());
        chunk.push(0);
        chunk.extend_from_slice(&bad_frame_bytes);
        let mut ch = [0u8; 5];
        ch[0] = 5; // FRAME_WAL_CHUNK
        ch[1..5].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        sock.write_all(&ch).unwrap();
        sock.write_all(&chunk).unwrap();
        sock.flush().unwrap();

        let mut drain = [0u8; 16];
        let _ = sock.read(&mut drain);
    });

    let rep_cfg = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(&rep_dir)
        .with_replica_of(format!("127.0.0.1:{fake_port}"), "root", "pw");
    let mut rep = LoopbackServer::bind(rep_cfg).unwrap();
    server_thread.join().unwrap();

    // Give standby a moment to record the fatal error, then verify local wal_generation did NOT bump.
    let mut rc = WireClient::connect(rep.port(), "root", "pw", "app", false);
    wait_until(
        Duration::from_secs(5),
        "standby reports LSN monotonicity violation on gapped gen roll",
        || match rc.query("SHOW REPLICA STATUS") {
            QueryReply::Rows { cols, rows } => {
                let err_idx = cols
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case("last_error"));
                rows.first()
                    .and_then(|r| err_idx.and_then(|i| r[i].as_deref()))
                    .is_some_and(|e| e.contains("LSN monotonicity violation"))
            }
            QueryReply::Err { errno, msg } => {
                panic!("SHOW REPLICA STATUS failed: {errno}: {msg}");
            }
            other => panic!("unexpected SHOW REPLICA STATUS reply: {other:?}"),
        },
    );
    assert_eq!(
        read_wal_gen(&rep_dir),
        start_gen,
        "gapped chunk_gen == cur_gen + 1 must NOT recycle local WAL generation"
    );
    rc.quit();
    rep.shutdown();
}

#[test]
fn replica_empty_generation_restart_and_large_catchup() {
    let root = TempDir::new("stress_restart");
    let primary_dir = root.path().join("primary");
    let seed = root.path().join("seed");
    let standby_dir = root.path().join("standby");
    fs::create_dir_all(&primary_dir).unwrap();
    let mut primary = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "app")
            .with_data_dir(&primary_dir)
            .with_replication_port(0),
    )
    .unwrap();
    let mut writer = WireClient::connect(primary.port(), "root", "pw", "app", false);
    writer.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    writer.exec_ok("CREATE TABLE stream_rows (id INT PRIMARY KEY, n INT)");
    writer.exec_ok("INSERT INTO stream_rows VALUES (0, 0)");
    primary.hot_backup(&seed).unwrap();
    seed_replica_from_backup(&seed, &standby_dir).unwrap();
    primary.catalog().checkpoint().unwrap();

    let endpoint = format!("127.0.0.1:{}", primary.replication_port().unwrap());
    let config = ServerConfig::new(0, "root", "standby-pw", "app")
        .with_data_dir(&standby_dir)
        .with_replica_of(endpoint, "root", "pw");
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let failed = LoopbackServer::bind(
        config
            .clone()
            .with_metrics_port(occupied.local_addr().unwrap().port()),
    );
    assert!(failed.is_err());
    let before_restart;
    {
        let mut standby = LoopbackServer::bind(config.clone()).unwrap();
        let mut reader = WireClient::connect(standby.port(), "root", "standby-pw", "app", false);
        reader.exec_ok("SET SESSION transaction_isolation=DEFAULT");
        assert_eq!(
            reader.query_rows("SELECT @@transaction_isolation").1,
            vec![vec![Some("READ-COMMITTED".into())]]
        );
        reader.expect_err(
            "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            1235,
        );
        wait_until(
            Duration::from_secs(10),
            "connected to empty generation",
            || standby.replica_controller().status().connected,
        );
        writer.exec_ok("INSERT INTO stream_rows VALUES (1, 7)");
        wait_until(
            Duration::from_secs(10),
            "first write after empty generation",
            || {
                reader.query_rows("SELECT n FROM stream_rows WHERE id=1").1
                    == vec![vec![Some("7".to_owned())]]
            },
        );
        before_restart = read_wal_gen(&standby_dir);
        reader.quit();
        standby.shutdown();
    }
    assert_eq!(read_wal_gen(&standby_dir), before_restart);
    for i in 2..=2049 {
        writer.exec_ok(&format!("INSERT INTO stream_rows VALUES ({i}, {i})"));
    }
    writer.exec_ok("CREATE TABLE marker (v INT PRIMARY KEY)");
    writer.exec_ok("INSERT INTO marker VALUES (42)");
    let mut standby = LoopbackServer::bind(config).unwrap();
    let mut reader = WireClient::connect(standby.port(), "root", "standby-pw", "app", false);
    wait_until(Duration::from_secs(45), "all 2048 pending commits", || {
        reader.query_rows("SELECT COUNT(*) FROM stream_rows").1
            == vec![vec![Some("2050".to_owned())]]
    });
    assert_eq!(
        reader.query_rows("SELECT SUM(n) FROM stream_rows").1,
        vec![vec![Some(((2..=2049).sum::<u64>() + 7).to_string())]]
    );
    wait_until(
        Duration::from_secs(10),
        "replicated schema and final row",
        || matches!(reader.query("SELECT v FROM marker"), QueryReply::Rows{rows,..} if rows == vec![vec![Some("42".to_owned())]]),
    );
    let backup = root.path().join("standby-backup");
    let report = standby
        .hot_backup(&backup)
        .expect("standby backup after replicated DDL");
    assert_eq!(report.manifest.total_rows, 2051);
    let spool = root.path().join("standby-spool");
    fs::create_dir(&spool).unwrap();
    let wal = standby.catalog().wal_coordinator().unwrap();
    let generation = wal.wal_generation_and_synced_lsn().0;
    let (tap, _) = wal.register_backup_tap(spool.clone()).unwrap();
    primary.catalog().checkpoint().unwrap();
    wait_until(
        Duration::from_secs(10),
        "checkpoint reached standby tap",
        || {
            wal.wal_generation_and_synced_lsn().0 > generation
                && spool.join(format!("wal-{generation:020}.wal")).exists()
        },
    );
    drop(tap);
    reader.quit();
    standby.shutdown();
    writer.quit();
    primary.shutdown();
}

#[test]
fn promotion_retries_config_cleanup_without_second_fork() {
    let root = TempDir::new("promotion_retry");
    let backup = root.path().join("backup");
    let dir = root.path().join("standby");
    let primary_dir = root.path().join("primary");
    fs::create_dir(&primary_dir).unwrap();
    let mut primary =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "app").with_data_dir(&primary_dir))
            .unwrap();
    let mut source = WireClient::connect(primary.port(), "root", "pw", "app", false);
    source.exec_ok("CREATE TABLE t (id INT PRIMARY KEY)");
    primary.hot_backup(&backup).unwrap();
    seed_replica_from_backup(&backup, &dir).unwrap();
    let mut standby = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "app")
            .with_data_dir(&dir)
            .with_replica_of("127.0.0.1:1", "root", "pw"),
    )
    .unwrap();
    let mut client = WireClient::connect(standby.port(), "root", "pw", "app", false);
    client.exec_ok("SET PERSIST_ONLY super_read_only=ON");
    let cnf = dir.join("rustsql.auto.cnf");
    let saved = dir.join("saved.cnf");
    fs::rename(&cnf, &saved).unwrap();
    fs::create_dir(&cnf).unwrap();
    assert!(matches!(
        client.query("PROMOTE REPLICA"),
        QueryReply::Err { .. }
    ));
    let (generation, _, tid, _) = standby
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn();
    client.expect_err("INSERT INTO t VALUES (1)", 1290);
    client.expect_err("START REPLICA", 1235);
    fs::remove_dir(&cnf).unwrap();
    fs::rename(&saved, &cnf).unwrap();
    client.exec_ok("PROMOTE REPLICA");
    let (final_generation, _, final_tid, _) = standby
        .catalog()
        .wal_coordinator()
        .unwrap()
        .wal_generation_and_synced_lsn();
    assert_eq!(final_tid, tid);
    assert_eq!(final_generation, generation);
    client.exec_ok("INSERT INTO t VALUES (1)");
    client.quit();
    standby.shutdown();
    source.quit();
    primary.shutdown();
}

#[test]
fn standalone_super_read_only_blocks_writes() {
    let mut session = rustsql::Session::new();
    session
        .execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
        .unwrap();
    session
        .execute_one("SET GLOBAL super_read_only=ON")
        .unwrap();
    assert_eq!(
        session
            .execute_one("INSERT INTO t VALUES (1)")
            .unwrap_err()
            .errno,
        1290
    );
    session
        .execute_one("SET GLOBAL super_read_only=OFF")
        .unwrap();
    session.execute_one("INSERT INTO t VALUES (1)").unwrap();
}

/// A stranger that sends its TLS handshake a byte at a time does not keep a replica's place.
#[test]
fn a_slow_tls_handshake_ends_at_the_deadline() {
    let dir = TempDir::new("slow_tls");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    fs::write(&cert_path, TEST_SERVER_CERT_PEM).unwrap();
    fs::write(&key_path, TEST_SERVER_KEY_PEM).unwrap();
    let config = ServerConfig::new(0, "root", "RootPass123!", "app")
        .with_data_dir(dir.path().join("data"))
        .with_tls_files(&cert_path, &key_path)
        .with_replication_port(0);
    let server = LoopbackServer::bind(config).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", server.replication_port().unwrap())).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    // The header of a handshake record of 16 KiB.
    stream.write_all(&[0x16, 0x03, 0x01, 0x40, 0x00]).unwrap();
    let started = Instant::now();
    loop {
        let sent = stream.write_all(&[1]);
        let mut byte = [0];
        let closed = match stream.read(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        };
        if closed || sent.is_err() {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "still open");
    }
}

/// Connections that never log in take no place of a replica, and when there are too many of them
/// the oldest ones have to go.
#[test]
fn silent_connections_do_not_keep_replicas_out() {
    let root = TempDir::new("silent_connections");
    let config = ServerConfig::new(0, "root", "pw", "app")
        .with_data_dir(root.path().join("data"))
        .with_replication_port(0)
        .with_max_replicas(1);
    let mut primary = LoopbackServer::bind(config).unwrap();
    let port = primary.replication_port().unwrap();
    let mut client = WireClient::connect(primary.port(), "root", "pw", "app", false);
    client.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    let wal = primary.catalog().wal_coordinator().unwrap().clone();
    let timeline = wal.wal_generation_and_synced_lsn().2;
    let log_in = |id: &str| raw_repl_open_stream(port, "root", "pw", id, timeline, 1, 0, &[]);
    let silent = |count: usize| -> Vec<TcpStream> {
        (0..count)
            .map(|_| {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let timeout = Some(Duration::from_secs(5));
                stream.set_read_timeout(timeout).unwrap();
                // The server has a thread for it once it says hello.
                let mut hello = [0; 5];
                stream.read_exact(&mut hello).unwrap();
                assert_eq!(hello[0], 1);
                stream
            })
            .collect()
    };
    let one = silent(1);
    let (replica, answer, _) = log_in("first");
    assert_eq!(answer, 3, "expected AuthOk");
    // Now the only place is taken by a replica.
    let mut refused = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut header = [0; 5];
    refused.read_exact(&mut header).unwrap();
    assert_eq!(header[0], 4);
    drop(replica);
    wait_until(Duration::from_secs(5), "the replica is gone", || {
        client.query_rows("SHOW REPLICAS").1.is_empty()
    });

    let many = silent(80);
    let (_replica, answer, _) = log_in("second");
    assert_eq!(answer, 3, "expected AuthOk");
    let is_open = |stream: &TcpStream| {
        let mut rest = Vec::new();
        let timeout = Some(Duration::from_millis(20));
        stream.set_read_timeout(timeout).unwrap();
        // The end, or no more after the hello.
        (&*stream).read_to_end(&mut rest).is_err()
    };
    let open: Vec<bool> = one.iter().chain(&many).map(is_open).collect();
    assert!(open.is_sorted(), "the oldest go first: {open:?}");
    let count = open.iter().filter(|open| **open).count();
    assert!((1..=33).contains(&count), "{count} without a login");
    client.quit();
    // Does not wait for them either.
    let stopping = Instant::now();
    primary.shutdown();
    assert!(stopping.elapsed() < Duration::from_secs(5));
}
