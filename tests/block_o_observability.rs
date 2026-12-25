#![forbid(unsafe_code)]

//! Block O end-to-end integration tests: Prometheus metrics endpoint, health/readiness probes,
//! slow-query log (redaction + rotation), statement digests, `SHOW STATUS` scopes, the
//! `performance_schema` virtual database with privilege isolation, live lock observability,
//! pager/WAL/recovery telemetry, non-blocking scrapes, and concurrent stress.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::MYSQL_TYPE_LONG;
use rustsql::binary_proto::COM_RESET_CONNECTION;
use rustsql::json::{JsonKey, JsonValue, parse_json};
use rustsql::metrics_http::MetricsHttpServer;
use rustsql::observability::{ObservabilityRegistry, QueryEvent, SlowQueryConfig, StatementKind};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_INIT_DB, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::wal::FaultDiskBackend;
use rustsql::{
    Catalog, LoopbackServer, ObservabilityRegistry as RegistryExport, PersistentStore,
    PersistentStoreConfig, ServerConfig, Session, SharedCatalog, Value,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_o_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP helpers (raw TCP; server is loopback-only HTTP/1.1)
// ---------------------------------------------------------------------------

fn http_raw(addr: SocketAddr, request: &[u8]) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("tcp connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    s.write_all(request).expect("write request");
    let mut buf = Vec::new();
    // Tolerate ConnectionReset: the server may close while request bytes are still
    // unread (431/400 paths), which surfaces as RST on Windows after the response.
    let mut chunk = [0u8; 8192];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    assert!(!buf.is_empty(), "empty HTTP response");
    let status: u16 = String::from_utf8_lossy(&buf)
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    (status, buf)
}

fn http_get(addr: SocketAddr, target: &str) -> (u16, String) {
    let (status, buf) = http_raw(
        addr,
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    );
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(buf.len());
    (status, String::from_utf8_lossy(&buf[split..]).into_owned())
}

fn http_get_header(addr: SocketAddr, target: &str) -> (u16, String) {
    let (status, buf) = http_raw(
        addr,
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    );
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(buf.len());
    (status, String::from_utf8_lossy(&buf[..split]).into_owned())
}

fn metric_value(body: &str, name: &str) -> Option<f64> {
    for line in body.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let metric = parts.next().unwrap_or("");
        let base = metric.split('{').next().unwrap_or("");
        if base == name {
            return parts.next().and_then(|v| v.parse::<f64>().ok());
        }
    }
    None
}

fn metric_value_labeled(body: &str, name: &str, label: &str) -> Option<f64> {
    let prefix = format!("{name}{{{label}}}");
    for line in body.lines() {
        if line.starts_with(&prefix) {
            return line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<f64>().ok());
        }
    }
    None
}

fn metric_sum_family(body: &str, name: &str) -> f64 {
    let mut sum = 0.0;
    for line in body.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let metric = parts.next().unwrap_or("");
        let base = metric.split('{').next().unwrap_or("");
        if base == name
            && let Some(v) = parts.next().and_then(|s| s.parse::<f64>().ok())
        {
            sum += v;
        }
    }
    sum
}

fn poll_until<F>(timeout: Duration, interval: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if pred() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(interval);
    }
}

fn validate_slow_log_record(line: &str) {
    let parsed =
        parse_json(line, None).unwrap_or_else(|e| panic!("invalid JSON line: {line}: {e:?}"));
    let JsonValue::Object(map) = parsed else {
        panic!("slow log JSONL entry must be a JSON object: {line}");
    };
    let get = |k: &str| {
        map.get(&JsonKey(k.to_owned()))
            .unwrap_or_else(|| panic!("missing field '{k}' in slow log entry: {line}"))
    };
    let is_nonneg_int = |v: &JsonValue| match v {
        JsonValue::Int(n) => *n >= 0,
        JsonValue::UInt(_) => true,
        _ => false,
    };
    let is_nonneg_num = |v: &JsonValue| match v {
        JsonValue::Int(n) => *n >= 0,
        JsonValue::UInt(_) => true,
        JsonValue::Double(f) => f.is_finite() && *f >= 0.0,
        JsonValue::Decimal(d) => !d.to_string().starts_with('-'),
        _ => false,
    };

    match get("ts") {
        JsonValue::String(ts) => {
            assert!(
                ts.len() >= 20 && ts.contains('T') && ts.ends_with('Z'),
                "invalid ISO-8601 UTC ts '{ts}' in {line}"
            );
        }
        other => panic!("expected string 'ts', got {other:?} in {line}"),
    }
    assert!(
        matches!(get("conn_id"), JsonValue::Int(n) if *n >= 1)
            || matches!(get("conn_id"), JsonValue::UInt(n) if *n >= 1),
        "invalid conn_id in {line}"
    );
    match get("user") {
        JsonValue::String(u) => assert!(!u.is_empty(), "empty user in {line}"),
        other => panic!("expected string 'user', got {other:?} in {line}"),
    }
    assert!(
        matches!(get("db"), JsonValue::String(_) | JsonValue::Null),
        "invalid db field in {line}"
    );
    match get("command") {
        JsonValue::String(cmd) => {
            assert!(
                cmd == "Query" || cmd == "Execute",
                "unexpected command '{cmd}' in {line}"
            );
        }
        other => panic!("expected string 'command', got {other:?} in {line}"),
    }
    assert!(
        is_nonneg_num(get("duration_ms")),
        "invalid duration_ms in {line}"
    );
    assert!(
        is_nonneg_num(get("lock_wait_ms")),
        "invalid lock_wait_ms in {line}"
    );
    assert!(
        is_nonneg_int(get("rows_sent")),
        "invalid rows_sent in {line}"
    );
    assert!(
        is_nonneg_int(get("rows_affected")),
        "invalid rows_affected in {line}"
    );
    assert!(is_nonneg_int(get("errno")), "invalid errno in {line}");
    match get("digest") {
        JsonValue::String(d) => {
            assert!(
                d.len() == 32
                    && d.chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "invalid 32-char lowercase hex digest '{d}' in {line}"
            );
        }
        other => panic!("expected string 'digest', got {other:?} in {line}"),
    }
    match get("sql") {
        JsonValue::String(s) => assert!(!s.is_empty(), "empty sql field in {line}"),
        other => panic!("expected string 'sql', got {other:?} in {line}"),
    }
}

// ---------------------------------------------------------------------------
// Wire client (same shape as tests/block_b4_multi_db.rs)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct WireClient {
    stream: TcpStream,
}

#[derive(Debug)]
enum WireReply {
    Ok {
        _affected_rows: u64,
    },
    Err {
        errno: u16,
        sqlstate: String,
        _message: String,
    },
    Rows {
        _cols: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
}

impl WireClient {
    fn connect(
        port: u16,
        user: &str,
        password: &str,
        db: Option<&str>,
    ) -> Result<Self, (u16, String, String)> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set timeout");
        let (_, greeting) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("greeting");
        let mut pos = 1;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1 + 4;
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        scramble[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        let mut caps: u32 = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        if db.is_some() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
        let auth_resp = compute_caching_sha2_scramble(password, &scramble);
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(user.as_bytes());
        hs.push(0);
        write_lenenc_int(&mut hs, auth_resp.len() as u64);
        hs.extend_from_slice(&auth_resp);
        if let Some(d) = db {
            hs.extend_from_slice(d.as_bytes());
            hs.push(0);
        }
        hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        hs.push(0);

        write_packet(&mut stream, 1, &hs).expect("write handshake");
        let (_, mut pkt) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("auth reply");
        if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
            pkt = read_packet(&mut stream, 1024 * 1024)
                .expect("io")
                .expect("final auth")
                .1;
        }
        if pkt[0] == 0xFF {
            let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
            let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
            let message = String::from_utf8_lossy(&pkt[9..]).into_owned();
            return Err((errno, sqlstate, message));
        }
        assert_eq!(pkt[0], 0x00, "unexpected handshake packet: {pkt:?}");
        Ok(Self { stream })
    }

    fn read_reply(&mut self) -> WireReply {
        let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("io")
            .expect("reply");
        match pkt[0] {
            0x00 => {
                let mut pos = 1;
                let _affected_rows = read_lenenc_int(&pkt, &mut pos).unwrap();
                WireReply::Ok { _affected_rows }
            }
            0xFF => {
                let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
                let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
                let _message = String::from_utf8_lossy(&pkt[9..]).into_owned();
                WireReply::Err {
                    errno,
                    sqlstate,
                    _message,
                }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
                let mut cols = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("io")
                        .expect("col def");
                    let mut cpos = 0;
                    for field_idx in 0..5 {
                        let len = read_lenenc_int(&col_pkt, &mut cpos).unwrap() as usize;
                        if field_idx == 4 {
                            cols.push(
                                String::from_utf8_lossy(&col_pkt[cpos..cpos + len]).into_owned(),
                            );
                        }
                        cpos += len;
                    }
                }
                let mut rows = Vec::new();
                loop {
                    let (_, rpkt) = read_packet(&mut self.stream, 1024 * 1024)
                        .expect("io")
                        .expect("row");
                    if rpkt[0] == 0xFE && rpkt.len() < 9 {
                        return WireReply::Rows { _cols: cols, rows };
                    }
                    let mut rpos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if rpkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&rpkt, &mut rpos).unwrap() as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&rpkt[rpos..rpos + len]).into_owned(),
                            ));
                            rpos += len;
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write query");
        self.stream.flush().expect("flush");
        self.read_reply()
    }

    fn query_ok(&mut self, sql: &str) {
        assert!(
            matches!(
                self.query(sql),
                WireReply::Ok { .. } | WireReply::Rows { .. }
            ),
            "SQL failed: {sql}"
        );
    }

    fn init_db(&mut self, db: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + db.len());
        payload.push(COM_INIT_DB);
        payload.extend_from_slice(db.as_bytes());
        write_packet(&mut self.stream, 0, &payload).expect("write init_db");
        self.stream.flush().expect("flush");
        self.read_reply()
    }

    fn reset_connection(&mut self) -> WireReply {
        write_packet(&mut self.stream, 0, &[COM_RESET_CONNECTION]).expect("write reset_connection");
        self.stream.flush().expect("flush");
        self.read_reply()
    }

    /// Sends `COM_STMT_PREPARE` and returns the result column names on success (closing the
    /// prepared statement cleanly), or `(errno, sqlstate, message)` on error.
    fn prepare_only(&mut self, sql: &str) -> Result<Vec<String>, (u16, String, String)> {
        let mut prep = Vec::with_capacity(1 + sql.len());
        prep.push(rustsql::binary_proto::COM_STMT_PREPARE);
        prep.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &prep).expect("send prepare");
        self.stream.flush().expect("flush");
        let (_, pp) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        if pp[0] == 0xFF {
            let errno = u16::from_le_bytes([pp[1], pp[2]]);
            let sqlstate = String::from_utf8_lossy(&pp[4..9]).into_owned();
            let message = String::from_utf8_lossy(&pp[9..]).into_owned();
            return Err((errno, sqlstate, message));
        }
        assert_eq!(pp[0], 0x00, "unexpected prepare packet: {pp:?}");
        let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap()) as usize;
        let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap()) as usize;
        for _ in 0..num_params {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        let mut cols = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
            let mut cpos = 0;
            for field_idx in 0..5 {
                let len = read_lenenc_int(&col_pkt, &mut cpos).unwrap() as usize;
                if field_idx == 4 {
                    cols.push(String::from_utf8_lossy(&col_pkt[cpos..cpos + len]).into_owned());
                }
                cpos += len;
            }
        }
        let mut close_pkt = vec![rustsql::binary_proto::COM_STMT_CLOSE];
        close_pkt.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &close_pkt).expect("send close");
        self.stream.flush().expect("flush");
        Ok(cols)
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }

    /// COM_STMT_PREPARE + COM_STMT_EXECUTE with a single i32 parameter.
    fn prepare_execute_i32(&mut self, sql: &str, param: i32) -> WireReply {
        let mut prep = Vec::with_capacity(1 + sql.len());
        prep.push(rustsql::binary_proto::COM_STMT_PREPARE);
        prep.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &prep).expect("send prepare");
        self.stream.flush().expect("flush");
        let (_, pp) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(pp[0], 0x00, "prepare failed: {pp:?}");
        let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap());
        assert_eq!(num_params, 1);
        for _ in 0..(num_params + num_cols) {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }

        let mut exec_pkt = vec![rustsql::binary_proto::COM_STMT_EXECUTE];
        exec_pkt.extend_from_slice(&stmt_id.to_le_bytes());
        exec_pkt.push(0); // flags
        exec_pkt.extend_from_slice(&1u32.to_le_bytes()); // iteration count
        exec_pkt.push(0); // null bitmap
        exec_pkt.push(1); // new-params-bound flag
        exec_pkt.push(MYSQL_TYPE_LONG);
        exec_pkt.push(0);
        exec_pkt.extend_from_slice(&param.to_le_bytes());
        write_packet(&mut self.stream, 0, &exec_pkt).expect("send execute");
        self.stream.flush().expect("flush");
        let reply = self.read_reply();

        let mut close_pkt = vec![rustsql::binary_proto::COM_STMT_CLOSE];
        close_pkt.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &close_pkt).expect("send close");
        self.stream.flush().expect("flush");
        reply
    }

    /// COM_STMT_PREPARE + COM_STMT_EXECUTE with a single string (VAR_STRING) parameter.
    fn prepare_execute_str(&mut self, sql: &str, param: &str) -> WireReply {
        let mut prep = Vec::with_capacity(1 + sql.len());
        prep.push(rustsql::binary_proto::COM_STMT_PREPARE);
        prep.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &prep).expect("send prepare");
        self.stream.flush().expect("flush");
        let (_, pp) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(pp[0], 0x00, "prepare failed: {pp:?}");
        let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap());
        assert_eq!(num_params, 1);
        for _ in 0..(num_params + num_cols) {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }

        let mut exec_pkt = vec![rustsql::binary_proto::COM_STMT_EXECUTE];
        exec_pkt.extend_from_slice(&stmt_id.to_le_bytes());
        exec_pkt.push(0); // flags
        exec_pkt.extend_from_slice(&1u32.to_le_bytes()); // iteration count
        exec_pkt.push(0); // null bitmap
        exec_pkt.push(1); // new-params-bound flag
        exec_pkt.push(rustsql::MYSQL_TYPE_VAR_STRING);
        exec_pkt.push(0);
        write_lenenc_int(&mut exec_pkt, param.len() as u64);
        exec_pkt.extend_from_slice(param.as_bytes());
        write_packet(&mut self.stream, 0, &exec_pkt).expect("send execute");
        self.stream.flush().expect("flush");
        let reply = self.read_reply();

        let mut close_pkt = vec![rustsql::binary_proto::COM_STMT_CLOSE];
        close_pkt.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &close_pkt).expect("send close");
        self.stream.flush().expect("flush");
        reply
    }
}

fn rows_as_strings(reply: WireReply) -> Vec<Vec<Option<String>>> {
    match reply {
        WireReply::Rows { rows, .. } => rows,
        other => panic!("expected rows, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 1. Prometheus format & live counters
// ---------------------------------------------------------------------------

#[test]
fn test_prometheus_metrics_format_and_live_counters() {
    let dir = TempDirGuard::new("prom_format");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let metrics_addr = srv.metrics_addr().expect("metrics server bound");

    let mut c =
        WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("connect");
    c.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(32))");
    c.query_ok("INSERT INTO t VALUES (1, 'a'), (2, 'b')");
    c.query_ok("SELECT * FROM t");
    c.query_ok("UPDATE t SET v = 'c' WHERE id = 1");
    c.query_ok("DELETE FROM t WHERE id = 2");
    // failing query: unknown column -> 1054
    assert!(matches!(
        c.query("SELECT nope FROM t"),
        WireReply::Err { errno: 1054, .. }
    ));
    // prepared COM_STMT_EXECUTE
    let _ = c.prepare_execute_i32("SELECT v FROM t WHERE id = ?", 1);

    let (status, header) = http_get_header(metrics_addr, "/metrics");
    assert_eq!(status, 200, "metrics status");
    assert!(
        header.contains("text/plain; version=0.0.4"),
        "content type: {header}"
    );
    let (status2, body) = http_get(metrics_addr, "/metrics");
    assert_eq!(status2, 200);

    // Validate Prometheus 0.0.4 exposition grammar: EVERY metric family must have `# HELP`
    // immediately followed by `# TYPE` with matching family name, in strict ASCII alphabetical
    // family order, and every sample line must belong to the active family.
    let mut pending_help: Option<String> = None;
    let mut current_family: Option<(String, String)> = None;
    let mut seen_sample_in_family = false;
    let mut family_names: Vec<String> = Vec::new();
    let mut bucket_le: Vec<(f64, f64)> = Vec::new(); // (le, count) for the duration histogram
    let mut hist_count = None;
    let mut hist_sum = None;
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            assert!(
                pending_help.is_none(),
                "duplicate # HELP without # TYPE: {line}"
            );
            if let Some((prev_fam, _)) = &current_family {
                assert!(
                    seen_sample_in_family,
                    "metric family '{prev_fam}' emitted no samples"
                );
            }
            let (name, desc) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("malformed # HELP line: {line}"));
            assert!(
                !name.is_empty() && !desc.trim().is_empty(),
                "empty HELP: {line}"
            );
            if let Some(prev) = family_names.last() {
                assert!(
                    prev.as_str() < name,
                    "Prometheus metric families not in strict alphabetical order: '{prev}' >= '{name}'"
                );
            }
            pending_help = Some(name.to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let expected = pending_help
                .take()
                .unwrap_or_else(|| panic!("# TYPE without preceding # HELP: {line}"));
            let mut parts = rest.split_whitespace();
            let name = parts.next().expect("TYPE family name");
            let ty = parts.next().expect("TYPE metric type");
            assert!(
                parts.next().is_none(),
                "extra tokens on # TYPE line: {line}"
            );
            assert_eq!(name, expected, "# TYPE name must match # HELP name: {line}");
            assert!(
                matches!(ty, "counter" | "gauge" | "histogram"),
                "invalid Prometheus TYPE '{ty}': {line}"
            );
            family_names.push(name.to_owned());
            current_family = Some((name.to_owned(), ty.to_owned()));
            seen_sample_in_family = false;
            continue;
        }
        assert!(
            !line.starts_with('#'),
            "unexpected Prometheus comment line: {line}"
        );
        assert!(!line.is_empty(), "empty line in exposition");
        assert!(
            pending_help.is_none(),
            "sample line appeared between # HELP and # TYPE: {line}"
        );
        let (fam, ty) = current_family
            .as_ref()
            .unwrap_or_else(|| panic!("sample before # HELP/# TYPE: {line}"));

        // grammar: name[{labels}] value — value must parse as finite number
        let mut parts = line.split_whitespace();
        let metric = parts.next().expect("metric token");
        let value = parts.next().expect("value token");
        assert!(parts.next().is_none(), "extra tokens: {line}");
        let v: f64 = value
            .parse()
            .unwrap_or_else(|_| panic!("bad value: {line}"));
        assert!(!v.is_nan() && v.is_finite(), "non-finite value: {line}");
        assert!(
            metric.chars().all(|ch| ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | ':' | '{' | '}' | '"' | '=' | ',' | '+' | '.')),
            "bad metric token: {metric}"
        );
        let base = metric.split('{').next().unwrap_or("");
        let matches_family = if ty == "histogram" {
            base == format!("{fam}_bucket")
                || base == format!("{fam}_sum")
                || base == format!("{fam}_count")
        } else {
            base == fam
        };
        assert!(
            matches_family,
            "sample '{metric}' does not belong to active family '{fam}' ({ty})"
        );
        seen_sample_in_family = true;

        if let Some(rest) = metric.strip_prefix("rustsql_query_duration_seconds_bucket{le=\"") {
            let le_str = rest.strip_suffix("\"}").expect("le label close");
            if le_str == "+Inf" {
                bucket_le.push((f64::INFINITY, v));
            } else {
                bucket_le.push((le_str.parse::<f64>().expect("le number"), v));
            }
        } else if metric == "rustsql_query_duration_seconds_count" {
            hist_count = Some(v);
        } else if metric == "rustsql_query_duration_seconds_sum" {
            hist_sum = Some(v);
        }
    }
    assert!(
        pending_help.is_none(),
        "dangling # HELP at end of exposition"
    );
    assert!(
        seen_sample_in_family,
        "last metric family emitted no samples"
    );
    assert!(
        !family_names.is_empty(),
        "exposition had no metric families"
    );

    // Histogram invariants: buckets monotonically non-decreasing, +Inf == count >= 7, sum >= 0.
    bucket_le.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
    for w in bucket_le.windows(2) {
        assert!(w[0].1 <= w[1].1, "non-monotonic buckets: {bucket_le:?}");
    }
    let inf = bucket_le
        .iter()
        .find(|(le, _)| le.is_infinite())
        .expect("+Inf bucket");
    let count = hist_count.expect("histogram count");
    assert_eq!(inf.1, count, "+Inf bucket must equal _count");
    assert!(
        count >= 7.0,
        "rustsql_query_duration_seconds_count must observe >= 7 executed queries, got {count}"
    );
    assert!(hist_sum.expect("histogram sum") >= 0.0);

    // Exact live counter assertions across every command class + prepared protocol ops.
    for cmd in ["ddl", "insert", "select", "update", "delete"] {
        assert!(
            metric_value_labeled(
                &body,
                "rustsql_queries_total",
                &format!("command=\"{cmd}\"")
            ) >= Some(1.0),
            "expected rustsql_queries_total{{command=\"{cmd}\"}} >= 1.0 in:\n{body}"
        );
    }
    assert!(
        metric_value_labeled(&body, "rustsql_prepared_commands_total", "op=\"prepare\"")
            >= Some(1.0),
        "expected prepared_commands_total{{op=\"prepare\"}} >= 1.0"
    );
    assert!(
        metric_value_labeled(&body, "rustsql_prepared_commands_total", "op=\"execute\"")
            >= Some(1.0),
        "expected prepared_commands_total{{op=\"execute\"}} >= 1.0"
    );
    assert!(metric_value(&body, "rustsql_query_errors_total") >= Some(1.0));
    assert!(metric_value(&body, "rustsql_connections_total") >= Some(1.0));
    assert!(metric_value(&body, "rustsql_network_bytes_received_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_network_bytes_sent_total") > Some(0.0));
    assert_eq!(metric_value(&body, "rustsql_up"), Some(1.0));

    c.quit();
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 2. /healthz and /readyz, including halted-store 503
// ---------------------------------------------------------------------------

#[test]
fn test_healthz_and_readyz_endpoints() {
    let dir = TempDirGuard::new("health");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let metrics_addr = srv.metrics_addr().expect("metrics bound");

    let (status, body) = http_get(metrics_addr, "/healthz");
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"ok\""), "healthz body: {body}");

    let (status, body) = http_get(metrics_addr, "/readyz");
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"ready\""), "readyz body: {body}");
    srv.shutdown();

    // Halted WAL -> readyz flips to 503 immediately (no blocking on L2).
    let disk = FaultDiskBackend::new();
    let (ps, ws) = disk.new_handles();
    let (store, _report) = PersistentStore::open_with_stores(
        Box::new(ps),
        Box::new(ws),
        PersistentStoreConfig::default(),
    )
    .expect("open fault store");
    let cat = Catalog::from_persistent_store(store);
    let sc = SharedCatalog::from_catalog(cat);
    let reg = ObservabilityRegistry::new_default();
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let mut msrv =
        MetricsHttpServer::bind(0, sc.clone(), reg, shutdown_flag.clone()).expect("bind metrics");

    let (status, body) = http_get(msrv.local_addr(), "/readyz");
    assert_eq!(status, 200, "healthy readyz: {body}");

    // Arm a permanent WAL sync failure, then write a committing transaction -> halt.
    disk.arm_fail_wal_sync(0, std::io::ErrorKind::PermissionDenied, false);
    let mut session = Session::with_shared_catalog(rustsql::SessionConfig::default(), sc.clone());
    let res = session.execute_one("CREATE TABLE x (id INT PRIMARY KEY)");
    assert!(res.is_err(), "write under failed WAL sync must error");
    assert!(
        sc.is_halted(),
        "catalog must report halted after WAL sync failure"
    );

    let start = Instant::now();
    let (status, body) = http_get(msrv.local_addr(), "/readyz");
    let elapsed = start.elapsed();
    assert_eq!(status, 503, "halted readyz must be 503: {body}");
    assert!(body.contains("\"halted\":true"), "halted flag: {body}");
    assert!(elapsed < Duration::from_secs(2), "readyz must not block");
    // healthz stays up (liveness != readiness)
    let (status, _) = http_get(msrv.local_addr(), "/healthz");
    assert_eq!(status, 200);
    msrv.shutdown();
}

// ---------------------------------------------------------------------------
// 3. HTTP hardening: methods, routes, size limits, malformed input, concurrency cap
// ---------------------------------------------------------------------------

#[test]
fn test_metrics_http_hardening() {
    let dir = TempDirGuard::new("hardening");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let addr = srv.metrics_addr().expect("metrics bound");

    // POST -> 405 (including binary non-UTF-8 body after header terminator, which must NOT 400).
    let (status, _) = http_raw(
        addr,
        b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 405, "POST must be 405");
    let mut bin_post =
        b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n".to_vec();
    bin_post.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
    let (status, _) = http_raw(addr, &bin_post);
    assert_eq!(
        status, 405,
        "POST with binary body must be 405 (head-only UTF-8 validation)"
    );

    // unknown route -> 404
    let (status, _) = http_get(addr, "/nonexistent");
    assert_eq!(status, 404, "unknown route must be 404");

    // oversized header block -> 431
    let mut big = Vec::new();
    big.extend_from_slice(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Filler: ");
    big.extend_from_slice(&vec![b'a'; 16 * 1024]);
    big.extend_from_slice(b"\r\n\r\n");
    let (status, _) = http_raw(addr, &big);
    assert_eq!(status, 431, "oversized request must be 431");

    // malformed request line / strict HTTP version & token count / invalid UTF-8 -> 400
    let (status, _) = http_raw(addr, b"\xff\xfe\x00garbage\r\n\r\n");
    assert_eq!(status, 400, "malformed request must be 400");
    let (status, _) = http_raw(addr, b"GET\r\n\r\n");
    assert_eq!(status, 400, "incomplete request line must be 400");
    let (status, _) = http_raw(addr, b"GET /metrics HTTP/1.1 EXTRA\r\n\r\n");
    assert_eq!(status, 400, "extra token on request line must be 400");
    let (status, _) = http_raw(addr, b"GET /metrics HTTP/1.foo\r\n\r\n");
    assert_eq!(status, 400, "invalid HTTP version must be 400");

    // concurrency cap: hold 8 slow connections, 9th must get an immediate 503.
    let mut holders = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(addr).expect("holder connect");
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .expect("partial write");
        holders.push(s);
    }
    // Poll until all 8 holder slots are claimed and an extra request gets an immediate 503.
    let mut saw_fast_503 = false;
    let claimed = poll_until(
        Duration::from_millis(1500),
        Duration::from_millis(10),
        || {
            let start = Instant::now();
            let (status, _) = http_get(addr, "/metrics");
            if status == 503 {
                assert!(
                    start.elapsed() < Duration::from_secs(1),
                    "over-cap 503 must be immediate"
                );
                saw_fast_503 = true;
                true
            } else {
                false
            }
        },
    );
    assert!(
        claimed && saw_fast_503,
        "over-cap request must return fast 503 while 8 holders occupy all slots"
    );
    drop(holders);
    // Poll until slots are reclaimed after holders drop.
    let reclaimed = poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
        http_get(addr, "/metrics").0 == 200
    });
    assert!(reclaimed, "concurrency slots must be reclaimed after drop");

    srv.shutdown();
    srv.shutdown(); // idempotent, no thread leak / panic

    // disabled metrics server: no metrics_addr
    let dir2 = TempDirGuard::new("hardening_nommetrics");
    let cfg2 = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb").with_data_dir(dir2.path());
    let mut srv2 = LoopbackServer::bind(cfg2).expect("bind server without metrics");
    assert_eq!(srv2.metrics_addr(), None, "metrics disabled by default");
    srv2.shutdown();
}

// ---------------------------------------------------------------------------
// 4. Slow query log: threshold, JSONL shape, redaction
// ---------------------------------------------------------------------------

#[test]
fn test_slow_query_log_threshold_jsonl_and_redaction() {
    let dir = TempDirGuard::new("slowlog");
    let log_path = dir.path().join("slow.jsonl");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0)
        .with_slow_query_log(&log_path)
        .with_long_query_time_ms(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let mut c =
        WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("connect");

    c.query_ok("CREATE TABLE users (id INT PRIMARY KEY, ssn VARCHAR(32))");
    c.query_ok("INSERT INTO users VALUES (1, 'SSN-000-00-0000')");
    c.query_ok("SELECT * FROM users WHERE id = 1");
    c.query_ok("CREATE USER 'sec_u'@'127.0.0.1' IDENTIFIED BY 'TopSecretPass#99'");
    c.query_ok("ALTER USER 'sec_u'@'127.0.0.1' IDENTIFIED BY 'NewSecret#88'");
    // ALTER USER ... REPLACE and IDENTIFIED WITH ... AS forms (even if rejected by parser, they
    // are recorded in digests + slow log and MUST redact every secret token).
    let _ = c.query("ALTER USER 'sec_u' IDENTIFIED BY 'NewSecret#88' REPLACE 'ReplaceOld#77'");
    let _ = c.query(
        "CREATE USER 'sec_u2'@'127.0.0.1' IDENTIFIED WITH caching_sha2_password AS 'WithAsSecret#66'",
    );
    // NO_BACKSLASH_ESCAPES redaction: `'esc_a\'` terminates the string literal under
    // NO_BACKSLASH_ESCAPES so `IDENTIFIED BY 'BackslashSecret#55'` is real SQL and MUST be
    // redacted in both slow.jsonl and performance_schema digests!
    c.query_ok(
        "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_BACKSLASH_ESCAPES'",
    );
    let _ = c.query("CREATE USER 'esc_a\\' IDENTIFIED BY 'BackslashSecret#55' /* ' */");
    c.query_ok("SET SESSION sql_mode = DEFAULT");
    // prepared statement with a sensitive bound parameter — the log must contain the
    // `?` template only, never the inlined value.
    let reply = c.prepare_execute_str("SELECT * FROM users WHERE ssn = ?", "SSN-123-45-6789");
    assert!(matches!(reply, WireReply::Rows { .. }));
    c.query_ok("SELECT 'a\n\"b'");

    // threshold filtering at session scope: 60s suppresses fast queries
    c.query_ok("SET SESSION long_query_time = 60");
    c.query_ok("SELECT * FROM users WHERE id = 1");
    let size_before = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    c.query_ok("SELECT 1");
    c.query_ok("SELECT 2");
    let size_after = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        size_before, size_after,
        "fast queries must be suppressed at 60s threshold"
    );
    // re-enable logging with threshold 0
    c.query_ok("SET SESSION long_query_time = 0");
    c.query_ok("SELECT 3");
    let size_final = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    assert!(size_final > size_after, "threshold 0 must log again");

    // SET GLOBAL slow_query_log_file is read-only at runtime -> 1238 / HY000
    assert!(matches!(
        c.query("SET GLOBAL slow_query_log_file = '/tmp/pwn'"),
        WireReply::Err { errno: 1238, ref sqlstate, .. } if sqlstate == "HY000"
    ));

    // Verify performance_schema.events_statements_summary_by_digest has ZERO secret / PII leakage.
    let digest_rows = rows_as_strings(
        c.query("SELECT DIGEST_TEXT FROM performance_schema.events_statements_summary_by_digest"),
    );
    assert!(
        !digest_rows.is_empty(),
        "digest table must have recorded statements"
    );
    let all_digests: String = digest_rows
        .iter()
        .filter_map(|r| r[0].as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    let forbidden_secrets = [
        "TopSecretPass#99",
        "NewSecret#88",
        "ReplaceOld#77",
        "WithAsSecret#66",
        "BackslashSecret#55",
        "SSN-000-00-0000",
        "SSN-123-45-6789",
    ];
    for secret in forbidden_secrets {
        assert!(
            !all_digests.contains(secret),
            "performance_schema digest leaked secret/PII '{secret}':\n{all_digests}"
        );
    }

    c.quit();
    srv.shutdown();

    // Validate every JSONL line structurally via parse_json and verify zero secret / PII leakage.
    let content = fs::read_to_string(&log_path).expect("read slow log");
    assert!(!content.is_empty(), "slow log must have entries");
    let mut line_count = 0usize;
    for line in content.lines() {
        assert!(!line.is_empty());
        validate_slow_log_record(line);
        line_count += 1;
    }
    assert!(
        line_count >= 10,
        "expected >= 10 slow log entries, got {line_count}"
    );
    for secret in forbidden_secrets {
        assert!(
            !content.contains(secret),
            "slow.jsonl leaked secret/PII '{secret}'"
        );
    }
    // Positive checks proving the sensitive statements WERE logged (in redacted/normalized form).
    assert!(
        content.contains("IDENTIFIED BY"),
        "expected redacted CREATE/ALTER USER entry in slow.jsonl"
    );
    assert!(
        content.contains("REPLACE"),
        "expected redacted ALTER USER ... REPLACE entry in slow.jsonl"
    );
    assert!(
        content.contains("SELECT * FROM users WHERE ssn = ?"),
        "expected prepared statement template in slow.jsonl"
    );
    assert!(content.contains('?'), "normalized placeholders present");
}

// ---------------------------------------------------------------------------
// 5. Slow log rotation & bounded file size (unit-level on the registry)
// ---------------------------------------------------------------------------

#[test]
fn test_slow_query_log_rotation_and_non_fatal_io() {
    let dir = TempDirGuard::new("slowrot");
    let log_path = dir.path().join("slow.jsonl");
    let reg = ObservabilityRegistry::new(Some(SlowQueryConfig {
        path: log_path.clone(),
        long_query_time_ms: 0,
        max_file_bytes: 2048,
    }))
    .expect("registry with slow log");

    for i in 0..200u64 {
        reg.record_query(&QueryEvent {
            kind: StatementKind::Select,
            command: "Query",
            sql: &format!("SELECT * FROM t WHERE id = {i}"),
            no_backslash_escapes: false,
            schema: Some("obsdb"),
            duration_us: 5_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 1,
            user: "root@localhost",
            threshold_us: 0,
        });
    }

    let rotated = dir.path().join("slow.jsonl.1");
    assert!(rotated.exists(), "rotation generation .1 must exist");
    let main_len = fs::metadata(&log_path).unwrap().len();
    let rot_len = fs::metadata(&rotated).unwrap().len();
    assert!(
        main_len > 0 && main_len <= 2048,
        "main file must stay strictly bounded by max_file_bytes (2048): {main_len}"
    );
    assert!(
        rot_len > 0 && rot_len <= 2048,
        "rotated .1 file must stay strictly bounded by max_file_bytes (2048): {rot_len}"
    );
    // every line in both active and rotated files is valid JSON
    for path in [&log_path, &rotated] {
        for line in fs::read_to_string(path).unwrap().lines() {
            assert!(!line.is_empty());
            validate_slow_log_record(line);
        }
    }

    // startup open failure fails fast (operator misconfiguration surfaces immediately)...
    let bad = ObservabilityRegistry::new(Some(SlowQueryConfig {
        path: dir.path().join("no_such_dir").join("slow.jsonl"),
        long_query_time_ms: 0,
        max_file_bytes: 4096,
    }));
    assert!(bad.is_err(), "unwritable startup path must fail fast");

    // ...but post-open sink I/O failures are non-fatal: block rotation by occupying the
    // generation-1 slot with a directory, then keep recording — no panic, error counter increments,
    // and all 40 queries succeed in digest accounting.
    let log2 = dir.path().join("slow2.jsonl");
    fs::create_dir_all(dir.path().join("slow2.jsonl.1")).expect("rotation blocker dir");
    let reg2 = ObservabilityRegistry::new(Some(SlowQueryConfig {
        path: log2.clone(),
        long_query_time_ms: 0,
        max_file_bytes: 1024,
    }))
    .expect("registry 2");
    for i in 0..40u64 {
        reg2.record_query(&QueryEvent {
            kind: StatementKind::Select,
            command: "Query",
            sql: &format!("SELECT * FROM t WHERE id = {i}"),
            no_backslash_escapes: false,
            schema: None,
            duration_us: 5_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 2,
            user: "root@localhost",
            threshold_us: 0,
        });
    }
    assert!(
        reg2.counter_snapshot().slow_log_write_errors > 0,
        "blocked rotation must increment slow_log_write_errors"
    );
    let digests2 = reg2.snapshot_digests();
    assert_eq!(digests2.len(), 1, "all 40 queries share one digest");
    assert_eq!(
        digests2[0].count_star, 40,
        "all 40 queries must be recorded in snapshot_digests despite sink I/O failure"
    );
}

// ---------------------------------------------------------------------------
// 6. Digest normalization & bounded overflow
// ---------------------------------------------------------------------------

#[test]
fn test_sql_digest_normalization_and_bounded_overflow() {
    let reg = ObservabilityRegistry::new_default();
    fn mk<'a>(sql: &'a str) -> QueryEvent<'a> {
        QueryEvent {
            kind: StatementKind::Select,
            command: "Query",
            sql,
            no_backslash_escapes: false,
            schema: Some("obsdb"),
            duration_us: 1_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 1,
            user: "root@localhost",
            threshold_us: u64::MAX,
        }
    }
    reg.record_query(&mk(
        "SELECT * FROM users WHERE email = 'alice@example.com' AND id IN (1, 2, 3)",
    ));
    reg.record_query(&mk(
        "SELECT * FROM users WHERE email = 'bob@example.com' AND id IN (9, 8)",
    ));

    let digests = reg.snapshot_digests();
    assert_eq!(
        digests.len(),
        1,
        "normalized statements must collapse to one digest"
    );
    let d = &digests[0];
    assert_eq!(d.count_star, 2);
    assert_eq!(d.digest.len(), 32, "32-char hex digest prefix");
    assert!(
        d.digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex digest"
    );
    assert!(!d.digest_text.contains("alice@example.com"));
    assert!(!d.digest_text.contains("bob@example.com"));
    assert!(
        !d.digest_text.contains('1'),
        "numeric literal '1' leaked into digest: {}",
        d.digest_text
    );
    assert!(
        !d.digest_text.contains('9'),
        "numeric literal '9' leaked into digest: {}",
        d.digest_text
    );
    assert!(d.digest_text.contains('?'), "literals replaced with ?");
    assert!(
        d.digest_text.contains("IN ( ...? )"),
        "IN literal list collapsed: {}",
        d.digest_text
    );

    // Hex (0X...), bit (0b...), scientific notation (1e10 / 2.5E-3), and negative IN lists must
    // normalize identically with zero literal leakage.
    let reg_lit = ObservabilityRegistry::new_default();
    reg_lit.record_query(&mk(
        "SELECT * FROM lit_t WHERE h = 0Xdeadbeef AND b = 0b10101101 AND f = 1e10 AND id IN (-1, -2, -3)",
    ));
    reg_lit.record_query(&mk(
        "SELECT * FROM lit_t WHERE h = 0X01020304 AND b = 0b01010101 AND f = 2.5E-3 AND id IN (-99)",
    ));
    let lit_digests = reg_lit.snapshot_digests();
    assert_eq!(
        lit_digests.len(),
        1,
        "hex/bit/sci/negative-IN variants must collapse to one digest: {lit_digests:?}"
    );
    let ld = &lit_digests[0];
    assert_eq!(ld.count_star, 2);
    for leaked in [
        "deadbeef", "0X", "10101101", "0b", "1e10", "e10", "2.5", "E-3", "-1", "-2", "-3", "-99",
    ] {
        assert!(
            !ld.digest_text.contains(leaked),
            "literal fragment '{leaked}' leaked into digest: {}",
            ld.digest_text
        );
    }
    assert!(
        ld.digest_text
            .contains("h = ? AND b = ? AND f = ? AND id IN ( ...? )"),
        "unexpected normalized digest text: {}",
        ld.digest_text
    );

    // bounded table: 1200 distinct digests must fold into <= 1024 + OVERFLOW
    for i in 0..1200u32 {
        reg.record_query(&mk(&format!("SELECT * FROM tbl_{i}")));
    }
    let digests = reg.snapshot_digests();
    assert!(
        digests.len() <= 1025,
        "digest table bounded: {}",
        digests.len()
    );
    assert!(
        reg.digest_overflow_total() >= 176,
        "overflow counted: {}",
        reg.digest_overflow_total()
    );
    assert!(
        digests.iter().any(|d| d.digest_text.contains("<OVERFLOW>")),
        "overflow bucket present"
    );
}

// ---------------------------------------------------------------------------
// 7. SHOW STATUS: global vs session, LIKE, defaults
// ---------------------------------------------------------------------------

#[test]
fn test_show_status_global_session_and_like() {
    let dir = TempDirGuard::new("showstatus");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();

    let mut a = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("A");
    let mut b = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("B");

    for _ in 0..5 {
        a.query_ok("SELECT 1");
    }
    b.query_ok("SELECT 1");

    let com_select = |c: &mut WireClient, scope: &str| -> u64 {
        let rows = rows_as_strings(c.query(&format!("SHOW {scope} STATUS LIKE 'Com_select'")));
        assert_eq!(rows.len(), 1, "exactly one Com_select row");
        rows[0][1].as_ref().unwrap().parse::<u64>().unwrap()
    };

    let a_sess = com_select(&mut a, "SESSION");
    let b_sess = com_select(&mut b, "SESSION");
    assert_eq!(a_sess, 5, "session A sees only its own SELECTs");
    assert_eq!(b_sess, 1, "session B sees only its own SELECT");
    let global = com_select(&mut a, "GLOBAL");
    assert!(
        global >= a_sess + b_sess,
        "global aggregates across sessions ({global} >= {})",
        a_sess + b_sess
    );

    // SHOW STATUS defaults to SESSION; SHOW LOCAL STATUS aliases SESSION.
    let default_rows = rows_as_strings(a.query("SHOW STATUS LIKE 'Com_select'"));
    let local_rows = rows_as_strings(a.query("SHOW LOCAL STATUS LIKE 'Com_select'"));
    assert_eq!(default_rows, local_rows);
    assert_eq!(default_rows[0][1].as_deref(), Some("5"));

    // Innodb_* family present in GLOBAL scope.
    let rows = rows_as_strings(a.query("SHOW GLOBAL STATUS LIKE 'Innodb_%'"));
    let names: Vec<&str> = rows.iter().map(|r| r[0].as_deref().unwrap()).collect();
    for expected in [
        "Innodb_buffer_pool_pages_data",
        "Innodb_buffer_pool_pages_free",
        "Innodb_buffer_pool_pages_total",
        "Innodb_row_lock_waits",
        "Innodb_row_lock_time",
    ] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }

    // Rows are sorted alphabetically by Variable_name.
    let all = rows_as_strings(a.query("SHOW SESSION STATUS"));
    let actual: Vec<String> = all.iter().map(|r| r[0].clone().unwrap()).collect();
    let mut expected = actual.clone();
    expected.sort();
    assert_eq!(
        actual, expected,
        "SHOW STATUS rows must be alphabetically sorted"
    );
    assert!(all.len() > 20, "full status catalog present");

    a.quit();
    b.quit();
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 8. performance_schema tables & privilege isolation
// ---------------------------------------------------------------------------

#[test]
fn test_performance_schema_tables_and_privilege_isolation() {
    let dir = TempDirGuard::new("perfschema");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let mut root =
        WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("root connect");

    root.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(32))");
    root.query_ok("INSERT INTO t VALUES (1, 'x')");
    root.query_ok("SELECT * FROM t");
    root.query_ok("CREATE USER 'app_user'@'127.0.0.1' IDENTIFIED BY 'AppPass#7'");
    root.query_ok("GRANT SELECT ON obsdb.* TO 'app_user'@'127.0.0.1'");

    // --- SUPER: all six tables queryable ---
    for tbl in [
        "events_statements_summary_by_digest",
        "data_locks",
        "data_lock_waits",
        "global_status",
        "session_status",
        "rustsql_storage_metrics",
    ] {
        let rows = rows_as_strings(root.query(&format!("SELECT * FROM performance_schema.{tbl}")));
        if tbl != "data_locks" && tbl != "data_lock_waits" {
            assert!(!rows.is_empty(), "performance_schema.{tbl} empty");
        }
    }

    // H6: SUPER `SELECT ... FOR SHARE` on performance_schema succeeds.
    let share_rows =
        rows_as_strings(root.query("SELECT * FROM performance_schema.global_status FOR SHARE"));
    assert!(
        !share_rows.is_empty(),
        "SUPER SELECT * FROM performance_schema.global_status FOR SHARE must succeed"
    );

    // H5: SUPER `SHOW FULL TABLES FROM performance_schema` returns Table_type == "BASE TABLE",
    // and `COM_STMT_PREPARE` returns column "Tables_in_performance_schema".
    let full_tables = rows_as_strings(root.query("SHOW FULL TABLES FROM performance_schema"));
    assert_eq!(full_tables.len(), 9, "all 9 performance_schema tables");
    assert!(
        full_tables
            .iter()
            .all(|r| r.get(1).and_then(|v| v.as_deref()) == Some("BASE TABLE")),
        "SHOW FULL TABLES FROM performance_schema must report BASE TABLE: {full_tables:?}"
    );
    let prep_cols = root
        .prepare_only("SHOW TABLES FROM performance_schema")
        .expect("SUPER COM_STMT_PREPARE SHOW TABLES FROM performance_schema");
    assert_eq!(
        prep_cols.first().map(String::as_str),
        Some("Tables_in_performance_schema"),
        "prepared SHOW TABLES column header: {prep_cols:?}"
    );

    // C2 setup: SUPER creates a view in obsdb over performance_schema.
    root.query_ok(
        "CREATE VIEW obsdb.v_ps_digests AS SELECT * FROM performance_schema.events_statements_summary_by_digest",
    );
    assert!(
        !rows_as_strings(root.query("SELECT * FROM obsdb.v_ps_digests")).is_empty(),
        "SUPER can query view over performance_schema"
    );

    // digest table must contain the normalized SELECT we ran
    let rows = rows_as_strings(root.query(
        "SELECT DIGEST_TEXT, COUNT_STAR FROM performance_schema.events_statements_summary_by_digest",
    ));
    assert!(
        rows.iter()
            .any(|r| r[0].as_deref().unwrap_or("").contains("SELECT")),
        "digest table holds SELECT entries: {rows:?}"
    );

    // USE + SHOW TABLES
    assert!(matches!(
        root.init_db("performance_schema"),
        WireReply::Ok { .. }
    ));
    let tables = rows_as_strings(root.query("SHOW TABLES"));
    let names: Vec<String> = tables.iter().map(|r| r[0].clone().unwrap()).collect();
    for expected in [
        "data_locks",
        "data_lock_waits",
        "events_statements_summary_by_digest",
        "global_status",
        "rustsql_storage_metrics",
        "session_status",
    ] {
        assert!(
            names.contains(&expected.to_owned()),
            "missing table {expected}"
        );
    }
    // unqualified reference works after USE
    let rows = rows_as_strings(root.query("SELECT COUNT(*) FROM global_status"));
    assert_eq!(rows.len(), 1);
    assert!(matches!(root.init_db("obsdb"), WireReply::Ok { .. }));

    // SHOW DATABASES includes performance_schema for SUPER.
    let dbs = rows_as_strings(root.query("SHOW DATABASES"));
    assert!(
        dbs.iter()
            .any(|r| r[0].as_deref() == Some("performance_schema")),
        "super user sees performance_schema"
    );

    // DDL/DML targeting performance_schema is blocked even for SUPER.
    assert!(matches!(
        root.query("CREATE TABLE performance_schema.evil (id INT)"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        root.query("DROP DATABASE performance_schema"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        root.query("INSERT INTO performance_schema.global_status VALUES ('x', 'y')"),
        WireReply::Err { errno: 1044, .. }
    ));

    // --- unprivileged user: fail-closed 1044 everywhere ---
    let mut app = WireClient::connect(port, "app_user", "AppPass#7", Some("obsdb"))
        .expect("app_user connect");
    assert!(
        matches!(
            app.init_db("performance_schema"),
            WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
        ),
        "USE performance_schema must fail for non-SUPER"
    );
    assert!(matches!(
        app.query("SELECT * FROM performance_schema.events_statements_summary_by_digest"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        app.query("SELECT * FROM performance_schema.data_locks"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));
    assert!(matches!(
        app.query("SHOW TABLES FROM performance_schema"),
        WireReply::Err { errno: 1044, .. }
    ));
    assert!(matches!(
        app.query("CREATE TABLE performance_schema.evil (id INT)"),
        WireReply::Err { errno: 1044, .. }
    ));
    assert!(matches!(
        app.query("DROP DATABASE performance_schema"),
        WireReply::Err { errno: 1044, .. }
    ));
    // subquery indirection must also fail closed
    assert!(matches!(
        app.query(
            "SELECT * FROM obsdb.t WHERE id IN (SELECT 1 FROM performance_schema.data_locks)"
        ),
        WireReply::Err { errno: 1044, .. }
    ));

    // C1: zero cross-schema leakage between information_schema and performance_schema (1146).
    assert!(matches!(
        app.query("SELECT * FROM information_schema.events_statements_summary_by_digest"),
        WireReply::Err { errno: 1146, .. }
    ));
    assert!(matches!(
        app.query("SELECT * FROM information_schema.data_locks"),
        WireReply::Err { errno: 1146, .. }
    ));
    app.query_ok("USE information_schema");
    assert!(matches!(
        app.query("SELECT * FROM data_locks"),
        WireReply::Err { errno: 1146, .. }
    ));
    app.query_ok("USE obsdb");

    // C2: view indirection over performance_schema fails closed with 1044 / 42000 for non-SUPER
    // even when app_user has GRANT SELECT ON obsdb.*.
    assert!(matches!(
        app.query("SELECT * FROM obsdb.v_ps_digests"),
        WireReply::Err { errno: 1044, ref sqlstate, .. } if sqlstate == "42000"
    ));

    // C4: initial handshake connect-with-DB to performance_schema fails 1044 / 42000 for
    // non-SUPER, while SUPER succeeds with DATABASE() == "performance_schema".
    let app_ps_err = WireClient::connect(port, "app_user", "AppPass#7", Some("performance_schema"));
    assert!(
        matches!(app_ps_err, Err((1044, ref ss, _)) if ss == "42000"),
        "non-SUPER connect with db=performance_schema must fail 1044/42000: {app_ps_err:?}"
    );
    let mut root_ps =
        WireClient::connect(port, "admin", "AdminSecret#1", Some("performance_schema"))
            .expect("SUPER connect with db=performance_schema");
    let db_rows = rows_as_strings(root_ps.query("SELECT DATABASE()"));
    assert_eq!(db_rows[0][0].as_deref(), Some("performance_schema"));
    root_ps.quit();

    // H5: non-SUPER COM_STMT_PREPARE of performance_schema SHOW/DESCRIBE fails 1044 / 42000.
    let prep_show_err = app.prepare_only("SHOW TABLES FROM performance_schema");
    assert!(
        matches!(prep_show_err, Err((1044, ref ss, _)) if ss == "42000"),
        "non-SUPER PREPARE SHOW TABLES FROM performance_schema must fail 1044/42000: {prep_show_err:?}"
    );
    let prep_desc_err = app.prepare_only("DESCRIBE performance_schema.data_locks");
    assert!(
        matches!(prep_desc_err, Err((1044, ref ss, _)) if ss == "42000"),
        "non-SUPER PREPARE DESCRIBE performance_schema.data_locks must fail 1044/42000: {prep_desc_err:?}"
    );

    // ...while SHOW STATUS / SHOW GLOBAL STATUS remain open to all.
    assert!(matches!(app.query("SHOW STATUS"), WireReply::Rows { .. }));
    assert!(matches!(
        app.query("SHOW GLOBAL STATUS"),
        WireReply::Rows { .. }
    ));
    // and SHOW DATABASES hides performance_schema
    let dbs = rows_as_strings(app.query("SHOW DATABASES"));
    assert!(
        !dbs.iter()
            .any(|r| r[0].as_deref() == Some("performance_schema")),
        "non-SUPER must not see performance_schema in SHOW DATABASES"
    );

    app.quit();
    root.quit();
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 9. Live lock waits observable in data_locks / data_lock_waits / metrics
// ---------------------------------------------------------------------------

#[test]
fn test_live_lock_waits_and_data_locks_observability() {
    let dir = TempDirGuard::new("lockobs");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let metrics_addr = srv.metrics_addr().unwrap();

    let mut c1 = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c1");
    c1.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v INT)");
    c1.query_ok("INSERT INTO t VALUES (1, 1)");
    c1.query_ok("BEGIN");
    c1.query_ok("SELECT * FROM t WHERE id = 1 FOR UPDATE");

    // Tx2 on its own thread: UPDATE blocks on Tx1's lock.
    let blocked = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let blocked2 = blocked.clone();
    let done2 = done.clone();
    let handle = thread::spawn(move || {
        let mut c2 =
            WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c2");
        blocked2.store(true, Ordering::Relaxed);
        let _ = c2.query("UPDATE t SET v = 2 WHERE id = 1");
        done2.store(true, Ordering::Relaxed);
        c2.quit();
    });

    // Poll until Tx2 is actually waiting on the row lock (bounded 2s timeout, no fixed sleep).
    let waiting = poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
        let (_, body) = http_get(metrics_addr, "/metrics");
        metric_value(&body, "rustsql_locks_waiting") >= Some(1.0)
    });
    assert!(
        waiting,
        "Tx2 never appeared in rustsql_locks_waiting within 2s"
    );
    assert!(blocked.load(Ordering::Relaxed));
    assert!(!done.load(Ordering::Relaxed), "Tx2 must still be blocked");

    // observer connection inspects live state
    let mut c3 = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c3");
    let locks = rows_as_strings(
        c3.query("SELECT LOCK_MODE, LOCK_STATUS FROM performance_schema.data_locks"),
    );
    let statuses: Vec<String> = locks.iter().map(|r| r[1].clone().unwrap()).collect();
    assert!(
        statuses.iter().any(|s| s == "GRANTED"),
        "GRANTED lock visible: {statuses:?}"
    );
    assert!(
        statuses.iter().any(|s| s == "WAITING"),
        "WAITING lock visible: {statuses:?}"
    );
    let waits = rows_as_strings(c3.query(
        "SELECT REQUESTING_ENGINE_TRANSACTION_ID, BLOCKING_ENGINE_TRANSACTION_ID FROM performance_schema.data_lock_waits",
    ));
    assert!(!waits.is_empty(), "data_lock_waits must show the waiter");
    assert_ne!(
        waits[0][0], waits[0][1],
        "requesting != blocking transaction"
    );

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_locks_active") >= Some(1.0));
    assert!(metric_value(&body, "rustsql_locks_waiting") >= Some(1.0));

    // Per-session lock wait isolation: run concurrent non-blocking `SELECT 1` on a separate
    // session across Tx2's wait + commit wakeup; its digest MUST record SUM_LOCK_TIME == 0,
    // while Tx2's blocked UPDATE records SUM_LOCK_TIME > 0.
    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader_ready = Arc::new(AtomicBool::new(false));
    let stop_reader2 = stop_reader.clone();
    let reader_ready2 = reader_ready.clone();
    let reader_handle = thread::spawn(move || {
        let mut c4 =
            WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c4");
        c4.query_ok("SELECT 1");
        reader_ready2.store(true, Ordering::Release);
        while !stop_reader2.load(Ordering::Acquire) {
            c4.query_ok("SELECT 1");
        }
        c4.quit();
    });
    assert!(
        poll_until(Duration::from_secs(2), Duration::from_millis(5), || {
            reader_ready.load(Ordering::Acquire)
        }),
        "concurrent SELECT 1 reader did not start"
    );

    // release Tx1 -> Tx2 completes
    c1.query_ok("COMMIT");
    handle.join().expect("join tx2");
    stop_reader.store(true, Ordering::Release);
    reader_handle.join().expect("join concurrent reader");
    assert!(done.load(Ordering::Relaxed));

    let rows = rows_as_strings(c3.query("SELECT v FROM t WHERE id = 1"));
    assert_eq!(rows[0][0].as_deref(), Some("2"), "Tx2 update applied");

    let digest_locks = rows_as_strings(c3.query(
        "SELECT DIGEST_TEXT, SUM_LOCK_TIME FROM performance_schema.events_statements_summary_by_digest",
    ));
    let select_one_lock: u64 = digest_locks
        .iter()
        .find(|r| r[0].as_deref() == Some("SELECT ?"))
        .unwrap_or_else(|| panic!("missing SELECT ? digest in {digest_locks:?}"))[1]
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        select_one_lock, 0,
        "concurrent non-blocking SELECT 1 must have lock_wait_us == 0 (per-session isolation)"
    );
    let update_lock: u64 = digest_locks
        .iter()
        .find(|r| {
            r[0].as_deref()
                .is_some_and(|s| s.starts_with("UPDATE t SET v = ?"))
        })
        .unwrap_or_else(|| panic!("missing UPDATE digest in {digest_locks:?}"))[1]
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        update_lock > 0,
        "blocked Tx2 UPDATE must attribute SUM_LOCK_TIME > 0"
    );

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_lock_waits_total") >= Some(1.0));
    assert!(metric_value(&body, "rustsql_lock_wait_duration_seconds_total") > Some(0.0));

    c1.quit();
    c3.quit();
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 10. Pager cache pressure metrics under a tiny cache
// ---------------------------------------------------------------------------

#[test]
fn test_pager_cache_pressure_metrics() {
    let dir = TempDirGuard::new("pager");
    let cfg = PersistentStoreConfig {
        max_cached_pages: 8,
        ..PersistentStoreConfig::default()
    };
    let store = PersistentStore::open_with_config(dir.path(), cfg).expect("open store");
    let cat = Catalog::from_persistent_store(store);
    let sc = SharedCatalog::from_catalog(cat);
    let reg = ObservabilityRegistry::new_default();
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let mut msrv =
        MetricsHttpServer::bind(0, sc.clone(), reg, shutdown_flag).expect("bind metrics");

    let mut session = Session::with_shared_catalog(rustsql::SessionConfig::default(), sc.clone());
    session
        .execute_one("CREATE TABLE big (id INT PRIMARY KEY, payload VARCHAR(1024))")
        .expect("create");
    // enough rows to span well over 30 pages (8 KiB pages)
    for batch in 0..12 {
        session.execute_one("BEGIN").expect("begin");
        for i in 0..40 {
            let id = batch * 40 + i;
            let payload = "x".repeat(700);
            session
                .execute_with_params(
                    "INSERT INTO big (id, payload) VALUES (?, ?)",
                    &[Value::Int(id), Value::Text(payload)],
                )
                .expect("insert");
        }
        session.execute_one("COMMIT").expect("commit");
    }
    // repeated full scans force cache turnover
    for _ in 0..6 {
        session
            .execute_one("SELECT COUNT(*) FROM big")
            .expect("scan");
        session
            .execute_one("SELECT SUM(id) FROM big")
            .expect("scan2");
    }

    let (_, body) = http_get(msrv.local_addr(), "/metrics");
    assert!(metric_value(&body, "rustsql_pager_cache_misses_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_pager_cache_hits_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_pager_evictions_total") > Some(0.0));
    assert!(
        metric_value(&body, "rustsql_pager_dirty_evictions_total") > Some(0.0),
        "dirty_evictions_total must be > 0 under write cache pressure"
    );
    assert!(
        metric_value(&body, "rustsql_pager_total_pages") > Some(8.0),
        "total_pages must reflect committed pages (> 8)"
    );
    assert!(metric_value(&body, "rustsql_pager_disk_reads_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_pager_disk_writes_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_pager_cached_pages") <= Some(8.0));
    assert_eq!(
        metric_value(&body, "rustsql_pager_capacity_pages"),
        Some(8.0)
    );
    msrv.shutdown();
}

// ---------------------------------------------------------------------------
// 11. WAL checkpoint age & recovery duration telemetry
// ---------------------------------------------------------------------------

#[test]
fn test_wal_checkpoint_age_and_recovery_duration() {
    let dir = TempDirGuard::new("walrec");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let metrics_addr = srv.metrics_addr().unwrap();

    let mut c = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c");
    c.query_ok("CREATE TABLE w (id INT PRIMARY KEY, v INT)");
    for i in 0..8 {
        c.query_ok(&format!("INSERT INTO w VALUES ({i}, {i})"));
    }

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_wal_size_bytes") > Some(32.0));
    assert!(metric_value(&body, "rustsql_wal_checkpoint_age_bytes") > Some(0.0));
    assert!(metric_value(&body, "rustsql_wal_commits_total") > Some(0.0));
    assert!(metric_value(&body, "rustsql_wal_sync_calls_total") > Some(0.0));

    // explicit checkpoint resets the age
    srv.catalog().checkpoint().expect("checkpoint");
    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_wal_checkpoints_total") >= Some(1.0));
    assert_eq!(
        metric_value(&body, "rustsql_wal_checkpoint_age_bytes"),
        Some(0.0)
    );

    c.quit();
    srv.shutdown();
    drop(srv); // release the data-dir lock before reopening

    // Simulate a crash: committed writes in a plain session, dropped WITHOUT checkpoint
    // (same pattern as tests/stage4_transactions_wal.rs) -> reopen must replay the WAL.
    let crash_dir = TempDirGuard::new("walrec_crash");
    {
        let mut sess = Session::open(crash_dir.path()).expect("crash-phase session");
        sess.execute_one("CREATE TABLE r (id INT PRIMARY KEY, v INT)")
            .expect("create");
        for i in 0..5 {
            sess.execute_with_params(
                "INSERT INTO r (id, v) VALUES (?, ?)",
                &[Value::Int(i), Value::Int(i * 10)],
            )
            .expect("insert");
        }
        // no checkpoint/flush: drop leaves committed txns only in the WAL
    }
    let sc2 = SharedCatalog::open(crash_dir.path()).expect("reopen");
    let reg2 = ObservabilityRegistry::new_default();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let mut msrv =
        MetricsHttpServer::bind(0, sc2.clone(), reg2, shutdown2).expect("bind metrics 2");
    let (_, body) = http_get(msrv.local_addr(), "/metrics");
    assert!(
        metric_value(&body, "rustsql_recovery_replayed_txs") >= Some(1.0),
        "replayed txs in {body}"
    );
    assert!(metric_value(&body, "rustsql_recovery_replayed_pages") >= Some(1.0));
    let recovery_dur = metric_value(&body, "rustsql_recovery_duration_seconds")
        .expect("rustsql_recovery_duration_seconds present");
    assert!(
        recovery_dur.is_finite() && recovery_dur >= 0.0,
        "recovery duration must be finite and >= 0.0: {recovery_dur}"
    );
    let rm = sc2.recovery_metrics().expect("recovery metrics recorded");
    assert!(rm.replayed_txs >= 1);
    assert!(rm.replayed_pages >= 1);
    msrv.shutdown();
    drop(sc2);
}

// ---------------------------------------------------------------------------
// 12. /metrics and /readyz never block behind the catalog L2 lock
// ---------------------------------------------------------------------------

#[test]
fn test_metrics_scrape_does_not_block_behind_l2() {
    let dir = TempDirGuard::new("nol2");
    let sc = SharedCatalog::open(dir.path()).expect("open catalog");
    let reg = ObservabilityRegistry::new_default();
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let mut msrv = MetricsHttpServer::bind(0, sc.clone(), reg, shutdown_flag).expect("bind");

    // hold the catalog mutex (L2) on this thread
    let guard = sc.lock();

    for target in ["/metrics", "/readyz", "/healthz"] {
        let start = Instant::now();
        let (status, _) = http_get(msrv.local_addr(), target);
        let elapsed = start.elapsed();
        assert_eq!(status, 200, "{target} status");
        assert!(
            elapsed < Duration::from_millis(2000),
            "{target} must not block behind L2 (took {elapsed:?})"
        );
    }
    drop(guard);
    msrv.shutdown();
}

// ---------------------------------------------------------------------------
// 13. Auth failure & max-connections rejection metrics
// ---------------------------------------------------------------------------

#[test]
fn test_auth_failure_and_max_connections_metrics() {
    let dir = TempDirGuard::new("authconn");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0)
        .with_max_connections(2);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let metrics_addr = srv.metrics_addr().unwrap();

    // wrong password -> 1045; auth_failures_total increments
    let res = WireClient::connect(port, "admin", "WrongPassword#0", Some("obsdb"));
    assert!(
        matches!(res, Err((1045, ..))),
        "auth failure expected: {res:?}"
    );

    let mut c1 = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c1");
    let rows = rows_as_strings(c1.query("SHOW GLOBAL STATUS LIKE 'Aborted_connects'"));
    assert_eq!(rows.len(), 1);
    let aborted: u64 = rows[0][1].as_ref().unwrap().parse().unwrap();
    assert!(aborted >= 1, "Aborted_connects >= 1");

    // Wait for the failed-auth connection handler to exit so its drop guard has definitely run,
    // then assert failed auth increments auth_failures_total / Aborted_connects, NOT aborted_clients_total!
    assert!(
        poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
            let (_, b) = http_get(metrics_addr, "/metrics");
            metric_value(&b, "rustsql_connections_active") == Some(1.0)
        }),
        "failed-auth handler did not release connection slot"
    );
    let (_, body) = http_get(metrics_addr, "/metrics");
    assert_eq!(
        metric_value(&body, "rustsql_auth_failures_total"),
        Some(1.0)
    );
    assert_eq!(
        metric_value(&body, "rustsql_aborted_clients_total"),
        Some(0.0),
        "pre-auth failure (1045) must NOT increment aborted_clients_total"
    );

    // Fill both connection slots. As in MySQL the next one is kept for an administrator; the one
    // after it must be rejected fast at accept.
    let c2 = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c2");
    let spare = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("spare");
    let mut raw = TcpStream::connect(("127.0.0.1", port)).expect("third connect tcp");
    raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // server may accept-then-close or refuse the handshake — either way no full login
    let reply = read_packet(&mut raw, 1024 * 1024).expect("io");
    let rejected_cleanly = match reply {
        None => true, // closed without greeting
        Some((_, pkt)) => pkt[0] == 0xFF && u16::from_le_bytes([pkt[1], pkt[2]]) == 1040,
    };
    assert!(
        rejected_cleanly,
        "the connection after the spare one must be rejected with 1040 or closed"
    );
    spare.quit();
    assert!(
        poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
            let (_, b) = http_get(metrics_addr, "/metrics");
            metric_value(&b, "rustsql_connections_active") == Some(2.0)
        }),
        "the spare connection did not drain after COM_QUIT"
    );

    let rows = rows_as_strings(c1.query("SHOW GLOBAL STATUS LIKE 'Max_used_connections'"));
    let muc: u64 = rows[0][1].as_ref().unwrap().parse().unwrap();
    assert_eq!(muc, 3, "both slots and the spare one, as in MySQL");

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_connections_rejected_total") >= Some(1.0));
    assert_eq!(
        metric_value(&body, "rustsql_connections_max_used"),
        Some(3.0)
    );
    assert_eq!(metric_value(&body, "rustsql_connections_active"), Some(2.0));
    assert_eq!(
        metric_value(&body, "rustsql_aborted_clients_total"),
        Some(0.0)
    );

    // Abruptly drop authenticated connection `c2` WITHOUT COM_QUIT -> aborted_clients_total == 1.
    drop(c2);
    assert!(
        poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
            let (_, b) = http_get(metrics_addr, "/metrics");
            metric_value(&b, "rustsql_aborted_clients_total") == Some(1.0)
        }),
        "abrupt drop of authenticated connection must increment aborted_clients_total to 1"
    );

    // Clean COM_QUIT on `c1` must NOT increment aborted_clients_total.
    c1.quit();
    assert!(
        poll_until(Duration::from_secs(2), Duration::from_millis(10), || {
            let (_, b) = http_get(metrics_addr, "/metrics");
            metric_value(&b, "rustsql_connections_active") == Some(0.0)
        }),
        "c1 did not drain after COM_QUIT"
    );
    let (_, body) = http_get(metrics_addr, "/metrics");
    assert_eq!(
        metric_value(&body, "rustsql_aborted_clients_total"),
        Some(1.0),
        "clean COM_QUIT must not increment aborted_clients_total"
    );
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 14. Concurrent scrape + OLTP stress: no panics, no deadlocks, monotonic counters
// ---------------------------------------------------------------------------

#[test]
fn test_concurrent_scrape_and_oltp_stress() {
    let dir = TempDirGuard::new("stress");
    let cfg = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir.path())
        .with_metrics_port(0)
        .with_max_connections(64);
    let mut srv = LoopbackServer::bind(cfg).expect("bind server");
    let port = srv.port();
    let metrics_addr = srv.metrics_addr().unwrap();

    let mut setup = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("s");
    setup.query_ok("CREATE TABLE s (id INT PRIMARY KEY, v INT)");
    setup.query_ok("INSERT INTO s VALUES (1, 0)");
    setup.quit();

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    // 8 OLTP workers
    for _w in 0..8 {
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            let mut c = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb"))
                .expect("worker connect");
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                match n % 4 {
                    0 => c.query_ok("SELECT * FROM s WHERE id = 1"),
                    1 => c.query_ok("BEGIN"),
                    2 => c.query_ok("UPDATE s SET v = v + 1 WHERE id = 1"),
                    _ => c.query_ok("COMMIT"),
                }
            }
            c.quit();
        }));
    }

    // 2 metrics scrapers
    for _ in 0..2 {
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            let mut last_queries = 0.0f64;
            let mut last_hist_count = 0.0f64;
            while !stop.load(Ordering::Relaxed) {
                let (status, body) = http_get(metrics_addr, "/metrics");
                assert_eq!(status, 200);
                let q = metric_sum_family(&body, "rustsql_queries_total");
                let hc = metric_value(&body, "rustsql_query_duration_seconds_count").unwrap_or(0.0);
                assert!(
                    q >= last_queries,
                    "sum(rustsql_queries_total) must be monotonic ({q} < {last_queries})"
                );
                assert!(
                    hc >= last_hist_count,
                    "rustsql_query_duration_seconds_count must be monotonic ({hc} < {last_hist_count})"
                );
                last_queries = q;
                last_hist_count = hc;
                thread::sleep(Duration::from_millis(10));
            }
        }));
    }

    // 1 SQL observability poller
    {
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            let mut c = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb"))
                .expect("poller connect");
            while !stop.load(Ordering::Relaxed) {
                assert!(matches!(
                    c.query("SHOW GLOBAL STATUS"),
                    WireReply::Rows { .. }
                ));
                assert!(matches!(
                    c.query("SELECT COUNT(*) FROM performance_schema.events_statements_summary_by_digest"),
                    WireReply::Rows { .. }
                ));
                thread::sleep(Duration::from_millis(15));
            }
            c.quit();
        }));
    }

    thread::sleep(Duration::from_secs(2));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("worker must finish without panic/deadlock");
    }

    // after all disconnects, active connections drain to 0 and query counters advanced cleanly
    let mut final_body = String::new();
    let drained = poll_until(Duration::from_secs(5), Duration::from_millis(25), || {
        let (_, body) = http_get(metrics_addr, "/metrics");
        if metric_value(&body, "rustsql_connections_active") == Some(0.0) {
            final_body = body;
            true
        } else {
            false
        }
    });
    assert!(drained, "connections_active never drained");
    let total_queries = metric_sum_family(&final_body, "rustsql_queries_total");
    assert!(
        total_queries > 0.0,
        "final sum(rustsql_queries_total) must be > 0.0, got {total_queries}"
    );
    assert!(
        metric_value(&final_body, "rustsql_query_duration_seconds_count") > Some(0.0),
        "final rustsql_query_duration_seconds_count must be > 0.0"
    );
    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 15. long_query_time (global/session/reset/errors) & live REVOKE SUPER
// ---------------------------------------------------------------------------

#[test]
fn test_long_query_time_global_session_reset_and_live_revoke_super() {
    // Part A: server started with `.with_long_query_time_ms(0)` WITHOUT `--slow-query-log`
    // must still increment `rustsql_slow_queries_total`, honor live `SET GLOBAL long_query_time`
    // on already-open sessions, preserve microsecond precision, enforce atomic multi-SET, reset
    // session overrides on `COM_RESET_CONNECTION`, and return exact MySQL error codes.
    let dir1 = TempDirGuard::new("lqt_global");
    let cfg1 = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir1.path())
        .with_metrics_port(0)
        .with_long_query_time_ms(0);
    let mut srv1 = LoopbackServer::bind(cfg1).expect("bind server 1");
    let port1 = srv1.port();
    let metrics_addr1 = srv1.metrics_addr().expect("metrics bound");

    let mut root =
        WireClient::connect(port1, "admin", "AdminSecret#1", Some("obsdb")).expect("root");
    root.query_ok("CREATE USER 'non_super'@'127.0.0.1' IDENTIFIED BY 'UserPass#1'");
    root.query_ok("GRANT SELECT ON obsdb.* TO 'non_super'@'127.0.0.1'");

    // Already-open non-SUPER session created BEFORE `SET GLOBAL long_query_time`.
    let mut observer =
        WireClient::connect(port1, "non_super", "UserPass#1", Some("obsdb")).expect("observer");

    // H3: without `--slow-query-log`, threshold 0ms still increments `rustsql_slow_queries_total`.
    root.query_ok("SELECT 1");
    let (_, body) = http_get(metrics_addr1, "/metrics");
    assert!(
        metric_value(&body, "rustsql_slow_queries_total") >= Some(1.0),
        "rustsql_slow_queries_total must increment at long_query_time_ms=0 even without slow log"
    );

    // H8: `SET GLOBAL long_query_time = 0.05` immediately updates @@GLOBAL.long_query_time,
    // @@long_query_time, and SHOW GLOBAL VARIABLES on already-open sessions.
    root.query_ok("SET GLOBAL long_query_time = 0.05");
    let obs_vars =
        rows_as_strings(observer.query("SELECT @@GLOBAL.long_query_time, @@long_query_time"));
    assert_eq!(obs_vars[0][0].as_deref(), Some("0.050000"));
    assert_eq!(obs_vars[0][1].as_deref(), Some("0.050000"));
    let show_global =
        rows_as_strings(observer.query("SHOW GLOBAL VARIABLES LIKE 'long_query_time'"));
    assert_eq!(show_global.len(), 1);
    assert_eq!(show_global[0][0].as_deref(), Some("long_query_time"));
    assert_eq!(show_global[0][1].as_deref(), Some("0.050000"));

    // Session microsecond precision: `0.0004` -> `"0.000400"`, while global stays `"0.050000"`.
    observer.query_ok("SET SESSION long_query_time = 0.0004");
    let obs_micro =
        rows_as_strings(observer.query("SELECT @@long_query_time, @@GLOBAL.long_query_time"));
    assert_eq!(obs_micro[0][0].as_deref(), Some("0.000400"));
    assert_eq!(obs_micro[0][1].as_deref(), Some("0.050000"));

    // Atomic multi-SET: failing second assignment (`sql_mode = ''`) MUST NOT mutate global lqt.
    assert!(
        matches!(
            root.query("SET GLOBAL long_query_time = 9.0, sql_mode = 'BOGUS'"),
            WireReply::Err { .. }
        ),
        "multi-SET with invalid sql_mode must fail"
    );
    let global_after = rows_as_strings(root.query("SELECT @@GLOBAL.long_query_time"));
    assert_eq!(
        global_after[0][0].as_deref(),
        Some("0.050000"),
        "failed multi-SET must leave GLOBAL long_query_time unchanged"
    );

    // COM_RESET_CONNECTION clears the session override back to global `"0.050000"`.
    assert!(
        matches!(observer.reset_connection(), WireReply::Ok { .. }),
        "COM_RESET_CONNECTION must return OK"
    );
    let obs_reset =
        rows_as_strings(observer.query("SELECT @@long_query_time, @@GLOBAL.long_query_time"));
    assert_eq!(obs_reset[0][0].as_deref(), Some("0.050000"));
    assert_eq!(obs_reset[0][1].as_deref(), Some("0.050000"));

    // Exact privilege / read-only / unsupported / syntax error codes:
    assert!(matches!(
        observer.query("SET GLOBAL long_query_time = 1"),
        WireReply::Err { errno: 1227, .. }
    ));
    assert!(matches!(
        root.query("SET GLOBAL version = 'x'"),
        WireReply::Err { errno: 1238, .. }
    ));
    assert!(matches!(
        root.query("SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        root.query("SET @@GLOBAL.SESSION.long_query_time = 1"),
        WireReply::Err { errno: 1064, .. }
    ));

    // Sticky GLOBAL scope in multi-assignment SET: `SET GLOBAL long_query_time = 2, autocommit = 1`
    // MUST treat `sql_log_bin` as GLOBAL (rejecting 1228) and MUST NOT commit an open transaction!
    root.query_ok("CREATE TABLE sticky_tx (id INT PRIMARY KEY)");
    root.query_ok("SET autocommit = 0");
    root.query_ok("INSERT INTO sticky_tx VALUES (1)");
    assert!(
        matches!(
            root.query("SET GLOBAL long_query_time = 2, sql_log_bin = 1"),
            WireReply::Err { errno: 1228, .. }
        ),
        "SET GLOBAL ..., sql_log_bin = 1 must reject sql_log_bin as GLOBAL (1228)"
    );
    root.query_ok("ROLLBACK");
    root.query_ok("SET autocommit = 1");
    let sticky_rows = rows_as_strings(root.query("SELECT id FROM sticky_tx"));
    assert!(
        sticky_rows.is_empty(),
        "rejected sticky SET GLOBAL must not commit open transaction; got {sticky_rows:?}"
    );
    let global_still = rows_as_strings(root.query("SELECT @@GLOBAL.long_query_time"));
    assert_eq!(global_still[0][0].as_deref(), Some("0.050000"));

    // Diagnostic views over performance_schema MUST expose columns in INFORMATION_SCHEMA.COLUMNS
    // for SUPER users while staying hidden/inaccessible to unprivileged users.
    root.query_ok(
        "CREATE VIEW obsdb.v_diag_status AS SELECT VARIABLE_NAME, VARIABLE_VALUE FROM performance_schema.global_status",
    );
    let diag_cols = rows_as_strings(root.query(
        "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'obsdb' AND TABLE_NAME = 'v_diag_status' ORDER BY ORDINAL_POSITION",
    ));
    assert_eq!(
        diag_cols,
        vec![
            vec![Some("VARIABLE_NAME".to_owned())],
            vec![Some("VARIABLE_VALUE".to_owned())],
        ],
        "INFORMATION_SCHEMA.COLUMNS must expose columns of views over performance_schema for SUPER"
    );

    observer.quit();
    root.quit();
    srv1.shutdown();

    // Part B: live `REVOKE SUPER ON *.* FROM 'ops'@'127.0.0.1'` immediately hides
    // `@@slow_query_log_file` (`""`) on `'ops'`'s already-open connection.
    let dir2 = TempDirGuard::new("lqt_revoke");
    let log_path = dir2.path().join("ops_slow.jsonl");
    let cfg2 = ServerConfig::new(0, "admin", "AdminSecret#1", "obsdb")
        .with_data_dir(dir2.path())
        .with_slow_query_log(&log_path);
    let mut srv2 = LoopbackServer::bind(cfg2).expect("bind server 2");
    let port2 = srv2.port();

    let mut admin2 =
        WireClient::connect(port2, "admin", "AdminSecret#1", Some("obsdb")).expect("admin2");
    admin2.query_ok("CREATE USER 'ops'@'127.0.0.1' IDENTIFIED BY 'OpsSecret#1'");
    admin2.query_ok("GRANT SUPER ON *.* TO 'ops'@'127.0.0.1'");

    let mut ops =
        WireClient::connect(port2, "ops", "OpsSecret#1", Some("obsdb")).expect("ops connect");
    let expected_path = log_path.display().to_string();
    let before = rows_as_strings(ops.query("SELECT @@slow_query_log_file"));
    assert_eq!(
        before[0][0].as_deref(),
        Some(expected_path.as_str()),
        "SUPER session must see configured slow_query_log_file"
    );

    admin2.query_ok("REVOKE SUPER ON *.* FROM 'ops'@'127.0.0.1'");

    // Already-open `ops` connection immediately stops seeing host path!
    let after = rows_as_strings(ops.query("SELECT @@slow_query_log_file"));
    assert_eq!(
        after[0][0].as_deref(),
        Some(""),
        "live REVOKE SUPER must immediately hide @@slow_query_log_file on open session"
    );
    let after_show = rows_as_strings(ops.query("SHOW GLOBAL VARIABLES LIKE 'slow_query_log_file'"));
    assert_eq!(after_show.len(), 1);
    assert_eq!(after_show[0][1].as_deref(), Some(""));

    ops.quit();
    admin2.quit();
    srv2.shutdown();
}

// keep the re-export import used (compile-time API surface assertion)
#[allow(dead_code)]
fn _api_surface_check(reg: &RegistryExport) -> u64 {
    reg.digest_overflow_total()
}
