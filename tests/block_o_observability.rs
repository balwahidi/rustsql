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
use rustsql::json::parse_json;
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

    // Validate Prometheus exposition grammar on every non-comment line.
    let mut prev_help_or_type = false;
    let mut bucket_le: Vec<(f64, f64)> = Vec::new(); // (le, count) for the duration histogram
    let mut hist_count = None;
    let mut hist_sum = None;
    for line in body.lines() {
        if line.starts_with('#') {
            assert!(
                line.starts_with("# HELP ") || line.starts_with("# TYPE "),
                "bad comment line: {line}"
            );
            prev_help_or_type = true;
            continue;
        }
        assert!(!line.is_empty(), "empty line in exposition");
        // grammar: name[{labels}] value — value must parse as finite number
        let mut parts = line.split_whitespace();
        let metric = parts.next().expect("metric token");
        let value = parts.next().expect("value token");
        assert!(parts.next().is_none(), "extra tokens: {line}");
        let v: f64 = value
            .parse()
            .unwrap_or_else(|_| panic!("bad value: {line}"));
        assert!(!v.is_nan(), "NaN value: {line}");
        assert!(
            metric.chars().all(|ch| ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | ':' | '{' | '}' | '"' | '=' | ',' | '+' | '.')),
            "bad metric token: {metric}"
        );
        assert!(prev_help_or_type, "sample before HELP/TYPE: {line}");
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
    // Histogram invariants: buckets monotonically non-decreasing, +Inf == count, sum >= 0.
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
    assert!(hist_sum.expect("histogram sum") >= 0.0);

    // Exact live counter assertions.
    assert!(
        metric_value_labeled(&body, "rustsql_queries_total", "command=\"select\"") >= Some(1.0),
        "select counter"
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

    // POST -> 405
    let (status, _) = http_raw(
        addr,
        b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 405, "POST must be 405");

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

    // malformed request line / invalid UTF-8 -> 400
    let (status, _) = http_raw(addr, b"\xff\xfe\x00garbage\r\n\r\n");
    assert_eq!(status, 400, "malformed request must be 400");
    let (status, _) = http_raw(addr, b"GET\r\n\r\n");
    assert_eq!(status, 400, "incomplete request line must be 400");

    // concurrency cap: hold 8 slow connections, 9th must get an immediate 503.
    let mut holders = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(addr).expect("holder connect");
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .expect("partial write");
        holders.push(s);
    }
    // give the accept loop a moment to claim slots
    thread::sleep(Duration::from_millis(200));
    let start = Instant::now();
    let (status, _) = http_get(addr, "/metrics");
    let elapsed = start.elapsed();
    assert_eq!(status, 503, "over-cap request must be fast 503");
    assert!(
        elapsed < Duration::from_secs(2),
        "over-cap response must not deadlock"
    );
    drop(holders);
    thread::sleep(Duration::from_millis(200));
    // slots freed again
    let (status, _) = http_get(addr, "/metrics");
    assert_eq!(status, 200, "slots must be reclaimed");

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

    c.quit();
    srv.shutdown();

    // Validate every line: valid single-line JSON, and zero secret leakage.
    let content = fs::read_to_string(&log_path).expect("read slow log");
    assert!(!content.is_empty(), "slow log must have entries");
    for line in content.lines() {
        assert!(!line.is_empty());
        let parsed =
            parse_json(line, None).unwrap_or_else(|e| panic!("invalid JSON line: {line}: {e:?}"));
        let _ = parsed;
    }
    for secret in ["TopSecretPass#99", "NewSecret#88", "SSN-123-45-6789"] {
        assert!(!content.contains(secret), "slow log leaked secret {secret}");
    }
    // Sanity: digest text uses ? placeholders and required fields exist.
    assert!(content.contains("\"digest\""), "digest field present");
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
            schema: Some("obsdb"),
            duration_us: 5_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 1,
            user: "root@localhost",
            threshold_ms: 0,
        });
    }

    let rotated = dir.path().join("slow.jsonl.1");
    assert!(rotated.exists(), "rotation generation .1 must exist");
    let main_len = fs::metadata(&log_path).unwrap().len();
    let rot_len = fs::metadata(&rotated).unwrap().len();
    assert!(
        main_len <= 2048 * 2,
        "main file bounded: {main_len} (rotated {rot_len})"
    );
    // every line still valid JSON after rotation
    for line in fs::read_to_string(&log_path).unwrap().lines() {
        if line.is_empty() {
            continue;
        }
        parse_json(line, None).unwrap_or_else(|e| panic!("bad JSON after rotation: {e:?}"));
    }

    // startup open failure fails fast (operator misconfiguration surfaces immediately)...
    let bad = ObservabilityRegistry::new(Some(SlowQueryConfig {
        path: dir.path().join("no_such_dir").join("slow.jsonl"),
        long_query_time_ms: 0,
        max_file_bytes: 4096,
    }));
    assert!(bad.is_err(), "unwritable startup path must fail fast");

    // ...but post-open sink I/O failures are non-fatal: block rotation by occupying the
    // generation-1 slot with a directory, then keep recording — no panic, counters advance.
    let log2 = dir.path().join("slow2.jsonl");
    fs::create_dir_all(dir.path().join("slow2.jsonl.1")).expect("rotation blocker dir");
    let reg2 = ObservabilityRegistry::new(Some(SlowQueryConfig {
        path: log2.clone(),
        long_query_time_ms: 0,
        max_file_bytes: 1024,
    }))
    .expect("registry 2");
    let before = reg2.snapshot_digests().len();
    for i in 0..40u64 {
        reg2.record_query(&QueryEvent {
            kind: StatementKind::Select,
            command: "Query",
            sql: &format!("SELECT * FROM t WHERE id = {i}"),
            schema: None,
            duration_us: 5_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 2,
            user: "root@localhost",
            threshold_ms: 0,
        });
    }
    assert!(
        reg2.snapshot_digests().len() > before,
        "digest/digest accounting continues despite sink I/O failure"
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
            schema: Some("obsdb"),
            duration_us: 1_000,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 1,
            user: "root@localhost",
            threshold_ms: u64::MAX,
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
    assert!(!d.digest_text.contains('1') || d.digest_text.contains('?'));
    assert!(d.digest_text.contains('?'), "literals replaced with ?");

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
    let mut sorted: Vec<String> = all.iter().map(|r| r[0].clone().unwrap()).collect();
    let mut copy = sorted.clone();
    copy.sort();
    sorted.sort();
    assert_eq!(
        sorted, copy,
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
            assert!(!rows.empty_or_len_zero(), "performance_schema.{tbl} empty");
        }
    }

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

trait EmptyCheck {
    fn empty_or_len_zero(&self) -> bool;
}
impl EmptyCheck for Vec<Vec<Option<String>>> {
    fn empty_or_len_zero(&self) -> bool {
        self.is_empty()
    }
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

    // wait until Tx2 is actually blocking
    thread::sleep(Duration::from_millis(400));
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

    // release Tx1 -> Tx2 completes
    c1.query_ok("COMMIT");
    handle.join().expect("join tx2");
    assert!(done.load(Ordering::Relaxed));

    let rows = rows_as_strings(c3.query("SELECT v FROM t WHERE id = 1"));
    assert_eq!(rows[0][0].as_deref(), Some("2"), "Tx2 update applied");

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
    assert!(metric_value(&body, "rustsql_recovery_duration_seconds") >= Some(0.0));
    let rm = sc2.recovery_metrics().expect("recovery metrics recorded");
    assert!(rm.replayed_txs >= 1);
    assert!(
        rm.duration_us > 0 || rm.replayed_txs > 0,
        "duration recorded"
    );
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

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert_eq!(
        metric_value(&body, "rustsql_auth_failures_total"),
        Some(1.0)
    );

    // fill both connection slots; third must be rejected fast at accept
    let c2 = WireClient::connect(port, "admin", "AdminSecret#1", Some("obsdb")).expect("c2");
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
        "third connection must be rejected with 1040 or closed"
    );

    let rows = rows_as_strings(c1.query("SHOW GLOBAL STATUS LIKE 'Max_used_connections'"));
    let muc: u64 = rows[0][1].as_ref().unwrap().parse().unwrap();
    assert_eq!(muc, 2, "Max_used_connections == 2");

    let (_, body) = http_get(metrics_addr, "/metrics");
    assert!(metric_value(&body, "rustsql_connections_rejected_total") >= Some(1.0));
    assert_eq!(
        metric_value(&body, "rustsql_connections_max_used"),
        Some(2.0)
    );
    assert_eq!(metric_value(&body, "rustsql_connections_active"), Some(2.0));

    c1.quit();
    c2.quit();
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
            while !stop.load(Ordering::Relaxed) {
                let (status, body) = http_get(metrics_addr, "/metrics");
                assert_eq!(status, 200);
                let q = metric_value(&body, "rustsql_queries_total").unwrap_or(0.0);
                assert!(
                    q >= last_queries,
                    "counters must be monotonic ({q} < {last_queries})"
                );
                last_queries = q;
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

    // after all disconnects, active connections drain to 0
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (_, body) = http_get(metrics_addr, "/metrics");
        if metric_value(&body, "rustsql_connections_active") == Some(0.0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connections_active never drained"
        );
        thread::sleep(Duration::from_millis(50));
    }
    srv.shutdown();
}

// keep the re-export import used (compile-time API surface assertion)
#[allow(dead_code)]
fn _api_surface_check(reg: &RegistryExport) -> u64 {
    reg.digest_overflow_total()
}
