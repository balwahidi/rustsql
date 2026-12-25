//! Block O: zero-dependency loopback HTTP server exposing Prometheus `/metrics` plus
//! `/healthz` and `/readyz` probes.
//!
//! Pure `std` — no external crates. Binds exclusively to `127.0.0.1` (never `0.0.0.0`),
//! hardened against malformed HTTP, oversized request heads, slowloris (2 s read/write
//! timeouts), and unbounded thread spawning (hard 8-connection concurrency cap with
//! immediate 503 overflow responses).
//!
//! The hot `/metrics` render path NEVER acquires the catalog `L2` mutex: it reads the
//! observability registry's lock-free atomics plus `SharedCatalog`'s lock-free telemetry
//! handles (`Arc<PagerStats>`, `Arc<RecoveryMetrics>`, `Arc<AtomicBool>`, cached
//! `Arc<WalCoordinator>`).

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::catalog::SharedCatalog;
use crate::observability::ObservabilityRegistry;

/// 8 KiB max request head (request line + headers). Bodies are never read.
const MAX_HTTP_REQ_BYTES: usize = 8 * 1024;
/// Hard cap on concurrent in-flight HTTP requests; overflow gets an immediate `503`.
const MAX_METRICS_CONCURRENCY: usize = 8;
/// Slowloris defense: total wall-clock read deadline per connection.
const METRICS_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Per-connection write timeout.
const METRICS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded worker stack (1 MiB in debug, 256 KiB in release). These threads never parse SQL.
#[cfg(debug_assertions)]
const METRICS_THREAD_STACK_BYTES: usize = 1024 * 1024;
#[cfg(not(debug_assertions))]
const METRICS_THREAD_STACK_BYTES: usize = 256 * 1024;

/// RAII guard decrementing `active_http` on normal exit, spawn failure, or panic.
struct ActiveHttpGuard {
    counter: Arc<AtomicU64>,
}

impl Drop for ActiveHttpGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Handle to a running loopback metrics/health HTTP server.
#[derive(Debug)]
pub struct MetricsHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_http: Arc<AtomicU64>,
    accept_thread: Option<JoinHandle<()>>,
}

impl MetricsHttpServer {
    /// Binds `127.0.0.1:<port>` (never a wildcard interface) and spawns the accept loop.
    /// `port = 0` selects an ephemeral port (used by tests).
    pub fn bind(
        port: u16,
        catalog: SharedCatalog,
        registry: ObservabilityRegistry,
        server_shutdown: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(false)?;
        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let active_http = Arc::new(AtomicU64::new(0));
        let th_shutdown = Arc::clone(&shutdown);
        let th_active = Arc::clone(&active_http);
        let accept_thread = std::thread::Builder::new()
            .name("rustsql-metrics-accept".to_string())
            .stack_size(METRICS_THREAD_STACK_BYTES)
            .spawn(move || {
                accept_loop(
                    listener,
                    catalog,
                    registry,
                    server_shutdown,
                    th_shutdown,
                    th_active,
                );
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            active_http,
            accept_thread: Some(accept_thread),
        })
    }

    /// The bound loopback address (useful when binding port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the accept loop: sets the shutdown flag once, wakes `accept()` with a self-connect,
    /// joins the accept thread, and waits up to 250 ms for in-flight handlers to release their
    /// `SharedCatalog` handles. Idempotent.
    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            // Wake the blocking accept() so the loop observes the shutdown flag promptly.
            let _ = TcpStream::connect_timeout(
                &crate::server::wakeup_connect_addr(self.local_addr),
                Duration::from_millis(250),
            );
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let drain_deadline = Instant::now() + Duration::from_millis(250);
        while self.active_http.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for MetricsHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(
    listener: TcpListener,
    catalog: SharedCatalog,
    registry: ObservabilityRegistry,
    server_shutdown: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    active_http: Arc<AtomicU64>,
) {
    loop {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let stream = match listener.accept() {
            Ok((stream, _peer)) => stream,
            Err(_) => {
                if shutdown.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if shutdown.load(Ordering::Acquire) {
            // Shutdown self-connect probe — drop it.
            drop(stream);
            return;
        }

        // Hard concurrency cap: respond 503 immediately without spawning a thread.
        let cur = active_http.load(Ordering::Acquire);
        if cur >= MAX_METRICS_CONCURRENCY as u64 {
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_millis(100)));
            let _ = s.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            let _ = s.flush();
            continue;
        }
        active_http.fetch_add(1, Ordering::AcqRel);
        let guard = ActiveHttpGuard {
            counter: Arc::clone(&active_http),
        };

        let cat = catalog.clone();
        let reg = registry.clone();
        let srv_shutdown = Arc::clone(&server_shutdown);
        // If spawn fails, the closure (owning `guard`) drops and decrements `active_http`.
        let _ = std::thread::Builder::new()
            .name("rustsql-metrics-req".to_string())
            .stack_size(METRICS_THREAD_STACK_BYTES)
            .spawn(move || {
                let _guard = guard;
                handle_connection(stream, &cat, &reg, &srv_shutdown);
            });
    }
}

fn handle_connection(
    mut stream: TcpStream,
    catalog: &SharedCatalog,
    registry: &ObservabilityRegistry,
    server_shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_write_timeout(Some(METRICS_WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let head = match read_request_head(&mut stream) {
        HeadOutcome::Complete(head) => head,
        HeadOutcome::TooLarge => {
            write_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                "",
                b"request header fields too large\n",
            );
            return;
        }
        HeadOutcome::EofOrError => return, // drop silently
    };

    let head_str = match std::str::from_utf8(&head) {
        Ok(s) => s,
        Err(_) => {
            write_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                "",
                b"bad request\n",
            );
            return;
        }
    };
    let request_line = head_str
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r');
    let mut parts = request_line.split(' ');
    let (method, target) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None)
            if !m.is_empty() && !t.is_empty() && matches!(v, "HTTP/1.1" | "HTTP/1.0") =>
        {
            (m, t)
        }
        _ => {
            write_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                "",
                b"bad request\n",
            );
            return;
        }
    };

    if method != "GET" {
        write_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "Allow: GET\r\n",
            b"method not allowed\n",
        );
        return;
    }

    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/metrics" => {
            let shutting_down = server_shutdown.load(Ordering::Acquire);
            let body = registry.render_prometheus(catalog, shutting_down);
            write_response(
                &mut stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                "",
                body.as_bytes(),
            );
        }
        "/healthz" => {
            let body = format!(
                "{{\"status\":\"ok\",\"uptime_seconds\":{}}}\n",
                registry.uptime_secs_whole()
            );
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                "",
                body.as_bytes(),
            );
        }
        "/readyz" => {
            let shutting_down = server_shutdown.load(Ordering::Acquire);
            let halted = catalog.is_halted();
            if !shutting_down && !halted {
                let body = format!(
                    "{{\"status\":\"ready\",\"halted\":false,\"uptime_seconds\":{}}}\n",
                    registry.uptime_secs_whole()
                );
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    "",
                    body.as_bytes(),
                );
            } else {
                let body = format!(
                    "{{\"status\":\"not_ready\",\"halted\":{halted},\"shutting_down\":{shutting_down}}}\n"
                );
                write_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "application/json; charset=utf-8",
                    "",
                    body.as_bytes(),
                );
            }
        }
        _ => {
            write_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                "",
                b"not found\n",
            );
        }
    }
}

enum HeadOutcome {
    Complete(Vec<u8>),
    TooLarge,
    EofOrError,
}

/// Scans `buf[scan_from..]` for `\r\n\r\n` or `\n\n` in `O(new_bytes)`, returning the byte offset
/// immediately after the header terminator (excluding any pipelined body bytes).
fn find_header_end(buf: &[u8], scan_from: usize) -> Option<usize> {
    let mut i = scan_from;
    let len = buf.len();
    while i + 1 < len {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if i + 3 < len
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/// Reads until `\r\n\r\n` (or bare `\n\n`) or `MAX_HTTP_REQ_BYTES` under a strict total
/// wall-clock deadline (`METRICS_READ_TIMEOUT`); bodies are never read or included in the head.
fn read_request_head(stream: &mut TcpStream) -> HeadOutcome {
    let deadline = Instant::now() + METRICS_READ_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return HeadOutcome::EofOrError;
        };
        if remaining.is_zero() {
            return HeadOutcome::EofOrError;
        }
        let _ = stream.set_read_timeout(Some(remaining));

        match stream.read(&mut chunk) {
            Ok(0) => return HeadOutcome::EofOrError,
            Ok(n) => {
                let prev_len = buf.len();
                let space = MAX_HTTP_REQ_BYTES - prev_len;
                buf.extend_from_slice(&chunk[..n.min(space)]);
                if let Some(head_end) = find_header_end(&buf, prev_len.saturating_sub(3)) {
                    buf.truncate(head_end);
                    return HeadOutcome::Complete(buf);
                }
                if buf.len() >= MAX_HTTP_REQ_BYTES {
                    return HeadOutcome::TooLarge;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return HeadOutcome::EofOrError,
        }
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let mut resp = Vec::with_capacity(192 + extra_headers.len() + body.len());
    let _ = write!(
        resp,
        "HTTP/1.1 {status} {reason}\r\n{extra_headers}Content-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    resp.extend_from_slice(
        b"Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
    );
    resp.extend_from_slice(body);
    let _ = stream.write_all(&resp);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads an HTTP response tolerating Windows RST when the server closes with unread request
    /// bytes in flight (431/400/over-cap fast-close).
    fn read_response_tolerate_rst(s: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        buf
    }

    fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req).unwrap();
        String::from_utf8_lossy(&read_response_tolerate_rst(&mut s)).into_owned()
    }

    fn http_get(addr: SocketAddr, target: &str) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .unwrap();
        let buf = read_response_tolerate_rst(&mut s);
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .unwrap_or(buf.len());
        (
            status,
            text[..split.min(text.len())].to_string(),
            buf[split..].to_vec(),
        )
    }

    fn spawn_test_server() -> (MetricsHttpServer, ObservabilityRegistry) {
        let cat = SharedCatalog::new();
        let reg = ObservabilityRegistry::new_default();
        let shutdown = Arc::new(AtomicBool::new(false));
        let srv =
            MetricsHttpServer::bind(0, cat, reg.clone(), shutdown).expect("bind metrics server");
        (srv, reg)
    }

    #[test]
    fn metrics_health_ready_routes() {
        let (mut srv, _reg) = spawn_test_server();
        let addr = srv.local_addr();

        let (status, headers, body) = http_get(addr, "/metrics");
        assert_eq!(status, 200);
        assert!(headers.contains("text/plain; version=0.0.4"));
        assert!(headers.contains("X-Content-Type-Options: nosniff"));
        let body = String::from_utf8_lossy(&body).into_owned();
        assert!(body.contains("rustsql_up 1"));
        assert!(body.contains("# HELP rustsql_up"));
        assert!(body.contains("# TYPE rustsql_query_duration_seconds histogram"));
        assert!(body.contains("le=\"+Inf\""));

        let (status, _h, body) = http_get(addr, "/healthz");
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("\"status\":\"ok\""));

        let (status, _h, body) = http_get(addr, "/readyz");
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("\"status\":\"ready\""));

        let (status, _h, body) = http_get(addr, "/nope");
        assert_eq!(status, 404);
        assert_eq!(body, b"not found\n");

        srv.shutdown();
        srv.shutdown(); // idempotent
    }

    #[test]
    fn rejects_non_get_oversized_and_malformed_requests() {
        let (mut srv, _reg) = spawn_test_server();
        let addr = srv.local_addr();

        let text = send_raw(addr, b"POST /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(text.starts_with("HTTP/1.1 405"));
        assert!(text.contains("Allow: GET"));

        let big = format!(
            "GET /metrics HTTP/1.1\r\nX-Filler: {}\r\n\r\n",
            "a".repeat(16 * 1024)
        );
        assert!(send_raw(addr, big.as_bytes()).starts_with("HTTP/1.1 431"));

        assert!(send_raw(addr, b"garbage\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(send_raw(addr, b"GET /metrics HTTP/1.9\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(send_raw(addr, b"GET /metrics HTTP/1.1 extra\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(send_raw(addr, b"GET /healthz HTTP/1.0\r\n\r\n").starts_with("HTTP/1.1 200"));

        // Non-UTF-8 bytes after `\r\n\r\n` belong to the body and must NOT fail head UTF-8 validation.
        let mut with_binary_body = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        with_binary_body.extend_from_slice(&[0xff, 0xfe, 0x00]);
        assert!(send_raw(addr, &with_binary_body).starts_with("HTTP/1.1 200"));

        srv.shutdown();
    }

    #[test]
    fn concurrent_scrapes_succeed() {
        let (mut srv, _reg) = spawn_test_server();
        let addr = srv.local_addr();
        let mut handles = Vec::new();
        for _ in 0..16 {
            handles.push(std::thread::spawn(move || http_get(addr, "/metrics").0));
        }
        let mut ok = 0;
        for h in handles {
            if h.join().unwrap() == 200 {
                ok += 1;
            }
        }
        // With fast local handling all 16 should succeed (cap is 8 concurrent, never queued long).
        assert!(ok >= 8);
        srv.shutdown();
    }
}
