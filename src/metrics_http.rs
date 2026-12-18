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
use std::time::Duration;

use crate::catalog::SharedCatalog;
use crate::observability::ObservabilityRegistry;

/// 8 KiB max request head (request line + headers). Bodies are never read.
const MAX_HTTP_REQ_BYTES: usize = 8 * 1024;
/// Hard cap on concurrent in-flight HTTP requests; overflow gets an immediate `503`.
const MAX_METRICS_CONCURRENCY: usize = 8;
/// Slowloris defense: per-connection read timeout.
const METRICS_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Per-connection write timeout.
const METRICS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded worker stack (matches release worker stack sizing elsewhere).
const METRICS_THREAD_STACK_BYTES: usize = 256 * 1024;

/// Handle to a running loopback metrics/health HTTP server.
#[derive(Debug)]
pub struct MetricsHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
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
                    active_http,
                );
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// The bound loopback address (useful when binding port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the accept loop: sets the shutdown flag, wakes `accept()` with a self-connect,
    /// and joins the accept thread. Idempotent.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Wake the blocking accept() so the loop observes the shutdown flag promptly.
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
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
            let _ = s.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            let _ = s.flush();
            continue;
        }
        active_http.fetch_add(1, Ordering::AcqRel);

        let cat = catalog.clone();
        let reg = registry.clone();
        let srv_shutdown = Arc::clone(&server_shutdown);
        let active = Arc::clone(&active_http);
        let spawn = std::thread::Builder::new()
            .name("rustsql-metrics-req".to_string())
            .stack_size(METRICS_THREAD_STACK_BYTES)
            .spawn(move || {
                handle_connection(stream, &cat, &reg, &srv_shutdown);
                active.fetch_sub(1, Ordering::AcqRel);
            });
        if spawn.is_err() {
            // Thread spawn failure: the closure (and socket) is dropped; just release the slot.
            active_http.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    catalog: &SharedCatalog,
    registry: &ObservabilityRegistry,
    server_shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(METRICS_READ_TIMEOUT));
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
                b"bad request\n",
            );
            return;
        }
    };
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (method, target, version) = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v)) if v.starts_with("HTTP/1.") => (m, t, v),
        _ => {
            write_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"bad request\n",
            );
            return;
        }
    };
    let _ = version;

    if method != "GET" {
        let body = b"method not allowed\n";
        let mut resp = Vec::with_capacity(192 + body.len());
        resp.extend_from_slice(
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Type: text/plain; charset=utf-8\r\n",
        );
        let _ = write!(resp, "Content-Length: {}\r\n", body.len());
        resp.extend_from_slice(b"Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n");
        resp.extend_from_slice(body);
        let _ = stream.write_all(&resp);
        let _ = stream.flush();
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

/// Reads until `\r\n\r\n` (or bare `\n\n`) or `MAX_HTTP_REQ_BYTES`; bodies are never read.
fn read_request_head(stream: &mut TcpStream) -> HeadOutcome {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if head_complete(&buf) {
            return HeadOutcome::Complete(buf);
        }
        if buf.len() >= MAX_HTTP_REQ_BYTES {
            return HeadOutcome::TooLarge;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return HeadOutcome::EofOrError,
            Ok(n) => {
                let remaining = MAX_HTTP_REQ_BYTES - buf.len();
                buf.extend_from_slice(&chunk[..n.min(remaining)]);
                if n > remaining && !head_complete(&buf) {
                    return HeadOutcome::TooLarge;
                }
            }
            Err(_) => return HeadOutcome::EofOrError,
        }
    }
}

fn head_complete(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let mut resp = Vec::with_capacity(192 + body.len());
    let _ = write!(
        resp,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n"
    );
    let _ = write!(resp, "Content-Length: {}\r\n", body.len());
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

    fn http_get(addr: SocketAddr, target: &str) -> (u16, String, Vec<u8>) {
        use std::io::{Read, Write};
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .unwrap();
        let mut buf = Vec::new();
        {
            // Tolerate RST on Windows: the server may close with unread request bytes in
            // flight (431/400/over-cap fast-close), surfacing as ConnectionReset after the
            // response bytes already arrived.
            let mut chunk = [0u8; 8192];
            loop {
                match s.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        }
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
    fn rejects_non_get_and_oversized() {
        let (mut srv, _reg) = spawn_test_server();
        let addr = srv.local_addr();
        use std::io::{Read, Write};

        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut buf = Vec::new();
        {
            // Tolerate RST on Windows: the server may close with unread request bytes in
            // flight (431/400/over-cap fast-close), surfacing as ConnectionReset after the
            // response bytes already arrived.
            let mut chunk = [0u8; 8192];
            loop {
                match s.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        assert!(text.starts_with("HTTP/1.1 405"));
        assert!(text.contains("Allow: GET"));

        let mut s2 = TcpStream::connect(addr).unwrap();
        let big = format!(
            "GET /metrics HTTP/1.1\r\nX-Filler: {}\r\n\r\n",
            "a".repeat(16 * 1024)
        );
        s2.write_all(big.as_bytes()).unwrap();
        let mut buf2 = Vec::new();
        {
            // Tolerate RST on Windows: the server may close with unread request bytes in
            // flight (431/400/over-cap fast-close), surfacing as ConnectionReset after the
            // response bytes already arrived.
            let mut chunk = [0u8; 8192];
            loop {
                match s2.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf2.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        }
        let text2 = String::from_utf8_lossy(&buf2).into_owned();
        assert!(text2.starts_with("HTTP/1.1 431"));

        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.write_all(b"garbage\r\n\r\n").unwrap();
        let mut buf3 = Vec::new();
        {
            // Tolerate RST on Windows: the server may close with unread request bytes in
            // flight (431/400/over-cap fast-close), surfacing as ConnectionReset after the
            // response bytes already arrived.
            let mut chunk = [0u8; 8192];
            loop {
                match s3.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf3.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        }
        let text3 = String::from_utf8_lossy(&buf3).into_owned();
        assert!(text3.starts_with("HTTP/1.1 400"));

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
