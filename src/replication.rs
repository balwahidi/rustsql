//! Block R3: Async WAL-streaming read replicas (primary sender, standby receiver/applier,
//! TLS/auth framing, online promotion, and lock-free replication telemetry).
//!
//! Global lock hierarchy (`src/catalog.rs`):
//! `L_backup -> L0 (schema_lock) -> L1 (lock_mgr/WriteGate) -> L1.5 (checkpoint_gate) -> L2 (catalog) -> L2.5 (mvcc) / L3 (wal.state) -> L4 (wal.io)`.
//! - `L3` and `L4` are NEVER nested.
//! - Primary sender clones retained segments under `L4`, reads archived segments unlocked, and
//!   never holds any storage lock during network I/O.
//! - Standby receiver holds ZERO locks while receiving/verifying frames, briefly reads base
//!   pages under `L2` only when `PageDelta`s are present, writes/fsyncs re-encoded FPI-first
//!   local WAL frames under `L4` ONLY, and publishes in-memory via `L0 try_write_timeout -> L2 -> L3`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{
    ClientConfig as RustlsClientConfig, ClientConnection, RootCertStore,
    ServerConfig as RustlsServerConfig, ServerConnection, StreamOwned,
};
use rustls_pemfile::Item;
use rustls_pki_types::{CertificateDer, ServerName};

use crate::auth::AccountStore;
use crate::catalog::SharedCatalog;
use crate::error::{ErrorCategory, SqlError};
use crate::protocol::compute_caching_sha2_scramble;
use crate::runtime_config::RuntimeConfig;
use crate::storage::format::{
    PAGE_SIZE, StorageError, Superblock, format_timeline_id_hex, verify_page,
};
use crate::storage::tx::{
    MAX_REPL_CHUNK_BYTES, WalChunkRead, WalCoordinator, read_verified_archived_wal_segment,
};
use crate::storage::wal::{
    WAL_HEADER_SIZE, WalFrameKind, WalFrameScan, apply_page_delta, encode_commit_frame,
    encode_commit_timed_with_timeline_frame, encode_fpi_frame, encode_page_delta_frame,
    parse_checkpoint_payload, parse_commit_timed_payload, scan_wal_frame,
};
use crate::types::current_utc_datetime_us_precise;

/// Wire magic prefix for the Block R3 binary replication protocol.
pub const REPL_MAGIC: [u8; 8] = *b"RSQLREP1";
/// Wire protocol version for Block R3 replication.
pub const REPL_PROTO_VERSION: u16 = 1;
/// Hard cap on any single replication protocol frame payload (`1 MiB`).
pub const MAX_REPL_FRAME_BYTES: usize = 1024 * 1024;
/// Default maximum concurrent replicas connected to a primary.
pub const DEFAULT_MAX_REPLICAS: usize = 16;
/// Replication socket read/write timeout ceiling.
const REPL_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Primary idle heartbeat interval.
const REPL_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(250);
/// Standby reconnect backoff bounds.
const BACKOFF_MIN_MS: u64 = 100;
const BACKOFF_MAX_MS: u64 = 5_000;
/// Bounded worker stack size matching `server.rs`.
#[cfg(debug_assertions)]
const REPL_THREAD_STACK_BYTES: usize = 1024 * 1024;
#[cfg(not(debug_assertions))]
const REPL_THREAD_STACK_BYTES: usize = 256 * 1024;

// Frame type discriminants.
const FRAME_SERVER_HELLO: u8 = 1;
const FRAME_CLIENT_AUTH: u8 = 2;
const FRAME_AUTH_OK: u8 = 3;
const FRAME_ERROR: u8 = 4;
const FRAME_WAL_CHUNK: u8 = 5;
const FRAME_HEARTBEAT: u8 = 6;
const FRAME_ACK: u8 = 7;

/// Replication error codes carried inside `FRAME_ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReplErrorCode {
    AuthFailed = 1,
    Forbidden = 2,
    TooManyReplicas = 3,
    TimelineMismatch = 4,
    WalGap = 5,
    ProtocolError = 6,
    Halted = 7,
}

impl ReplErrorCode {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AuthFailed,
            2 => Self::Forbidden,
            3 => Self::TooManyReplicas,
            4 => Self::TimelineMismatch,
            5 => Self::WalGap,
            7 => Self::Halted,
            _ => Self::ProtocolError,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::AuthFailed => "AuthFailed",
            Self::Forbidden => "Forbidden",
            Self::TooManyReplicas => "TooManyReplicas",
            Self::TimelineMismatch => "TimelineMismatch",
            Self::WalGap => "WalGap",
            Self::ProtocolError => "ProtocolError",
            Self::Halted => "Halted",
        }
    }
}

/// Role of this server instance in Block R3 replication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaRole {
    Primary,
    Standby,
    Promoted,
}

impl ReplicaRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "PRIMARY",
            Self::Standby => "STANDBY",
            Self::Promoted => "PROMOTED",
        }
    }
}

/// Lock-free replication metrics shared with `SharedCatalog`, Prometheus `/metrics`,
/// `SHOW GLOBAL STATUS`, and `performance_schema.rustsql_storage_metrics`.
#[derive(Debug, Default)]
pub struct ReplicationMetrics {
    is_replica: AtomicBool,
    connected: AtomicBool,
    connected_replicas: AtomicUsize,
    received_lsn: AtomicU64,
    applied_lsn: AtomicU64,
    lag_lsn: AtomicU64,
    lag_us: AtomicI64,
    bytes_sent_total: AtomicU64,
    bytes_received_total: AtomicU64,
    reconnects_total: AtomicU64,
}

/// Point-in-time snapshot of [`ReplicationMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicationMetricsSnapshot {
    pub is_replica: bool,
    pub connected: bool,
    pub connected_replicas: u64,
    pub received_lsn: u64,
    pub applied_lsn: u64,
    pub lag_lsn: u64,
    pub lag_us: u64,
    pub bytes_sent_total: u64,
    pub bytes_received_total: u64,
    pub reconnects_total: u64,
}

impl ReplicationMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> ReplicationMetricsSnapshot {
        let lag_us = self.lag_us.load(Ordering::Relaxed);
        ReplicationMetricsSnapshot {
            is_replica: self.is_replica.load(Ordering::Acquire),
            connected: self.connected.load(Ordering::Acquire),
            connected_replicas: self.connected_replicas.load(Ordering::Relaxed) as u64,
            received_lsn: self.received_lsn.load(Ordering::Relaxed),
            applied_lsn: self.applied_lsn.load(Ordering::Relaxed),
            lag_lsn: self.lag_lsn.load(Ordering::Relaxed),
            lag_us: if lag_us > 0 { lag_us as u64 } else { 0 },
            bytes_sent_total: self.bytes_sent_total.load(Ordering::Relaxed),
            bytes_received_total: self.bytes_received_total.load(Ordering::Relaxed),
            reconnects_total: self.reconnects_total.load(Ordering::Relaxed),
        }
    }

    fn set_is_replica(&self, v: bool) {
        self.is_replica.store(v, Ordering::Release);
    }
    fn set_connected(&self, v: bool) {
        self.connected.store(v, Ordering::Release);
    }
    fn inc_replicas(&self) {
        self.connected_replicas.fetch_add(1, Ordering::Relaxed);
    }
    fn dec_replicas(&self) {
        self.connected_replicas.fetch_sub(1, Ordering::Relaxed);
    }
    fn set_received_lsn(&self, lsn: u64) {
        self.received_lsn.store(lsn, Ordering::Relaxed);
    }
    fn set_applied_lsn(&self, lsn: u64) {
        self.applied_lsn.store(lsn, Ordering::Relaxed);
    }
    fn set_lag_lsn(&self, lag: u64) {
        self.lag_lsn.store(lag, Ordering::Relaxed);
    }
    fn set_lag_us(&self, us: i64) {
        self.lag_us.store(us.max(0), Ordering::Relaxed);
    }
    fn add_bytes_sent(&self, n: u64) {
        self.bytes_sent_total.fetch_add(n, Ordering::Relaxed);
    }
    fn add_bytes_received(&self, n: u64) {
        self.bytes_received_total.fetch_add(n, Ordering::Relaxed);
    }
    fn inc_reconnects(&self) {
        self.reconnects_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// Snapshot row returned by `SHOW REPLICAS` on the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedReplicaInfo {
    pub replica_id: String,
    pub peer_addr: String,
    pub username: String,
    pub wal_generation: u64,
    pub received_lsn: u64,
    pub applied_lsn: u64,
    pub lag_lsn: u64,
    pub tls: bool,
}

/// Snapshot row returned by `SHOW REPLICA STATUS` on a standby or promoted server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaStatusSnapshot {
    pub role: ReplicaRole,
    pub running: bool,
    pub connected: bool,
    pub primary_addr: String,
    pub timeline_id: String,
    pub wal_generation: u64,
    pub received_lsn: u64,
    pub applied_lsn: u64,
    pub lag_lsn: u64,
    pub lag_us: u64,
    pub reconnects: u64,
    pub tls: bool,
    pub last_error: Option<String>,
}

/// Report returned by `PROMOTE REPLICA` SQL and offline `rustsql replica-promote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoteReport {
    pub old_timeline_id: String,
    pub new_timeline_id: String,
    pub promoted_lsn: u64,
    pub new_wal_generation: u64,
}

/// Configuration for connecting a standby replica to a primary's replication listener.
#[derive(Clone)]
pub struct ReplicaConfig {
    pub primary_addr: String,
    pub username: String,
    password: String,
    pub tls_ca_path: Option<PathBuf>,
    pub replica_id: String,
}

impl fmt::Debug for ReplicaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplicaConfig")
            .field("primary_addr", &self.primary_addr)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("tls_ca_path", &self.tls_ca_path)
            .field("replica_id", &self.replica_id)
            .finish()
    }
}

impl ReplicaConfig {
    pub fn new(
        primary_addr: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        let mut rnd = [0u8; 4];
        let _ = getrandom::getrandom(&mut rnd);
        let id = format!("replica-{:08x}", u32::from_le_bytes(rnd));
        Self {
            primary_addr: primary_addr.into(),
            username: username.into(),
            password: password.into(),
            tls_ca_path: None,
            replica_id: id,
        }
    }

    pub fn with_tls_ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls_ca_path = Some(path.into());
        self
    }

    pub fn with_replica_id(mut self, id: impl Into<String>) -> Self {
        self.replica_id = id.into();
        self
    }
}

/// Loads a `rustls::ClientConfig` trusting only the PEM CA certificates inside `ca_path`.
pub fn load_tls_client_config_from_ca_pem(ca_path: &Path) -> io::Result<Arc<RustlsClientConfig>> {
    let pem = fs::read(ca_path)?;
    let mut reader = Cursor::new(pem);
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    while let Some(item) = rustls_pemfile::read_one(&mut reader)? {
        if let Item::X509Certificate(der) = item {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            count += 1;
        }
    }
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no X.509 CA certificates found in '{}'", ca_path.display()),
        ));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

// ============================================================================
// Framed Transport (Plain TCP or rustls TLS)
// ============================================================================

enum ReplStream {
    Plain(TcpStream),
    ServerTls(Box<StreamOwned<ServerConnection, TcpStream>>),
    ClientTls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl ReplStream {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::ServerTls(s) => &s.sock,
            Self::ClientTls(s) => &s.sock,
        }
    }

    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.tcp_ref().set_read_timeout(t)
    }

    fn is_tls(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }

    fn shutdown(&mut self) {
        let _ = self.tcp_ref().shutdown(std::net::Shutdown::Both);
    }
}

impl Read for ReplStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::ServerTls(s) => s.read(buf),
            Self::ClientTls(s) => s.read(buf),
        }
    }
}

impl Write for ReplStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::ServerTls(s) => s.write(buf),
            Self::ClientTls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::ServerTls(s) => s.flush(),
            Self::ClientTls(s) => s.flush(),
        }
    }
}

fn write_frame(stream: &mut ReplStream, kind: u8, payload: &[u8]) -> io::Result<u64> {
    if payload.len() > MAX_REPL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("replication frame exceeds {MAX_REPL_FRAME_BYTES} bytes"),
        ));
    }
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok((5 + payload.len()) as u64)
}

fn read_frame(stream: &mut ReplStream) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr)?;
    let kind = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_REPL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming replication frame length {len} exceeds limit {MAX_REPL_FRAME_BYTES}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((kind, payload))
}

fn try_read_frame(stream: &mut ReplStream, timeout: Duration) -> io::Result<Option<(u8, Vec<u8>)>> {
    stream.set_read_timeout(Some(timeout))?;
    let mut first = [0u8; 1];
    let res = stream.read(&mut first);
    stream.set_read_timeout(Some(REPL_IO_TIMEOUT))?;
    match res {
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "replication peer closed connection",
        )),
        Ok(_) => {
            let mut rest = [0u8; 4];
            stream.read_exact(&mut rest)?;
            let kind = first[0];
            let len = u32::from_le_bytes(rest) as usize;
            if len > MAX_REPL_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "incoming replication frame length {len} exceeds limit {MAX_REPL_FRAME_BYTES}"
                    ),
                ));
            }
            let mut payload = vec![0u8; len];
            if len > 0 {
                stream.read_exact(&mut payload)?;
            }
            Ok(Some((kind, payload)))
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "replication string too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn take_u8(buf: &[u8], pos: &mut usize) -> io::Result<u8> {
    let b = *buf
        .get(*pos)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u8"))?;
    *pos += 1;
    Ok(b)
}

fn take_u16(buf: &[u8], pos: &mut usize) -> io::Result<u16> {
    let slice = buf
        .get(*pos..*pos + 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u16"))?;
    *pos += 2;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn take_u64(buf: &[u8], pos: &mut usize) -> io::Result<u64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "offset overflow"))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u64"))?;
    *pos = end;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

fn take_i64(buf: &[u8], pos: &mut usize) -> io::Result<i64> {
    Ok(i64::from_le_bytes(take_u64(buf, pos)?.to_le_bytes()))
}

fn take_fixed<const N: usize>(buf: &[u8], pos: &mut usize) -> io::Result<[u8; N]> {
    let end = pos
        .checked_add(N)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "offset overflow"))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated fixed bytes"))?;
    *pos = end;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn take_str(buf: &[u8], pos: &mut usize) -> io::Result<String> {
    let len = take_u16(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "string length overflow"))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated string"))?;
    *pos = end;
    String::from_utf8(slice.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 replication string"))
}

fn send_error(stream: &mut ReplStream, code: ReplErrorCode, msg: &str) {
    let mut payload = Vec::with_capacity(3 + msg.len().min(512));
    payload.push(code as u8);
    let truncated = if msg.len() > 512 { &msg[..512] } else { msg };
    if put_str(&mut payload, truncated).is_ok() {
        let _ = write_frame(stream, FRAME_ERROR, &payload);
    }
}

fn send_ack(
    stream: &mut ReplStream,
    wal_gen: u64,
    received_lsn: u64,
    applied_lsn: u64,
    metrics: &ReplicationMetrics,
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&wal_gen.to_le_bytes());
    payload.extend_from_slice(&received_lsn.to_le_bytes());
    payload.extend_from_slice(&applied_lsn.to_le_bytes());
    let n = write_frame(stream, FRAME_ACK, &payload)?;
    metrics.add_bytes_sent(n);
    Ok(())
}

// ============================================================================
// Primary Replication Listener (`ReplicationServer`)
// ============================================================================

struct ReplicaPeerEntry {
    info: ConnectedReplicaInfo,
}

struct ActiveReplicaGuard {
    id: u64,
    active_count: Arc<AtomicUsize>,
    peers: Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>>,
    metrics: Arc<ReplicationMetrics>,
}

impl Drop for ActiveReplicaGuard {
    fn drop(&mut self) {
        self.active_count.fetch_sub(1, Ordering::AcqRel);
        let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        if peers.remove(&self.id).is_some() {
            self.metrics.dec_replicas();
        }
    }
}

fn try_acquire_replica_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

/// Primary-side loopback TCP/TLS listener streaming synced WAL frames to authenticated replicas.
pub struct ReplicationServer {
    local_addr: SocketAddr,
    tls_enabled: bool,
    shutdown: Arc<AtomicBool>,
    peers: Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for ReplicationServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplicationServer")
            .field("local_addr", &self.local_addr)
            .field("tls_enabled", &self.tls_enabled)
            .finish()
    }
}

impl ReplicationServer {
    pub fn bind(
        port: u16,
        max_replicas: usize,
        catalog: SharedCatalog,
        accounts: AccountStore,
        tls_config: Option<Arc<RustlsServerConfig>>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        if max_replicas == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_replicas must be at least 1",
            ));
        }
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
        let local_addr = listener.local_addr()?;
        let tls_enabled = tls_config.is_some();
        let peers: Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let active_slots = Arc::new(AtomicUsize::new(0));
        let next_peer_id = Arc::new(AtomicU64::new(1));

        let th_shutdown = Arc::clone(&shutdown);
        let th_peers = Arc::clone(&peers);
        let th_active = Arc::clone(&active_slots);
        let accept_thread = thread::Builder::new()
            .name("rustsql-repl-accept".to_owned())
            .stack_size(REPL_THREAD_STACK_BYTES)
            .spawn(move || {
                loop {
                    let (tcp, peer_addr) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(_) => {
                            if th_shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                    };
                    if th_shutdown.load(Ordering::Acquire) {
                        drop(tcp);
                        break;
                    }
                    let _ = tcp.set_nodelay(true);
                    let _ = tcp.set_read_timeout(Some(REPL_IO_TIMEOUT));
                    let _ = tcp.set_write_timeout(Some(REPL_IO_TIMEOUT));

                    if !try_acquire_replica_slot(&th_active, max_replicas) {
                        let mut s = ReplStream::Plain(tcp);
                        send_error(
                            &mut s,
                            ReplErrorCode::TooManyReplicas,
                            "maximum connected replicas limit reached",
                        );
                        s.shutdown();
                        continue;
                    }

                    let peer_id = next_peer_id.fetch_add(1, Ordering::Relaxed);
                    let c_catalog = catalog.clone();
                    let c_accounts = accounts.clone();
                    let c_tls = tls_config.clone();
                    let c_shutdown = Arc::clone(&th_shutdown);
                    let c_peers = Arc::clone(&th_peers);
                    let c_active = Arc::clone(&th_active);

                    let _ = thread::Builder::new()
                        .name(format!("rustsql-repl-tx-{peer_id}"))
                        .stack_size(REPL_THREAD_STACK_BYTES)
                        .spawn(move || {
                            let _slot_guard = ActiveReplicaGuard {
                                id: peer_id,
                                active_count: c_active,
                                peers: Arc::clone(&c_peers),
                                metrics: c_catalog.replication_metrics(),
                            };
                            serve_primary_replica(
                                tcp, peer_id, peer_addr, c_catalog, c_accounts, c_tls, c_shutdown,
                                c_peers,
                            );
                        });
                }
            })?;

        Ok(Self {
            local_addr,
            tls_enabled,
            shutdown,
            peers,
            accept_thread: Mutex::new(Some(accept_thread)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    pub fn connected_replicas(&self) -> Vec<ConnectedReplicaInfo> {
        let guard = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ConnectedReplicaInfo> = guard.values().map(|p| p.info.clone()).collect();
        out.sort_by(|a, b| a.replica_id.cmp(&b.replica_id));
        out
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250));
        if let Some(h) = self
            .accept_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = h.join();
        }
    }
}

impl Drop for ReplicationServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_primary_replica(
    tcp: TcpStream,
    peer_id: u64,
    peer_addr: SocketAddr,
    catalog: SharedCatalog,
    accounts: AccountStore,
    tls_config: Option<Arc<RustlsServerConfig>>,
    shutdown: Arc<AtomicBool>,
    peers: Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>>,
) {
    let mut stream = match tls_config {
        Some(cfg) => match ServerConnection::new(cfg) {
            Ok(conn) => ReplStream::ServerTls(Box::new(StreamOwned::new(conn, tcp))),
            Err(_) => return,
        },
        None => ReplStream::Plain(tcp),
    };
    let is_tls = stream.is_tls();
    let metrics = catalog.replication_metrics();

    let Some(wal) = catalog.wal_coordinator().cloned() else {
        send_error(
            &mut stream,
            ReplErrorCode::Halted,
            "replication requires a persistent WAL coordinator",
        );
        stream.shutdown();
        return;
    };

    let (primary_gen, primary_lsn, primary_tid, halted) = wal.wal_generation_and_synced_lsn();
    if halted {
        send_error(&mut stream, ReplErrorCode::Halted, "primary WAL is halted");
        stream.shutdown();
        return;
    }

    let mut nonce = [0u8; 20];
    if getrandom::getrandom(&mut nonce).is_err() {
        send_error(
            &mut stream,
            ReplErrorCode::ProtocolError,
            "failed to generate CSPRNG auth nonce",
        );
        stream.shutdown();
        return;
    }

    // Send ServerHello.
    let mut hello = Vec::with_capacity(64);
    hello.extend_from_slice(&REPL_MAGIC);
    hello.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
    hello.extend_from_slice(&nonce);
    hello.extend_from_slice(&primary_tid);
    hello.extend_from_slice(&primary_gen.to_le_bytes());
    hello.extend_from_slice(&primary_lsn.to_le_bytes());
    match write_frame(&mut stream, FRAME_SERVER_HELLO, &hello) {
        Ok(n) => metrics.add_bytes_sent(n),
        Err(_) => {
            stream.shutdown();
            return;
        }
    }

    // Read ClientAuth.
    let (kind, payload) = match read_frame(&mut stream) {
        Ok(pair) => {
            metrics.add_bytes_received((5 + pair.1.len()) as u64);
            pair
        }
        Err(_) => {
            stream.shutdown();
            return;
        }
    };
    if kind != FRAME_CLIENT_AUTH {
        send_error(
            &mut stream,
            ReplErrorCode::ProtocolError,
            "expected ClientAuth frame",
        );
        stream.shutdown();
        return;
    }

    let auth_parsed = (|| -> io::Result<ClientAuthPayload> {
        let mut pos = 0usize;
        let magic = take_fixed::<8>(&payload, &mut pos)?;
        if magic != REPL_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid replication magic",
            ));
        }
        let ver = take_u16(&payload, &mut pos)?;
        if ver != REPL_PROTO_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported replication protocol version {ver}"),
            ));
        }
        let username = take_str(&payload, &mut pos)?;
        let scramble = take_fixed::<32>(&payload, &mut pos)?;
        let replica_id = take_str(&payload, &mut pos)?;
        let expected_tid = take_fixed::<16>(&payload, &mut pos)?;
        let start_gen = take_u64(&payload, &mut pos)?;
        let start_lsn = take_u64(&payload, &mut pos)?;
        Ok(ClientAuthPayload {
            username,
            scramble,
            replica_id,
            expected_tid,
            start_gen,
            start_lsn,
        })
    })();
    let ClientAuthPayload {
        username,
        scramble,
        replica_id,
        expected_tid,
        start_gen,
        start_lsn,
    } = match auth_parsed {
        Ok(v) => v,
        Err(e) => {
            send_error(&mut stream, ReplErrorCode::ProtocolError, &e.to_string());
            stream.shutdown();
            return;
        }
    };

    let Some(authed) = accounts.authenticate(&username, &nonce, &scramble) else {
        send_error(
            &mut stream,
            ReplErrorCode::AuthFailed,
            "authentication failed for replication user",
        );
        stream.shutdown();
        return;
    };
    if !accounts.has_super(&authed.username, &authed.host) {
        send_error(
            &mut stream,
            ReplErrorCode::Forbidden,
            "replication user requires global SUPER privilege",
        );
        stream.shutdown();
        return;
    }
    if expected_tid != primary_tid {
        send_error(
            &mut stream,
            ReplErrorCode::TimelineMismatch,
            &format!(
                "timeline mismatch: replica expected '{}', primary has '{}'",
                format_timeline_id_hex(expected_tid).unwrap_or_else(|| "none".to_owned()),
                format_timeline_id_hex(primary_tid).unwrap_or_else(|| "none".to_owned()),
            ),
        );
        stream.shutdown();
        return;
    }
    if start_gen == 0 {
        send_error(
            &mut stream,
            ReplErrorCode::ProtocolError,
            "start_wal_gen must be >= 1",
        );
        stream.shutdown();
        return;
    }

    // Locate starting `(cur_gen, cur_offset)` with strict LSN seek (`lsn > start_lsn`).
    let mut cached_archived: Option<Arc<crate::storage::tx::RetainedWalSegment>> = None;
    let seek_res = seek_start_wal_position(&wal, start_gen, start_lsn, &mut cached_archived);
    let (mut cur_gen, mut cur_offset, cp_bridge_lsn) = match seek_res {
        Ok(pos) => pos,
        Err(ReplSeekError::Gap(msg)) => {
            send_error(&mut stream, ReplErrorCode::WalGap, &msg);
            stream.shutdown();
            return;
        }
        Err(ReplSeekError::Halted(msg)) => {
            send_error(&mut stream, ReplErrorCode::Halted, &msg);
            stream.shutdown();
            return;
        }
        Err(ReplSeekError::Other(msg)) => {
            send_error(&mut stream, ReplErrorCode::ProtocolError, &msg);
            stream.shutdown();
            return;
        }
    };

    // Send AuthOk with optional single-frame checkpoint bridge LSN (`first_frame_lsn == start_lsn + 2`
    // only when starting at the head of a fresh recycled generation > 1).
    let mut ok_payload = Vec::with_capacity(24);
    ok_payload.extend_from_slice(&cur_gen.to_le_bytes());
    ok_payload.extend_from_slice(&primary_lsn.to_le_bytes());
    ok_payload.extend_from_slice(&cp_bridge_lsn.unwrap_or(0).to_le_bytes());
    match write_frame(&mut stream, FRAME_AUTH_OK, &ok_payload) {
        Ok(n) => metrics.add_bytes_sent(n),
        Err(_) => {
            stream.shutdown();
            return;
        }
    }

    // Register replica in `peers` (pure leaf lock).
    {
        let mut guard = peers.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            peer_id,
            ReplicaPeerEntry {
                info: ConnectedReplicaInfo {
                    replica_id,
                    peer_addr: peer_addr.to_string(),
                    username: authed.username,
                    wal_generation: cur_gen,
                    received_lsn: start_lsn,
                    applied_lsn: start_lsn,
                    lag_lsn: primary_lsn.saturating_sub(start_lsn),
                    tls: is_tls,
                },
            },
        );
        metrics.inc_replicas();
    }

    let mut last_heartbeat = Instant::now();
    let mut chunks_since_ack_poll = 0u32;

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if wal.is_halted() {
            send_error(&mut stream, ReplErrorCode::Halted, "primary WAL halted");
            break;
        }

        // Poll any pending Ack frames periodically without stalling WAL streaming.
        if chunks_since_ack_poll >= 8 {
            chunks_since_ack_poll = 0;
            if !poll_primary_acks(
                &mut stream,
                peer_id,
                &wal,
                &peers,
                &metrics,
                Duration::from_millis(5),
            ) {
                break;
            }
        }

        // Read next synced chunk (from cached archive if already loaded, else WalCoordinator).
        let read_res = if let Some(ref seg) = cached_archived
            && seg.wal_generation == cur_gen
        {
            let seg_len = seg.bytes.len() as u64;
            if cur_offset >= seg_len {
                Ok(WalChunkRead::SegmentComplete {
                    wal_generation: cur_gen,
                    next_gen: cur_gen.saturating_add(1),
                })
            } else {
                let start = cur_offset as usize;
                let end = start
                    .saturating_add(MAX_REPL_CHUNK_BYTES)
                    .min(seg.bytes.len());
                Ok(WalChunkRead::Data {
                    wal_generation: cur_gen,
                    offset: cur_offset,
                    bytes: seg.bytes[start..end].to_vec(),
                    is_active: false,
                    segment_len: seg_len,
                })
            }
        } else {
            cached_archived = None;
            let seq_before = wal.repl_notify_seq();
            match wal.read_synced_wal_chunk(cur_gen, cur_offset, MAX_REPL_CHUNK_BYTES) {
                Ok(WalChunkRead::AtEnd { .. }) => {
                    // Wait for WAL advance or send heartbeat + poll ack.
                    if last_heartbeat.elapsed() >= REPL_HEARTBEAT_INTERVAL {
                        let (p_gen, p_lsn, _, _) = wal.wal_generation_and_synced_lsn();
                        if !send_heartbeat(&mut stream, p_gen, p_lsn, &metrics) {
                            break;
                        }
                        last_heartbeat = Instant::now();
                        if !poll_primary_acks(
                            &mut stream,
                            peer_id,
                            &wal,
                            &peers,
                            &metrics,
                            Duration::from_millis(10),
                        ) {
                            break;
                        }
                    } else {
                        wal.wait_for_wal_advance(seq_before, Duration::from_millis(50));
                        if !poll_primary_acks(
                            &mut stream,
                            peer_id,
                            &wal,
                            &peers,
                            &metrics,
                            Duration::from_millis(5),
                        ) {
                            break;
                        }
                    }
                    continue;
                }
                Ok(other) => Ok(other),
                Err(e) => Err(e),
            }
        };

        match read_res {
            Ok(WalChunkRead::Data {
                wal_generation,
                offset,
                bytes,
                is_active,
                segment_len,
            }) => {
                let next_offset = offset + bytes.len() as u64;
                let is_segment_end = !is_active && next_offset >= segment_len;
                let mut frame = Vec::with_capacity(17 + bytes.len());
                frame.extend_from_slice(&wal_generation.to_le_bytes());
                frame.extend_from_slice(&offset.to_le_bytes());
                frame.push(u8::from(is_segment_end));
                frame.extend_from_slice(&bytes);
                match write_frame(&mut stream, FRAME_WAL_CHUNK, &frame) {
                    Ok(n) => metrics.add_bytes_sent(n),
                    Err(_) => break,
                }
                cur_offset = next_offset;
                if is_segment_end {
                    cur_gen = wal_generation.saturating_add(1);
                    cur_offset = WAL_HEADER_SIZE as u64;
                    cached_archived = None;
                }
                chunks_since_ack_poll += 1;
                last_heartbeat = Instant::now();
            }
            Ok(WalChunkRead::SegmentComplete { next_gen, .. }) => {
                cur_gen = next_gen;
                cur_offset = WAL_HEADER_SIZE as u64;
                cached_archived = None;
            }
            Ok(WalChunkRead::AtEnd { .. }) => {}
            Ok(WalChunkRead::Gap {
                requested_gen,
                earliest_available_gen,
            }) => {
                send_error(
                    &mut stream,
                    ReplErrorCode::WalGap,
                    &format!(
                        "WAL generation {requested_gen} is no longer available (earliest={earliest_available_gen}); reseed replica required"
                    ),
                );
                break;
            }
            Err(StorageError::WalHalted(msg)) => {
                send_error(&mut stream, ReplErrorCode::Halted, &msg);
                break;
            }
            Err(err) => {
                send_error(&mut stream, ReplErrorCode::ProtocolError, &err.to_string());
                break;
            }
        }
    }
    stream.shutdown();
}

enum ReplSeekError {
    Gap(String),
    Halted(String),
    Other(String),
}

/// Scans forward from offset `WAL_HEADER_SIZE` inside `start_gen` (advancing into subsequent
/// generations when every frame in `start_gen` has `lsn <= start_lsn`) to locate the exact byte
/// offset of the first frame with `lsn > start_lsn`.
///
/// Returns `(target_gen, target_offset, cp_bridge_lsn)`.
fn seek_start_wal_position(
    wal: &WalCoordinator,
    start_gen: u64,
    start_lsn: u64,
    cached_archived: &mut Option<Arc<crate::storage::tx::RetainedWalSegment>>,
) -> Result<(u64, u64, Option<u64>), ReplSeekError> {
    let mut cur_gen = start_gen;
    loop {
        let mut buf = Vec::new();
        let mut offset = 0u64;
        let is_active;

        // First probe active/retained via `read_synced_wal_chunk`; for archived segments load once
        // into `cached_archived` to avoid repeated disk reads.
        match wal.read_synced_wal_chunk(cur_gen, WAL_HEADER_SIZE as u64, MAX_REPL_CHUNK_BYTES) {
            Ok(WalChunkRead::AtEnd { active_wal_gen, .. }) => {
                // Active WAL is empty at `cur_gen` — start streaming right at offset 32.
                return Ok((active_wal_gen, WAL_HEADER_SIZE as u64, None));
            }
            Ok(WalChunkRead::SegmentComplete { next_gen, .. }) => {
                cur_gen = next_gen;
                continue;
            }
            Ok(WalChunkRead::Gap {
                requested_gen,
                earliest_available_gen,
            }) => {
                return Err(ReplSeekError::Gap(format!(
                    "WAL generation {requested_gen} evicted/missing (earliest={earliest_available_gen}); reseed required"
                )));
            }
            Ok(WalChunkRead::Data {
                bytes,
                is_active: active,
                segment_len,
                ..
            }) => {
                is_active = active;
                buf.extend_from_slice(&bytes);
                let mut next = WAL_HEADER_SIZE as u64 + bytes.len() as u64;
                if !active && next < segment_len {
                    // Load full segment for clean scanning across frame boundaries.
                    if let Some(arch_dir) = wal.wal_archive_dir()
                        && let Ok(Some(seg)) = read_verified_archived_wal_segment(arch_dir, cur_gen)
                    {
                        let found =
                            scan_buf_for_lsn(&seg.bytes[WAL_HEADER_SIZE..], cur_gen, start_lsn);
                        match found {
                            Ok(Some((rel_off, first_lsn))) => {
                                let abs_off = WAL_HEADER_SIZE as u64 + rel_off as u64;
                                *cached_archived = Some(seg);
                                let bridge = if rel_off == 0
                                    && cur_gen > 1
                                    && first_lsn == start_lsn.saturating_add(2)
                                {
                                    Some(start_lsn + 1)
                                } else {
                                    None
                                };
                                return Ok((cur_gen, abs_off, bridge));
                            }
                            Ok(None) => {
                                cur_gen = cur_gen.saturating_add(1);
                                continue;
                            }
                            Err(e) => return Err(ReplSeekError::Other(e)),
                        }
                    }
                    // Otherwise pull remaining chunks of retained segment.
                    while next < segment_len {
                        match wal.read_synced_wal_chunk(cur_gen, next, MAX_REPL_CHUNK_BYTES) {
                            Ok(WalChunkRead::Data { bytes: more, .. }) => {
                                next += more.len() as u64;
                                buf.extend_from_slice(&more);
                            }
                            Ok(WalChunkRead::SegmentComplete { .. })
                            | Ok(WalChunkRead::AtEnd { .. }) => break,
                            Ok(WalChunkRead::Gap {
                                requested_gen,
                                earliest_available_gen,
                            }) => {
                                return Err(ReplSeekError::Gap(format!(
                                    "WAL generation {requested_gen} disappeared (earliest={earliest_available_gen})"
                                )));
                            }
                            Err(StorageError::WalHalted(m)) => {
                                return Err(ReplSeekError::Halted(m));
                            }
                            Err(e) => return Err(ReplSeekError::Other(e.to_string())),
                        }
                    }
                } else if active && next < segment_len {
                    // For active WAL, read forward incrementally while scanning frames.
                    offset = WAL_HEADER_SIZE as u64;
                    loop {
                        match scan_buf_for_lsn(&buf, cur_gen, start_lsn) {
                            Ok(Some((rel_off, first_lsn))) => {
                                let abs_off = offset + rel_off as u64;
                                let bridge = if abs_off == WAL_HEADER_SIZE as u64
                                    && cur_gen > 1
                                    && first_lsn == start_lsn.saturating_add(2)
                                {
                                    Some(start_lsn + 1)
                                } else {
                                    None
                                };
                                return Ok((cur_gen, abs_off, bridge));
                            }
                            Ok(None) => {
                                if next >= segment_len {
                                    return Ok((cur_gen, next, None));
                                }
                                // Need next chunk; keep any truncated trailing bytes.
                                let consumed = consumed_complete_frame_bytes(&buf, cur_gen);
                                buf.drain(..consumed);
                                offset += consumed as u64;
                                match wal.read_synced_wal_chunk(cur_gen, next, MAX_REPL_CHUNK_BYTES)
                                {
                                    Ok(WalChunkRead::Data { bytes: more, .. }) => {
                                        next += more.len() as u64;
                                        buf.extend_from_slice(&more);
                                    }
                                    Ok(WalChunkRead::AtEnd { synced_wal_len, .. }) => {
                                        return Ok((cur_gen, synced_wal_len, None));
                                    }
                                    Ok(WalChunkRead::SegmentComplete { next_gen, .. }) => {
                                        cur_gen = next_gen;
                                        break;
                                    }
                                    Ok(WalChunkRead::Gap {
                                        requested_gen,
                                        earliest_available_gen,
                                    }) => {
                                        return Err(ReplSeekError::Gap(format!(
                                            "WAL generation {requested_gen} gap (earliest={earliest_available_gen})"
                                        )));
                                    }
                                    Err(StorageError::WalHalted(m)) => {
                                        return Err(ReplSeekError::Halted(m));
                                    }
                                    Err(e) => return Err(ReplSeekError::Other(e.to_string())),
                                }
                            }
                            Err(e) => return Err(ReplSeekError::Other(e)),
                        }
                    }
                    continue;
                }
            }
            Err(StorageError::WalHalted(m)) => return Err(ReplSeekError::Halted(m)),
            Err(e) => return Err(ReplSeekError::Other(e.to_string())),
        }

        let _ = offset;
        match scan_buf_for_lsn(&buf, cur_gen, start_lsn) {
            Ok(Some((rel_off, first_lsn))) => {
                let abs_off = WAL_HEADER_SIZE as u64 + rel_off as u64;
                let bridge =
                    if rel_off == 0 && cur_gen > 1 && first_lsn == start_lsn.saturating_add(2) {
                        Some(start_lsn + 1)
                    } else {
                        None
                    };
                return Ok((cur_gen, abs_off, bridge));
            }
            Ok(None) => {
                if is_active {
                    return Ok((cur_gen, WAL_HEADER_SIZE as u64 + buf.len() as u64, None));
                }
                cur_gen = cur_gen.saturating_add(1);
            }
            Err(e) => return Err(ReplSeekError::Other(e)),
        }
    }
}

fn scan_buf_for_lsn(
    frames_buf: &[u8],
    wal_gen: u64,
    start_lsn: u64,
) -> Result<Option<(usize, u64)>, String> {
    let mut pos = 0usize;
    while pos < frames_buf.len() {
        match scan_wal_frame(frames_buf, pos, wal_gen) {
            WalFrameScan::Valid(f) => {
                if f.lsn > start_lsn {
                    return Ok(Some((pos, f.lsn)));
                }
                pos += f.total_len;
            }
            WalFrameScan::EndOfWal | WalFrameScan::Truncated => return Ok(None),
            WalFrameScan::Corrupt(msg) => return Err(msg),
        }
    }
    Ok(None)
}

fn consumed_complete_frame_bytes(frames_buf: &[u8], wal_gen: u64) -> usize {
    let mut pos = 0usize;
    while pos < frames_buf.len() {
        match scan_wal_frame(frames_buf, pos, wal_gen) {
            WalFrameScan::Valid(f) => pos += f.total_len,
            _ => break,
        }
    }
    pos
}

fn send_heartbeat(
    stream: &mut ReplStream,
    primary_gen: u64,
    primary_lsn: u64,
    metrics: &ReplicationMetrics,
) -> bool {
    let ts_us = current_utc_datetime_us_precise();
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&primary_gen.to_le_bytes());
    payload.extend_from_slice(&primary_lsn.to_le_bytes());
    payload.extend_from_slice(&ts_us.to_le_bytes());
    match write_frame(stream, FRAME_HEARTBEAT, &payload) {
        Ok(n) => {
            metrics.add_bytes_sent(n);
            true
        }
        Err(_) => false,
    }
}

fn poll_primary_acks(
    stream: &mut ReplStream,
    peer_id: u64,
    wal: &WalCoordinator,
    peers: &Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>>,
    metrics: &ReplicationMetrics,
    timeout: Duration,
) -> bool {
    for _ in 0..16 {
        match try_read_frame(stream, timeout) {
            Ok(None) => return true,
            Ok(Some((FRAME_ACK, payload))) => {
                metrics.add_bytes_received((5 + payload.len()) as u64);
                let mut pos = 0usize;
                if let (Ok(wgen), Ok(recv_lsn), Ok(app_lsn)) = (
                    take_u64(&payload, &mut pos),
                    take_u64(&payload, &mut pos),
                    take_u64(&payload, &mut pos),
                ) {
                    let (_, primary_lsn, _, _) = wal.wal_generation_and_synced_lsn();
                    let mut guard = peers.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = guard.get_mut(&peer_id) {
                        entry.info.wal_generation = wgen;
                        entry.info.received_lsn = recv_lsn;
                        entry.info.applied_lsn = app_lsn;
                        entry.info.lag_lsn = primary_lsn.saturating_sub(app_lsn);
                    }
                }
                continue;
            }
            Ok(Some(_)) => return true,
            Err(_) => return false,
        }
    }
    true
}

// ============================================================================
// Standby Receiver / Applier (`ReplicaController`)
// ============================================================================

struct ReplicaSharedState {
    role: ReplicaRole,
    running: bool,
    last_error: Option<String>,
    primary_addr: String,
    tls: bool,
    timeline_id: [u8; 16],
    wal_generation: u64,
}

/// Manages a standby server's background WAL receiver/applier thread, `START REPLICA`,
/// `STOP REPLICA`, `PROMOTE REPLICA`, and `SHOW REPLICA STATUS`.
pub struct ReplicaController {
    config: Option<ReplicaConfig>,
    catalog: SharedCatalog,
    runtime_config: RuntimeConfig,
    metrics: Arc<ReplicationMetrics>,
    state: Mutex<ReplicaSharedState>,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<(Mutex<u64>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for ReplicaController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ReplicaController")
            .field("role", &st.role)
            .field("running", &st.running)
            .field("primary_addr", &st.primary_addr)
            .finish()
    }
}

impl ReplicaController {
    /// Creates a controller in `Primary` mode (no standby receiver configured).
    pub fn primary(catalog: SharedCatalog, runtime_config: RuntimeConfig) -> Arc<Self> {
        let tid = catalog
            .wal_coordinator()
            .map(|w| w.wal_generation_and_synced_lsn().2)
            .unwrap_or([0u8; 16]);
        let wal_gen = catalog
            .wal_coordinator()
            .map(|w| w.wal_generation_and_synced_lsn().0)
            .unwrap_or(0);
        let metrics = catalog.replication_metrics();
        metrics.set_is_replica(false);
        metrics.set_connected(false);
        Arc::new(Self {
            config: None,
            catalog,
            runtime_config,
            metrics,
            state: Mutex::new(ReplicaSharedState {
                role: ReplicaRole::Primary,
                running: false,
                last_error: None,
                primary_addr: String::new(),
                tls: false,
                timeline_id: tid,
                wal_generation: wal_gen,
            }),
            stop_flag: Arc::new(AtomicBool::new(true)),
            wake: Arc::new((Mutex::new(0), Condvar::new())),
            worker: Mutex::new(None),
        })
    }

    /// Creates a controller in `Standby` mode (call [`Self::start`] to spawn the receiver thread).
    pub fn standby(
        config: ReplicaConfig,
        catalog: SharedCatalog,
        runtime_config: RuntimeConfig,
    ) -> Arc<Self> {
        let (wal_gen, synced_lsn, tid, _) = catalog
            .wal_coordinator()
            .map(|w| w.wal_generation_and_synced_lsn())
            .unwrap_or((1, 0, [0u8; 16], false));
        let metrics = catalog.replication_metrics();
        metrics.set_is_replica(true);
        metrics.set_connected(false);
        metrics.set_received_lsn(synced_lsn);
        metrics.set_applied_lsn(synced_lsn);
        Arc::new(Self {
            state: Mutex::new(ReplicaSharedState {
                role: ReplicaRole::Standby,
                running: false,
                last_error: None,
                primary_addr: config.primary_addr.clone(),
                tls: config.tls_ca_path.is_some(),
                timeline_id: tid,
                wal_generation: wal_gen,
            }),
            config: Some(config),
            catalog,
            runtime_config,
            metrics,
            stop_flag: Arc::new(AtomicBool::new(true)),
            wake: Arc::new((Mutex::new(0), Condvar::new())),
            worker: Mutex::new(None),
        })
    }

    pub fn role(&self) -> ReplicaRole {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .role
    }

    pub fn status(&self) -> ReplicaStatusSnapshot {
        let m = self.metrics.snapshot();
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        ReplicaStatusSnapshot {
            role: st.role,
            running: st.running,
            connected: m.connected,
            primary_addr: st.primary_addr.clone(),
            timeline_id: format_timeline_id_hex(st.timeline_id)
                .unwrap_or_else(|| "none".to_owned()),
            wal_generation: st.wal_generation,
            received_lsn: m.received_lsn,
            applied_lsn: m.applied_lsn,
            lag_lsn: m.lag_lsn,
            lag_us: m.lag_us,
            reconnects: m.reconnects_total,
            tls: st.tls,
            last_error: st.last_error.clone(),
        }
    }

    /// Starts (or resumes) the standby receiver/applier thread.
    pub fn start(self: &Arc<Self>) -> Result<(), SqlError> {
        let Some(cfg) = self.config.clone() else {
            return Err(SqlError::new(
                ErrorCategory::Unsupported,
                1235,
                "HY000",
                "Server is not configured as a replica (--replica-of not set)",
                None,
            ));
        };
        let mut worker_slot = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.role != ReplicaRole::Standby {
                return Err(SqlError::new(
                    ErrorCategory::Unsupported,
                    1235,
                    "HY000",
                    "Cannot START REPLICA on a promoted or primary server",
                    None,
                ));
            }
            if st.running && worker_slot.as_ref().is_some_and(|h| !h.is_finished()) {
                return Ok(());
            }
            if let Some(old) = worker_slot.take() {
                drop(st);
                let _ = old.join();
                st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            }
            st.running = true;
            st.last_error = None;
        }
        self.stop_flag.store(false, Ordering::Release);

        let me = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("rustsql-repl-rx".to_owned())
            .stack_size(REPL_THREAD_STACK_BYTES)
            .spawn(move || {
                me.run_standby_loop(cfg);
            })
            .map_err(|e| SqlError::storage(format!("failed to spawn replica thread: {e}")))?;
        *worker_slot = Some(handle);
        Ok(())
    }

    /// Signals the standby receiver/applier thread to stop and joins it cleanly.
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        {
            let (lock, cvar) = &*self.wake;
            let mut seq = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.metrics.set_connected(false);
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.running = false;
    }

    /// Online promotion: stops the standby thread, checkpoints & forks `timeline_id` onto Page 0,
    /// recycles `rustsql.wal` to `gen + 1`, clears `auto_inc`, transitions role to `Promoted`, and
    /// clears `super_read_only` + `read_only`.
    pub fn promote(&self) -> Result<PromoteReport, SqlError> {
        {
            let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.role != ReplicaRole::Standby {
                return Err(SqlError::new(
                    ErrorCategory::Unsupported,
                    1235,
                    "HY000",
                    "Server is not an unpromoted standby replica",
                    None,
                ));
            }
        }
        self.stop();

        let wal = self
            .catalog
            .wal_coordinator()
            .cloned()
            .ok_or_else(|| SqlError::storage("PROMOTE REPLICA requires a persistent WAL"))?;

        // Strict lock order: L0 write -> L1.5 write -> L1 WriteGate -> L2 -> (release L2) ->
        // recycle_for_promotion (L3 -> L4 -> L3 sequential!) -> L2 mark_wal_recycled.
        let (old_tid, new_tid, promoted_lsn, new_wal_gen) = {
            let _l0 = self.catalog.schema_lock().write();
            let _l15 = self.catalog.checkpoint_gate().write();
            let _l1 = self.catalog.write_gate().acquire();
            let (old_tid, new_tid, promoted_lsn) = {
                let mut cat = self.catalog.lock();
                let store = cat.persistent_store_mut().ok_or_else(|| {
                    SqlError::storage("PROMOTE REPLICA requires a persistent store")
                })?;
                let applied_lsn = wal.synced_lsn();
                let (old_t, new_t) = store
                    .fork_timeline_and_checkpoint(applied_lsn)
                    .map_err(SqlError::from)?;
                (old_t, new_t, applied_lsn)
            };
            let new_gen = wal
                .recycle_for_promotion(new_tid, promoted_lsn)
                .map_err(SqlError::from)?;
            {
                let mut cat = self.catalog.lock();
                if let Some(store) = cat.persistent_store_mut() {
                    store.mark_wal_recycled();
                }
            }
            (old_tid, new_tid, promoted_lsn, new_gen)
        };

        self.catalog.clear_auto_inc();
        self.metrics.set_is_replica(false);
        self.metrics.set_connected(false);
        self.metrics.set_lag_lsn(0);
        self.metrics.set_lag_us(0);
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.role = ReplicaRole::Promoted;
            st.running = false;
            st.timeline_id = new_tid;
            st.wal_generation = new_wal_gen;
            st.last_error = None;
        }
        self.runtime_config.clear_for_promotion();

        Ok(PromoteReport {
            old_timeline_id: format_timeline_id_hex(old_tid).unwrap_or_else(|| "none".to_owned()),
            new_timeline_id: format_timeline_id_hex(new_tid).unwrap_or_else(|| "none".to_owned()),
            promoted_lsn,
            new_wal_generation: new_wal_gen,
        })
    }

    fn set_last_error(&self, msg: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_error = msg;
    }

    fn sleep_interruptible(&self, dur: Duration) -> bool {
        let (lock, cvar) = &*self.wake;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.stop_flag.load(Ordering::Acquire) {
            return true;
        }
        let _ = cvar
            .wait_timeout(guard, dur)
            .unwrap_or_else(|e| e.into_inner());
        self.stop_flag.load(Ordering::Acquire)
    }

    fn run_standby_loop(&self, cfg: ReplicaConfig) {
        let mut backoff_ms = BACKOFF_MIN_MS;
        let mut first_attempt = true;

        let tls_client_cfg = match cfg.tls_ca_path.as_deref() {
            Some(path) => match load_tls_client_config_from_ca_pem(path) {
                Ok(c) => Some(c),
                Err(e) => {
                    self.set_last_error(Some(format!("TLS CA load failed: {e}")));
                    let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    st.running = false;
                    return;
                }
            },
            None => None,
        };

        while !self.stop_flag.load(Ordering::Acquire) {
            if !first_attempt {
                self.metrics.inc_reconnects();
            }
            first_attempt = false;

            let session_start = Instant::now();
            let outcome = self.run_single_session(&cfg, tls_client_cfg.as_ref());
            self.metrics.set_connected(false);

            match outcome {
                Ok(()) => break,
                Err(StandbySessionError::Fatal(msg)) => {
                    self.set_last_error(Some(msg));
                    break;
                }
                Err(StandbySessionError::Transient(msg)) => {
                    self.set_last_error(Some(msg));
                    if self.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    if session_start.elapsed() > Duration::from_secs(10) {
                        backoff_ms = BACKOFF_MIN_MS;
                    }
                    // Add deterministic-free CSPRNG jitter (up to +25%).
                    let mut j = [0u8; 2];
                    let _ = getrandom::getrandom(&mut j);
                    let jitter_ms = u64::from(u16::from_le_bytes(j)) % (backoff_ms / 4).max(1);
                    if self.sleep_interruptible(Duration::from_millis(backoff_ms + jitter_ms)) {
                        break;
                    }
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(BACKOFF_MAX_MS);
                }
            }
        }

        self.metrics.set_connected(false);
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .running = false;
    }

    fn run_single_session(
        &self,
        cfg: &ReplicaConfig,
        tls_cfg: Option<&Arc<RustlsClientConfig>>,
    ) -> Result<(), StandbySessionError> {
        let wal =
            self.catalog.wal_coordinator().cloned().ok_or_else(|| {
                StandbySessionError::Fatal("standby requires persistent WAL".into())
            })?;
        let (mut cur_gen, wal_len, mut applied_lsn, expected_tid) = wal.wal_generation_and_len();
        if wal.is_halted() {
            return Err(StandbySessionError::Fatal("standby WAL is halted".into()));
        }
        let mut received_lsn = applied_lsn;
        self.metrics.set_applied_lsn(applied_lsn);
        self.metrics.set_received_lsn(received_lsn);
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.timeline_id = expected_tid;
            st.wal_generation = cur_gen;
        }

        // Resolve primary address and connect TCP (optionally wrapped in TLS).
        let (host, _port) = split_host_port(&cfg.primary_addr)
            .map_err(|e| StandbySessionError::Fatal(format!("invalid --replica-of: {e}")))?;
        let sock_addr = cfg
            .primary_addr
            .to_socket_addrs()
            .map_err(|e| StandbySessionError::Transient(format!("resolve failed: {e}")))?
            .next()
            .ok_or_else(|| {
                StandbySessionError::Transient("primary address resolved empty".into())
            })?;
        let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
            .map_err(|e| StandbySessionError::Transient(format!("connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(REPL_IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(REPL_IO_TIMEOUT));

        let mut stream = if let Some(client_cfg) = tls_cfg {
            let server_name = ServerName::try_from(host.to_owned()).map_err(|e| {
                StandbySessionError::Fatal(format!("invalid TLS server name '{host}': {e}"))
            })?;
            let conn = ClientConnection::new(Arc::clone(client_cfg), server_name)
                .map_err(|e| StandbySessionError::Fatal(format!("TLS client init failed: {e}")))?;
            ReplStream::ClientTls(Box::new(StreamOwned::new(conn, tcp)))
        } else {
            ReplStream::Plain(tcp)
        };

        // Read ServerHello.
        let (kind, payload) = read_frame(&mut stream)
            .map_err(|e| StandbySessionError::Transient(format!("hello read failed: {e}")))?;
        self.metrics.add_bytes_received((5 + payload.len()) as u64);
        if kind == FRAME_ERROR {
            return Err(decode_repl_error_frame(&payload));
        }
        if kind != FRAME_SERVER_HELLO {
            return Err(StandbySessionError::Transient(
                "unexpected frame instead of ServerHello".into(),
            ));
        }
        let mut pos = 0usize;
        let magic = take_fixed::<8>(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        if magic != REPL_MAGIC {
            return Err(StandbySessionError::Fatal(
                "primary returned invalid replication magic".into(),
            ));
        }
        let ver = take_u16(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        if ver != REPL_PROTO_VERSION {
            return Err(StandbySessionError::Fatal(format!(
                "unsupported primary replication protocol version {ver}"
            )));
        }
        let nonce = take_fixed::<20>(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        let primary_tid = take_fixed::<16>(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        let _primary_gen = take_u64(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        let mut primary_lsn = take_u64(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        if primary_tid != expected_tid {
            return Err(StandbySessionError::Fatal(format!(
                "timeline mismatch: primary has '{}', standby has '{}'",
                format_timeline_id_hex(primary_tid).unwrap_or_else(|| "none".to_owned()),
                format_timeline_id_hex(expected_tid).unwrap_or_else(|| "none".to_owned()),
            )));
        }

        // Send ClientAuth with `compute_caching_sha2_scramble`.
        let scramble = compute_caching_sha2_scramble(&cfg.password, &nonce);
        let mut auth = Vec::with_capacity(128);
        auth.extend_from_slice(&REPL_MAGIC);
        auth.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
        put_str(&mut auth, &cfg.username).map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
        auth.extend_from_slice(&scramble);
        put_str(&mut auth, &cfg.replica_id)
            .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
        auth.extend_from_slice(&expected_tid);
        auth.extend_from_slice(&cur_gen.to_le_bytes());
        auth.extend_from_slice(&applied_lsn.to_le_bytes());
        let sent = write_frame(&mut stream, FRAME_CLIENT_AUTH, &auth)
            .map_err(|e| StandbySessionError::Transient(format!("auth write failed: {e}")))?;
        self.metrics.add_bytes_sent(sent);

        // Read AuthOk / Error.
        let (kind, payload) = read_frame(&mut stream)
            .map_err(|e| StandbySessionError::Transient(format!("auth reply failed: {e}")))?;
        self.metrics.add_bytes_received((5 + payload.len()) as u64);
        if kind == FRAME_ERROR {
            return Err(decode_repl_error_frame(&payload));
        }
        if kind != FRAME_AUTH_OK {
            return Err(StandbySessionError::Transient(
                "unexpected frame instead of AuthOk".into(),
            ));
        }
        let mut pos = 0usize;
        let _auth_gen = take_u64(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?;
        primary_lsn = take_u64(&payload, &mut pos)
            .map_err(|e| StandbySessionError::Transient(e.to_string()))?
            .max(primary_lsn);
        let cp_bridge_lsn = take_u64(&payload, &mut pos).unwrap_or(0);

        self.metrics.set_connected(true);
        self.metrics
            .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
        self.set_last_error(None);

        let mut fpi_logged_pages: HashSet<u32> = HashSet::new();
        let mut rx_buf: Vec<u8> = Vec::new();
        let mut pending_tx: Vec<RawTxFrame> = Vec::new();
        let mut prev_lsn = applied_lsn;
        let mut allow_cp_bridge = wal_len <= WAL_HEADER_SIZE as u64
            && cur_gen > 1
            && ((cp_bridge_lsn > 0 && cp_bridge_lsn == applied_lsn.saturating_add(1))
                || primary_lsn == applied_lsn.saturating_add(1));
        let mut local_wal_len = wal_len;
        let mut last_activity = Instant::now();

        loop {
            if self.stop_flag.load(Ordering::Acquire) {
                stream.shutdown();
                return Ok(());
            }
            if wal.is_halted() {
                stream.shutdown();
                return Err(StandbySessionError::Fatal("standby WAL halted".into()));
            }

            let maybe_frame = try_read_frame(&mut stream, Duration::from_millis(200));
            let (kind, payload) = match maybe_frame {
                Ok(Some(pair)) => {
                    last_activity = Instant::now();
                    self.metrics.add_bytes_received((5 + pair.1.len()) as u64);
                    pair
                }
                Ok(None) => {
                    if last_activity.elapsed() > REPL_IO_TIMEOUT {
                        stream.shutdown();
                        return Err(StandbySessionError::Transient(
                            "primary replication stream timed out".into(),
                        ));
                    }
                    continue;
                }
                Err(e) => {
                    stream.shutdown();
                    return Err(StandbySessionError::Transient(format!(
                        "replication read failed: {e}"
                    )));
                }
            };

            match kind {
                FRAME_ERROR => {
                    stream.shutdown();
                    return Err(decode_repl_error_frame(&payload));
                }
                FRAME_HEARTBEAT => {
                    let mut p = 0usize;
                    if let (Ok(_p_gen), Ok(p_lsn), Ok(server_ts_us)) = (
                        take_u64(&payload, &mut p),
                        take_u64(&payload, &mut p),
                        take_i64(&payload, &mut p),
                    ) {
                        primary_lsn = primary_lsn.max(p_lsn);
                        self.metrics
                            .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                        if applied_lsn >= p_lsn {
                            self.metrics.set_lag_us(0);
                        } else {
                            let now_us = current_utc_datetime_us_precise();
                            self.metrics.set_lag_us(now_us.saturating_sub(server_ts_us));
                        }
                    }
                    let _ = send_ack(
                        &mut stream,
                        cur_gen,
                        received_lsn,
                        applied_lsn,
                        &self.metrics,
                    );
                }
                FRAME_WAL_CHUNK => {
                    let mut p = 0usize;
                    let chunk_gen = take_u64(&payload, &mut p)
                        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                    let _chunk_off = take_u64(&payload, &mut p)
                        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                    let _is_seg_end = take_u8(&payload, &mut p)
                        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                    let chunk_bytes = &payload[p..];

                    if chunk_gen == cur_gen.saturating_add(1)
                        && pending_tx.is_empty()
                        && rx_buf.is_empty()
                    {
                        // Primary advanced past a checkpoint we had already synced before crashing
                        // prior to local WAL reset. Finish recycling locally.
                        wal.finish_replicated_wal_recycle(chunk_gen, applied_lsn, expected_tid)
                            .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                        {
                            let mut cat = self.catalog.lock();
                            if let Some(store) = cat.persistent_store_mut() {
                                store.mark_wal_recycled();
                            }
                        }
                        fpi_logged_pages.clear();
                        cur_gen = chunk_gen;
                        local_wal_len = WAL_HEADER_SIZE as u64;
                        self.state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .wal_generation = cur_gen;
                    } else if chunk_gen != cur_gen {
                        stream.shutdown();
                        return Err(StandbySessionError::Fatal(format!(
                            "unexpected WAL chunk generation {chunk_gen} (expected {cur_gen})"
                        )));
                    }

                    rx_buf.extend_from_slice(chunk_bytes);

                    // Parse all complete frames currently buffered for `cur_gen`.
                    let mut scan_pos = 0usize;
                    loop {
                        if scan_pos >= rx_buf.len() {
                            break;
                        }
                        let frame = match scan_wal_frame(&rx_buf, scan_pos, cur_gen) {
                            WalFrameScan::Valid(f) => f,
                            WalFrameScan::Truncated => break,
                            WalFrameScan::EndOfWal => {
                                scan_pos = rx_buf.len();
                                break;
                            }
                            WalFrameScan::Corrupt(msg) => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(format!(
                                    "corrupt WAL frame in replication stream (gen {cur_gen}): {msg}"
                                )));
                            }
                        };

                        // Strict LSN monotonicity (`prev_lsn + 1`), allowing a single verified
                        // checkpoint-frame bridge right at the start of a fresh recycled gen > 1.
                        let expected_next = prev_lsn.saturating_add(1);
                        if frame.lsn != expected_next {
                            if allow_cp_bridge && frame.lsn == prev_lsn.saturating_add(2) {
                                allow_cp_bridge = false;
                            } else {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(format!(
                                    "LSN monotonicity violation: expected {expected_next}, got {} (gen {cur_gen})",
                                    frame.lsn
                                )));
                            }
                        } else {
                            allow_cp_bridge = false;
                        }
                        prev_lsn = frame.lsn;

                        let frame_payload =
                            &rx_buf[frame.payload_start..frame.payload_start + frame.payload_len];

                        match frame.kind {
                            WalFrameKind::FpiPage => {
                                pending_tx.push(RawTxFrame {
                                    lsn: frame.lsn,
                                    tx_id: frame.tx_id,
                                    page_id: frame.page_id,
                                    is_fpi: true,
                                    data: frame_payload.to_vec(),
                                });
                            }
                            WalFrameKind::PageDelta => {
                                pending_tx.push(RawTxFrame {
                                    lsn: frame.lsn,
                                    tx_id: frame.tx_id,
                                    page_id: frame.page_id,
                                    is_fpi: false,
                                    data: frame_payload.to_vec(),
                                });
                            }
                            WalFrameKind::CommitTimed => {
                                let (commit_ts_us, tid_opt) =
                                    parse_commit_timed_payload(frame_payload, scan_pos)
                                        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                let frame_tid = tid_opt.unwrap_or([0u8; 16]);
                                if frame_tid != expected_tid {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "WAL CommitTimed timeline mismatch: expected '{}', got '{}'",
                                        format_timeline_id_hex(expected_tid).unwrap_or_default(),
                                        format_timeline_id_hex(frame_tid).unwrap_or_default(),
                                    )));
                                }
                                received_lsn = frame.lsn;
                                self.metrics.set_received_lsn(received_lsn);
                                let frames = std::mem::take(&mut pending_tx);
                                local_wal_len = self
                                    .apply_complete_tx(
                                        &wal,
                                        cur_gen,
                                        frames,
                                        frame.lsn,
                                        frame.tx_id,
                                        Some(commit_ts_us),
                                        expected_tid,
                                        &mut fpi_logged_pages,
                                    )
                                    .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                applied_lsn = frame.lsn;
                                primary_lsn = primary_lsn.max(applied_lsn);
                                self.metrics.set_applied_lsn(applied_lsn);
                                self.metrics
                                    .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                                let now_us = current_utc_datetime_us_precise();
                                self.metrics.set_lag_us(now_us.saturating_sub(commit_ts_us));
                                let _ = send_ack(
                                    &mut stream,
                                    cur_gen,
                                    received_lsn,
                                    applied_lsn,
                                    &self.metrics,
                                );
                            }
                            WalFrameKind::Commit => {
                                if expected_tid != [0u8; 16] {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "untimelined Commit frame received on timelined standby"
                                            .into(),
                                    ));
                                }
                                received_lsn = frame.lsn;
                                self.metrics.set_received_lsn(received_lsn);
                                let frames = std::mem::take(&mut pending_tx);
                                local_wal_len = self
                                    .apply_complete_tx(
                                        &wal,
                                        cur_gen,
                                        frames,
                                        frame.lsn,
                                        frame.tx_id,
                                        None,
                                        expected_tid,
                                        &mut fpi_logged_pages,
                                    )
                                    .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                applied_lsn = frame.lsn;
                                primary_lsn = primary_lsn.max(applied_lsn);
                                self.metrics.set_applied_lsn(applied_lsn);
                                self.metrics
                                    .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                                let _ = send_ack(
                                    &mut stream,
                                    cur_gen,
                                    received_lsn,
                                    applied_lsn,
                                    &self.metrics,
                                );
                            }
                            WalFrameKind::Checkpoint => {
                                let (_cp_lsn, tid_opt) =
                                    parse_checkpoint_payload(frame_payload, scan_pos)
                                        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                let frame_tid = tid_opt.unwrap_or([0u8; 16]);
                                if frame_tid != expected_tid {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "WAL Checkpoint timeline mismatch: expected '{}', got '{}'",
                                        format_timeline_id_hex(expected_tid).unwrap_or_default(),
                                        format_timeline_id_hex(frame_tid).unwrap_or_default(),
                                    )));
                                }
                                if !pending_tx.is_empty() {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "Checkpoint frame arrived with uncommitted buffered frames"
                                            .into(),
                                    ));
                                }
                                received_lsn = frame.lsn;
                                self.metrics.set_received_lsn(received_lsn);
                                self.apply_checkpoint(
                                    &wal,
                                    cur_gen,
                                    frame.lsn,
                                    applied_lsn,
                                    expected_tid,
                                )
                                .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                fpi_logged_pages.clear();
                                cur_gen = cur_gen.checked_add(1).ok_or_else(|| {
                                    StandbySessionError::Fatal("WAL generation overflow".into())
                                })?;
                                applied_lsn = frame.lsn;
                                local_wal_len = WAL_HEADER_SIZE as u64;
                                self.state
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .wal_generation = cur_gen;
                                primary_lsn = primary_lsn.max(applied_lsn);
                                self.metrics.set_applied_lsn(applied_lsn);
                                self.metrics
                                    .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                                let _ = send_ack(
                                    &mut stream,
                                    cur_gen,
                                    received_lsn,
                                    applied_lsn,
                                    &self.metrics,
                                );
                            }
                            WalFrameKind::Rollback => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(
                                    "unexpected Rollback frame in primary synced WAL stream".into(),
                                ));
                            }
                        }

                        scan_pos += frame.total_len;
                    }
                    if scan_pos > 0 {
                        rx_buf.drain(..scan_pos);
                    }
                    let _ = local_wal_len;
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_complete_tx(
        &self,
        wal: &WalCoordinator,
        wal_gen: u64,
        frames: Vec<RawTxFrame>,
        commit_lsn: u64,
        commit_tx_id: u64,
        commit_ts_us: Option<i64>,
        timeline_id: [u8; 16],
        fpi_logged_pages: &mut HashSet<u32>,
    ) -> Result<u64, StorageError> {
        // 1. Collect page IDs that need base images from Pager (only if any PageDelta is present).
        let mut need_base: HashSet<u32> = HashSet::new();
        let mut saw_fpi: HashSet<u32> = HashSet::new();
        for f in &frames {
            if f.tx_id != commit_tx_id {
                return Err(StorageError::CorruptWal(format!(
                    "mismatched tx_id inside replicated commit (expected {commit_tx_id}, got {})",
                    f.tx_id
                )));
            }
            if f.is_fpi {
                saw_fpi.insert(f.page_id);
            } else if !saw_fpi.contains(&f.page_id) {
                need_base.insert(f.page_id);
            }
        }

        // Brief L2 read to copy base pages ONLY if needed (zero locks during delta apply/verify).
        let mut base_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
        if !need_base.is_empty() {
            let mut cat = self.catalog.lock();
            let store = cat.persistent_store_mut().ok_or_else(|| {
                StorageError::CorruptWal("standby requires persistent store".to_owned())
            })?;
            for pid in need_base {
                let img = store.read_page_raw_for_replica(pid)?;
                base_pages.insert(pid, img);
            }
        } // L2 released!

        // 2. Reconstruct & verify every 8 KiB page image outside ALL locks!
        let mut resolved: Vec<ResolvedTxPage> = Vec::with_capacity(frames.len());
        let mut latest_in_tx: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
        for f in frames {
            let full_page = if f.is_fpi {
                if f.data.len() != PAGE_SIZE {
                    return Err(StorageError::CorruptWal(format!(
                        "FpiPage frame for page {} has length {} != {PAGE_SIZE}",
                        f.page_id,
                        f.data.len()
                    )));
                }
                let mut boxed = Box::new([0u8; PAGE_SIZE]);
                boxed.copy_from_slice(&f.data);
                if f.page_id == 0 {
                    Superblock::decode_without_size_check(&boxed)?;
                } else {
                    verify_page(&boxed, f.page_id)?;
                }
                boxed
            } else {
                let mut base = latest_in_tx
                    .remove(&f.page_id)
                    .or_else(|| base_pages.remove(&f.page_id))
                    .ok_or_else(|| {
                        StorageError::CorruptWal(format!(
                            "missing base page {} for replicated PageDelta",
                            f.page_id
                        ))
                    })?;
                apply_page_delta(base.as_mut(), &f.data, f.page_id)?;
                base
            };
            latest_in_tx.insert(f.page_id, full_page.clone());
            let delta = if f.is_fpi { None } else { Some(f.data) };
            resolved.push(ResolvedTxPage {
                page_id: f.page_id,
                full_page,
                lsn: f.lsn,
                tx_id: f.tx_id,
                delta,
            });
        }

        // 3. Re-encode first touch of every page in this local WAL generation as full 8 KiB FPI
        //    (prevents double-crash PageDelta CRC32 corruption on `wal::recover_with_expected_timeline`),
        //    append & fsync under `L4` ONLY (zero L0/L2/L3 held!).
        let mut reencoded = Vec::with_capacity(resolved.len() * 512 + 64);
        let mut newly_fpi: Vec<u32> = Vec::new();
        let mut fpi_count = 0u64;
        let mut delta_count = 0u64;
        let mut tx_fpi_seen: HashSet<u32> = HashSet::new();

        for item in &resolved {
            let need_fpi =
                !fpi_logged_pages.contains(&item.page_id) && !tx_fpi_seen.contains(&item.page_id);
            if need_fpi {
                encode_fpi_frame(
                    &mut reencoded,
                    wal_gen,
                    item.lsn,
                    item.tx_id,
                    item.page_id,
                    item.full_page.as_ref(),
                );
                tx_fpi_seen.insert(item.page_id);
                newly_fpi.push(item.page_id);
                fpi_count += 1;
            } else if let Some(delta) = &item.delta {
                encode_page_delta_frame(
                    &mut reencoded,
                    wal_gen,
                    item.lsn,
                    item.tx_id,
                    item.page_id,
                    delta,
                );
                delta_count += 1;
            } else {
                encode_fpi_frame(
                    &mut reencoded,
                    wal_gen,
                    item.lsn,
                    item.tx_id,
                    item.page_id,
                    item.full_page.as_ref(),
                );
                fpi_count += 1;
            }
        }
        if let Some(ts_us) = commit_ts_us {
            encode_commit_timed_with_timeline_frame(
                &mut reencoded,
                wal_gen,
                commit_lsn,
                commit_tx_id,
                ts_us,
                timeline_id,
            );
        } else {
            encode_commit_frame(&mut reencoded, wal_gen, commit_lsn, commit_tx_id);
        }

        let new_wal_len = wal.append_replicated_frames_and_sync(&reencoded)?;
        for pid in newly_fpi {
            fpi_logged_pages.insert(pid);
        }

        // Prepare batch for Pager publish (separate Page 0 superblock from data pages >= 1).
        let mut new_sb: Option<Superblock> = None;
        let mut new_page0: Option<Box<[u8; PAGE_SIZE]>> = None;
        let mut data_pages: Vec<(u32, Box<[u8; PAGE_SIZE]>)> = Vec::with_capacity(resolved.len());
        for item in resolved {
            if item.page_id == 0 {
                let (sb, _hdr) = Superblock::decode_without_size_check(&item.full_page)?;
                new_sb = Some(sb);
                new_page0 = Some(item.full_page);
            } else {
                data_pages.push((item.page_id, item.full_page));
            }
        }

        // 4. In-memory publish (`L0 try_write_timeout -> L2 -> L3`, microseconds!).
        let l0_guard = loop {
            if let Some(g) = self
                .catalog
                .schema_lock()
                .try_write_timeout(Duration::from_millis(25))
            {
                break g;
            }
            if self.stop_flag.load(Ordering::Acquire) {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "standby stopped while awaiting schema lock",
                )));
            }
        };
        let (catalog_touched, new_stats, needs_dirty) = {
            let mut cat = self.catalog.lock();
            let store = cat.persistent_store_mut().ok_or_else(|| {
                StorageError::CorruptWal("standby requires persistent store".to_owned())
            })?;
            let touched = store.apply_replicated_batch(data_pages, new_sb, new_page0)?;
            let dirty = store.needs_dirty_flush();
            let stats = if touched {
                Some(cat.all_table_stats_arc())
            } else {
                None
            };
            (touched, stats, dirty)
        };
        wal.advance_replicated_state(crate::storage::tx::ReplicatedCommitState {
            commit_lsn,
            next_tx_id_floor: commit_tx_id.saturating_add(1),
            wal_len: new_wal_len,
            commit_ts_us,
            timeline_id,
            fpi_frames: fpi_count,
            delta_frames: delta_count,
            bytes_written: reencoded.len() as u64,
        });
        drop(l0_guard);

        if catalog_touched {
            self.catalog.bump_schema_version();
            if let Some(stats) = new_stats {
                self.catalog.replace_stats_cache(stats);
            }
            self.catalog.clear_auto_inc();
        }

        // 5. Mid-generation dirty pressure (>= 75%): flush dirty data pages ONLY (no synthetic
        //    LSNs, no WAL recycle, no Page 0 mutation!).
        if needs_dirty {
            let _l15 = self.catalog.checkpoint_gate().write();
            let mut cat = self.catalog.lock();
            if let Some(store) = cat.persistent_store_mut() {
                store.flush_dirty_data_pages_only()?;
            }
        }

        Ok(new_wal_len)
    }

    fn apply_checkpoint(
        &self,
        wal: &WalCoordinator,
        wal_gen: u64,
        cp_frame_lsn: u64,
        applied_lsn: u64,
        timeline_id: [u8; 16],
    ) -> Result<(), StorageError> {
        let new_gen = wal_gen
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptWal("WAL generation overflow".to_owned()))?;
        // 1. Persist the replicated Checkpoint frame under `L4` ONLY at `cp_frame_lsn` so every
        //    crash point recovers `synced_lsn == cp_frame_lsn` (exact `prev_lsn + 1` resume).
        wal.append_replicated_checkpoint_and_sync(wal_gen, cp_frame_lsn, applied_lsn, timeline_id)?;
        // 2. Checkpoint flush `rustsql.db` + Page 0 (`checkpoint_lsn = cp_frame_lsn`) + sync_all()
        //    under `L1.5 write -> L1 WriteGate -> L2`.
        {
            let _l15 = self.catalog.checkpoint_gate().write();
            let _l1 = self.catalog.write_gate().acquire();
            let mut cat = self.catalog.lock();
            let store = cat.persistent_store_mut().ok_or_else(|| {
                StorageError::CorruptWal("standby requires persistent store".to_owned())
            })?;
            store.checkpoint_flush_replicated(cp_frame_lsn)?;
        }
        // 3. Recycle local `rustsql.wal` to `new_gen` under `L4`, then update `L3` (never nested!).
        wal.finish_replicated_wal_recycle(new_gen, cp_frame_lsn, timeline_id)?;
        // 4. Mark store recycled under `L2`.
        {
            let mut cat = self.catalog.lock();
            if let Some(store) = cat.persistent_store_mut() {
                store.mark_wal_recycled();
            }
        }
        Ok(())
    }
}

struct ClientAuthPayload {
    username: String,
    scramble: [u8; 32],
    replica_id: String,
    expected_tid: [u8; 16],
    start_gen: u64,
    start_lsn: u64,
}

struct ResolvedTxPage {
    page_id: u32,
    full_page: Box<[u8; PAGE_SIZE]>,
    lsn: u64,
    tx_id: u64,
    delta: Option<Vec<u8>>,
}

struct RawTxFrame {
    lsn: u64,
    tx_id: u64,
    page_id: u32,
    is_fpi: bool,
    data: Vec<u8>,
}

enum StandbySessionError {
    Transient(String),
    Fatal(String),
}

fn decode_repl_error_frame(payload: &[u8]) -> StandbySessionError {
    let mut pos = 0usize;
    let code =
        take_u8(payload, &mut pos).map_or(ReplErrorCode::ProtocolError, ReplErrorCode::from_u8);
    let msg =
        take_str(payload, &mut pos).unwrap_or_else(|_| "unknown replication error".to_owned());
    let full = format!("{}: {msg}", code.as_str());
    match code {
        ReplErrorCode::AuthFailed
        | ReplErrorCode::Forbidden
        | ReplErrorCode::TimelineMismatch
        | ReplErrorCode::WalGap
        | ReplErrorCode::Halted => StandbySessionError::Fatal(full),
        ReplErrorCode::TooManyReplicas | ReplErrorCode::ProtocolError => {
            StandbySessionError::Transient(full)
        }
    }
}

fn split_host_port(addr: &str) -> Result<(&str, u16), String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("expected [host]:port, got '{addr}'"))?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{port_part}'"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("invalid address '{addr}'"));
        }
        Ok((host, port))
    } else {
        let (host, port_part) = addr
            .rsplit_once(':')
            .ok_or_else(|| format!("expected host:port, got '{addr}'"))?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{port_part}'"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("invalid address '{addr}'"));
        }
        Ok((host, port))
    }
}

/// Helper used by offline `rustsql replica-promote --data-dir <DIR>` (and verified by tests):
/// opens `data_dir` exclusively, runs WAL recovery verifying timeline, checkpoints, forks
/// `timeline_id` on Page 0 (`generation += 1`, `sync_all()`), and recycles `rustsql.wal` to `gen + 1`.
pub fn promote_replica_offline(data_dir: impl AsRef<Path>) -> Result<PromoteReport, SqlError> {
    use crate::storage::pager::{FilePageStore, PageStore};
    use crate::storage::wal::{FileWalStore, WalHeader, WalStore, recover_with_expected_timeline};

    let dir = data_dir.as_ref();
    let mut page_store = FilePageStore::open(dir).map_err(SqlError::from)?;
    let mut wal_store = FileWalStore::open(dir).map_err(SqlError::from)?;

    let report = recover_with_expected_timeline(&mut page_store, &mut wal_store, None)
        .map_err(SqlError::from)?;
    let mut page0 = Box::new([0u8; PAGE_SIZE]);
    page_store
        .read_page(0, &mut page0)
        .map_err(SqlError::from)?;
    let (mut sb, hdr) = Superblock::decode_without_size_check(&page0).map_err(SqlError::from)?;
    let promoted_lsn = report.last_lsn.max(sb.checkpoint_lsn).max(hdr.lsn);
    let old_tid = sb.timeline_id;
    let prev_opt = (old_tid != [0u8; 16]).then_some(old_tid);
    let new_tid = crate::storage::format::generate_distinct_timeline_id(prev_opt);
    sb.timeline_id = new_tid;
    if promoted_lsn > sb.checkpoint_lsn {
        sb.checkpoint_lsn = promoted_lsn;
    }
    sb.generation = sb.generation.saturating_add(1);
    let new_page0 = sb.encode_page();
    page_store
        .write_page(0, &new_page0)
        .map_err(SqlError::from)?;
    page_store.sync_all().map_err(SqlError::from)?;

    let new_wal_gen = report
        .wal_generation
        .checked_add(1)
        .ok_or_else(|| SqlError::storage("WAL generation overflow"))?;
    wal_store
        .reset(&WalHeader::new(new_wal_gen).encode())
        .map_err(SqlError::from)?;
    Ok(PromoteReport {
        old_timeline_id: format_timeline_id_hex(old_tid).unwrap_or_else(|| "none".to_owned()),
        new_timeline_id: format_timeline_id_hex(new_tid).unwrap_or_else(|| "none".to_owned()),
        promoted_lsn,
        new_wal_generation: new_wal_gen,
    })
}
