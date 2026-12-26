//! Block R3: Async WAL-streaming read replicas (primary sender, standby receiver/applier,
//! TLS/auth framing, online promotion, and lock-free replication telemetry).
//!
//! Global lock hierarchy (`src/catalog.rs`):
//! `L_backup -> L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> WriteGate -> L2 (catalog) -> L2.5 (mvcc) / L3 (wal.state) -> L4 (wal.io)`.
//! - `L3` and `L4` are NEVER nested.
//! - Primary sender clones retained segments under `L4`, reads archived segments unlocked, and
//!   never holds any storage lock during network I/O.
//! - Standby receiver holds ZERO locks while receiving/verifying frames, briefly reads base
//!   pages under `L2` only when `PageDelta`s are present, writes/fsyncs re-encoded FPI-first
//!   local WAL frames under `L4` ONLY, and publishes in-memory via `L0 try_write_timeout -> L2 -> L3`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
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

use crate::auth::{
    AccountStore, ClientCertInfo, LoginRequest, LoginStep, ReplicationAuthError, normalize_ip,
};
use crate::catalog::SharedCatalog;
use crate::error::{ErrorCategory, SqlError};
use crate::protocol::{ClientSocket, compute_caching_sha2_scramble};
use crate::runtime_config::RuntimeConfig;
use crate::storage::BuildFormat;
use crate::storage::format::{
    INVALID_PAGE_ID, PAGE_SIZE, StorageError, Superblock, format_timeline_id_hex, verify_page,
};
use crate::storage::replwal;
use crate::storage::standby::{
    HistoryPoint, StandbyMarker, is_standby_dir, read_standby_marker, remove_standby_marker,
    write_standby_marker,
};
use crate::storage::tx::{
    MAX_REPL_CHUNK_BYTES, RetainedWalSegment, WalCoordinator, WalReplicaRead,
};
use crate::storage::wal::{
    Batch, WAL_HEADER_SIZE, WalFrameKind, WalFrameScan, apply_page_delta, batch_of_marker,
    encode_batch_marker_frame, encode_commit_frame, encode_commit_timed_with_timeline_frame,
    encode_fpi_frame, encode_page_delta_frame, parse_checkpoint_payload,
    parse_commit_timed_payload, scan_wal_frame,
};
use crate::types::current_utc_datetime_us_precise;

/// Wire magic prefix for the Block R3 binary replication protocol.
pub const REPL_MAGIC: [u8; 8] = *b"RSQLREP1";
/// Wire protocol version for Block R3 replication. Since version 2, `ServerHello` says which build
/// the primary is, and the primary may ask for the password itself.
pub const REPL_PROTO_VERSION: u16 = 2;
/// Hard cap on any single replication protocol frame payload (`1 MiB`).
pub const MAX_REPL_FRAME_BYTES: usize = 1024 * 1024;
/// Tight cap on pre-auth `FRAME_CLIENT_AUTH` payloads (`4 KiB`).
const MAX_CLIENT_AUTH_FRAME_BYTES: usize = 4 * 1024;
/// Tight cap on handshake reply payloads (`ServerHello`, `AuthOk`, `FRAME_ERROR`).
const MAX_HANDSHAKE_REPLY_BYTES: usize = 4 * 1024;
/// First byte of the history claim appended to `ClientAuth`.
const HISTORY_CLAIM_TAG: u8 = 1;
/// Hard cap on standby stream reassembly buffer (`4 MiB`).
const MAX_STANDBY_RX_BUF_BYTES: usize = 4 * MAX_REPL_FRAME_BYTES;
/// Hard cap on buffered frames within a single uncommitted replicated transaction.
const MAX_PENDING_TX_FRAMES: usize = 1 << 20;
/// Hard cap on buffered bytes within a single uncommitted replicated transaction (`5 GiB`, above
/// the largest transaction a primary can be told to take).
const MAX_PENDING_TX_BYTES: usize = if usize::BITS >= 64 {
    (5_u64 << 30) as usize
} else {
    usize::MAX
};
/// Clamp extreme clock-skew lag deltas to 1 year in microseconds.
const MAX_CLAMPED_LAG_US: i64 = 365 * 86_400 * 1_000_000;
/// Maximum allowed `replica_id` length in bytes.
const MAX_REPLICA_ID_BYTES: usize = 128;
/// Default maximum concurrent replicas connected to a primary.
pub const DEFAULT_MAX_REPLICAS: usize = 16;
/// How many connections may be busy with their login, on top of one for each allowed replica.
const SPARE_PENDING_LOGINS: usize = 32;
/// Replication socket read/write timeout ceiling.
const REPL_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a login may take, from the connection to the last frame of the replica.
const REPL_LOGIN_TIMEOUT: Duration = Duration::from_secs(10);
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
/// The primary knows only a salted hash and asks for the password. Only over TLS.
const FRAME_SEND_PASSWORD: u8 = 8;
/// The password of the replica.
const FRAME_PASSWORD: u8 = 9;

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
    HistoryDiverged = 8,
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
            8 => Self::HistoryDiverged,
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
            Self::HistoryDiverged => "HistoryDiverged",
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
    pub tls_client_cert_path: Option<PathBuf>,
    pub tls_client_key_path: Option<PathBuf>,
    pub replica_id: String,
}

impl fmt::Debug for ReplicaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplicaConfig")
            .field("primary_addr", &self.primary_addr)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("tls_ca_path", &self.tls_ca_path)
            .field("tls_client_cert_path", &self.tls_client_cert_path)
            .field("tls_client_key_path", &self.tls_client_key_path)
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
            tls_client_cert_path: None,
            tls_client_key_path: None,
            replica_id: id,
        }
    }

    pub fn with_tls_ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls_ca_path = Some(path.into());
        self
    }

    pub fn with_tls_client_cert(
        mut self,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Self {
        self.tls_client_cert_path = Some(cert_path.into());
        self.tls_client_key_path = Some(key_path.into());
        self
    }

    pub fn with_replica_id(mut self, id: impl Into<String>) -> Self {
        self.replica_id = id.into();
        self
    }
}

/// Loads a `rustls::ClientConfig` trusting only the PEM CA certificates inside `ca_path`.
pub fn load_tls_client_config_from_ca_pem(ca_path: &Path) -> io::Result<Arc<RustlsClientConfig>> {
    load_tls_client_config_with_ca_and_client_auth(ca_path, None, None)
}

/// Loads a `rustls::ClientConfig` trusting `ca_path` and optionally presenting a client
/// certificate chain and private key for mTLS replication authentication.
pub fn load_tls_client_config_with_ca_and_client_auth(
    ca_path: &Path,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
) -> io::Result<Arc<RustlsClientConfig>> {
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
    let builder = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        .with_root_certificates(roots);
    let cfg = match (client_cert_path, client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let (certs, key) = crate::binary_proto::parse_certs_and_key_files(cert_path, key_path)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "both replica TLS client certificate and private key must be provided together",
            ));
        }
    };
    Ok(Arc::new(cfg))
}

// ============================================================================
// Framed Transport (Plain TCP or rustls TLS)
// ============================================================================

enum ReplStream {
    Plain(TcpStream),
    ServerTls(Box<StreamOwned<ServerConnection, ClientSocket>>),
    ClientTls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl ReplStream {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::ServerTls(s) => &s.sock.tcp,
            Self::ClientTls(s) => &s.sock,
        }
    }

    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.tcp_ref().set_read_timeout(t)
    }

    fn is_tls(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }

    fn peer_client_cert_info(&self) -> Option<ClientCertInfo> {
        match self {
            Self::ServerTls(s) => crate::binary_proto::extract_peer_client_cert_info(&s.conn),
            Self::Plain(_) | Self::ClientTls(_) => None,
        }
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

fn read_exact_with_deadline(
    stream: &mut ReplStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "replication read exceeded wall-clock deadline",
            ));
        }
        let rem = deadline.saturating_duration_since(now);
        stream.set_read_timeout(Some(rem))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "replication peer closed connection",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let _ = stream.set_read_timeout(Some(REPL_IO_TIMEOUT));
    Ok(())
}

fn read_frame_capped(
    stream: &mut ReplStream,
    max_payload: usize,
    timeout: Duration,
) -> io::Result<(u8, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut hdr = [0u8; 5];
    read_exact_with_deadline(stream, &mut hdr, deadline)?;
    let kind = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > max_payload {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming replication frame length {len} exceeds limit {max_payload}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_with_deadline(stream, &mut payload, deadline)?;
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
            let deadline = Instant::now() + REPL_IO_TIMEOUT;
            let mut rest = [0u8; 4];
            read_exact_with_deadline(stream, &mut rest, deadline)?;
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
                read_exact_with_deadline(stream, &mut payload, deadline)?;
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
    let end = pos
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "offset overflow"))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u16"))?;
    *pos = end;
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

fn truncate_utf8(msg: &str, max_bytes: usize) -> &str {
    let mut end = msg.len().min(max_bytes);
    while !msg.is_char_boundary(end) {
        end -= 1;
    }
    &msg[..end]
}

fn validate_replica_id(id: &str) -> io::Result<()> {
    if id.is_empty() || id.len() > MAX_REPLICA_ID_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("replica_id length must be 1..={MAX_REPLICA_ID_BYTES} bytes"),
        ));
    }
    if id.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replica_id must not contain control characters",
        ));
    }
    Ok(())
}

fn clamped_lag_us(now_us: i64, ts_us: i64) -> i64 {
    if ts_us <= 0 || now_us <= ts_us {
        return 0;
    }
    now_us.saturating_sub(ts_us).clamp(0, MAX_CLAMPED_LAG_US)
}

fn send_error(
    stream: &mut ReplStream,
    code: ReplErrorCode,
    msg: &str,
    metrics: &ReplicationMetrics,
) {
    let truncated = truncate_utf8(msg, 512);
    let mut payload = Vec::with_capacity(3 + truncated.len());
    payload.push(code as u8);
    if put_str(&mut payload, truncated).is_ok()
        && let Ok(n) = write_frame(stream, FRAME_ERROR, &payload)
    {
        metrics.add_bytes_sent(n);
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

/// The replicas that have logged in, by the number of their connection.
type Replicas = Arc<Mutex<HashMap<u64, ReplicaPeerEntry>>>;

struct ActiveReplicaGuard {
    id: u64,
    peers: Replicas,
    metrics: Arc<ReplicationMetrics>,
}

impl Drop for ActiveReplicaGuard {
    fn drop(&mut self) {
        let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        if peers.remove(&self.id).is_some() {
            self.metrics.dec_replicas();
        }
    }
}

/// The connections that have not logged in yet. Each has a thread, so there is a limit; but as
/// anybody can open them, a full house must not keep a replica out.
struct PendingLogins {
    limit: usize,
    open: Mutex<BTreeMap<u64, (IpAddr, TcpStream)>>,
    left: Condvar,
}

impl PendingLogins {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            open: Mutex::default(),
            left: Condvar::new(),
        })
    }

    /// Lets a connection in. If all places are taken, the oldest one of the address that has the
    /// most of them is closed, so that one host alone cannot drive out the replicas of others.
    fn enter(self: &Arc<Self>, id: u64, peer: IpAddr, tcp: &TcpStream) -> io::Result<PendingLogin> {
        let handle = tcp.try_clone()?;
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        while open.len() >= self.limit {
            let mut per_peer: HashMap<IpAddr, usize> = HashMap::new();
            for (peer, _) in open.values() {
                *per_peer.entry(*peer).or_default() += 1;
            }
            // `max_by_key` takes the last of several, here the oldest.
            if let Some((_, tcp)) = open.values().rev().max_by_key(|(peer, _)| per_peer[peer]) {
                let _ = tcp.shutdown(std::net::Shutdown::Both);
            }
            // Its thread wakes up from its read and ends, or first ends the check of a password.
            open = (self.left.wait(open)).unwrap_or_else(PoisonError::into_inner);
        }
        open.insert(id, (peer, handle));
        Ok(PendingLogin {
            id,
            all: Arc::clone(self),
        })
    }

    fn close_all(&self) {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, tcp) in open.values() {
            let _ = tcp.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The place of one connection in [`PendingLogins`], until it has logged in or is gone.
struct PendingLogin {
    id: u64,
    all: Arc<PendingLogins>,
}

impl Drop for PendingLogin {
    fn drop(&mut self) {
        let mut open = self.all.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.remove(&self.id);
        self.all.left.notify_all();
    }
}

/// Primary-side loopback TCP/TLS listener streaming synced WAL frames to authenticated replicas.
pub struct ReplicationServer {
    local_addr: SocketAddr,
    tls_enabled: bool,
    shutdown: Arc<AtomicBool>,
    peers: Replicas,
    pending: Arc<PendingLogins>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
    sender_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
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
        Self::bind_on(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            max_replicas,
            catalog,
            accounts,
            tls_config,
            shutdown,
        )
    }

    pub fn bind_on(
        bind_ip: IpAddr,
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
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, port))?;
        let local_addr = listener.local_addr()?;
        let tls_enabled = tls_config.is_some();
        let peers: Replicas = Arc::default();
        // Room for all replicas at once, as after a restart of the primary.
        let pending = PendingLogins::new(max_replicas.saturating_add(SPARE_PENDING_LOGINS));
        let next_peer_id = Arc::new(AtomicU64::new(1));
        let sender_threads: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let th_shutdown = Arc::clone(&shutdown);
        let th_peers = Arc::clone(&peers);
        let th_pending = Arc::clone(&pending);
        let th_senders = Arc::clone(&sender_threads);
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
                    // Prune exited sender threads before admitting new connections.
                    {
                        let mut senders = th_senders.lock().unwrap_or_else(PoisonError::into_inner);
                        senders.retain(|h| !h.is_finished());
                    }
                    let _ = tcp.set_nodelay(true);
                    let _ = tcp.set_read_timeout(Some(REPL_IO_TIMEOUT));
                    let _ = tcp.set_write_timeout(Some(REPL_IO_TIMEOUT));

                    // Without TLS a replica can be told before its login. It is checked again after.
                    let replicas = (th_peers.lock().unwrap_or_else(PoisonError::into_inner)).len();
                    if tls_config.is_none() && replicas >= max_replicas {
                        // Must not stall this thread.
                        let _ = tcp.set_write_timeout(Some(Duration::from_millis(250)));
                        let mut s = ReplStream::Plain(tcp);
                        send_too_many_replicas(&mut s, &catalog.replication_metrics());
                        s.shutdown();
                        continue;
                    }

                    let peer_id = next_peer_id.fetch_add(1, Ordering::Relaxed);
                    let deadline = Instant::now() + REPL_LOGIN_TIMEOUT;
                    let peer_ip = normalize_ip(peer_addr.ip());
                    // Taken before the thread starts: if it does not, the place is free again.
                    let Ok(pending) = th_pending.enter(peer_id, peer_ip, &tcp) else {
                        continue;
                    };
                    let connection = PrimaryConnection {
                        id: peer_id,
                        addr: peer_addr,
                        deadline,
                        pending,
                        catalog: catalog.clone(),
                        accounts: accounts.clone(),
                        shutdown: Arc::clone(&th_shutdown),
                        peers: Arc::clone(&th_peers),
                        max_replicas,
                    };
                    let c_tls = tls_config.clone();

                    if let Ok(handle) = thread::Builder::new()
                        .name(format!("rustsql-repl-tx-{peer_id}"))
                        .stack_size(REPL_THREAD_STACK_BYTES)
                        .spawn(move || serve_primary_replica(tcp, c_tls, connection))
                    {
                        th_senders
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(handle);
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            tls_enabled,
            shutdown,
            peers,
            pending,
            accept_thread: Mutex::new(Some(accept_thread)),
            sender_threads,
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
        let _ = TcpStream::connect_timeout(
            &crate::server::wakeup_connect_addr(self.local_addr),
            Duration::from_millis(250),
        );
        if let Some(h) = self
            .accept_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = h.join();
        }
        self.pending.close_all();
        let senders: Vec<JoinHandle<()>> = {
            let mut guard = self
                .sender_threads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for h in senders {
            let _ = h.join();
        }
    }
}

impl Drop for ReplicationServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Which build this is; see [`check_primary_build`]. Public for tests that play a primary.
#[doc(hidden)]
pub fn put_build(out: &mut Vec<u8>) {
    let own = BuildFormat::OWN;
    out.extend_from_slice(&own.catalog_version.to_le_bytes());
    out.extend_from_slice(&own.catalog_sections.to_le_bytes());
    out.extend_from_slice(&own.index_key_revision.to_le_bytes());
    let _ = put_str(out, env!("CARGO_PKG_VERSION"));
}

/// Refuses a primary whose pages this build would not understand, or whose indexes it would read
/// with other keys.
fn check_primary_build(hello: &[u8], pos: &mut usize) -> Result<(), StandbySessionError> {
    let mut read = || -> io::Result<(BuildFormat, String)> {
        let format = BuildFormat {
            catalog_version: u32::from_le_bytes(take_fixed::<4>(hello, pos)?),
            catalog_sections: take_u16(hello, pos)?,
            index_key_revision: u32::from_le_bytes(take_fixed::<4>(hello, pos)?),
        };
        Ok((format, take_str(hello, pos)?))
    };
    let (primary, version) = read().map_err(|e| StandbySessionError::Transient(e.to_string()))?;
    match BuildFormat::OWN.refuses(&primary) {
        None => Ok(()),
        Some(why) => Err(StandbySessionError::OtherBuild(format!(
            "the primary (RustSQL {version}) and this replica (RustSQL {}) are different builds: {why}",
            env!("CARGO_PKG_VERSION")
        ))),
    }
}

/// Asks a replica for its password, of which only a salted hash is known.
fn ask_password(
    stream: &mut ReplStream,
    deadline: Instant,
    metrics: &ReplicationMetrics,
) -> io::Result<String> {
    metrics.add_bytes_sent(write_frame(stream, FRAME_SEND_PASSWORD, &[])?);
    let left = deadline.saturating_duration_since(Instant::now());
    let (kind, payload) = read_frame_capped(stream, MAX_CLIENT_AUTH_FRAME_BYTES, left)?;
    metrics.add_bytes_received((5 + payload.len()) as u64);
    if kind != FRAME_PASSWORD {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    String::from_utf8(payload).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

fn send_too_many_replicas(stream: &mut ReplStream, metrics: &ReplicationMetrics) {
    send_error(
        stream,
        ReplErrorCode::TooManyReplicas,
        "maximum connected replicas limit reached",
        metrics,
    );
}

/// A connection that the primary has accepted.
struct PrimaryConnection {
    id: u64,
    addr: SocketAddr,
    /// When the login must be done.
    deadline: Instant,
    pending: PendingLogin,
    catalog: SharedCatalog,
    accounts: AccountStore,
    shutdown: Arc<AtomicBool>,
    peers: Replicas,
    max_replicas: usize,
}

fn serve_primary_replica(
    tcp: TcpStream,
    tls_config: Option<Arc<RustlsServerConfig>>,
    connection: PrimaryConnection,
) {
    let PrimaryConnection {
        id: peer_id,
        addr: peer_addr,
        deadline,
        pending,
        catalog,
        accounts,
        shutdown,
        peers,
        max_replicas,
    } = connection;
    let mut stream = match tls_config {
        Some(cfg) => match ServerConnection::new(cfg) {
            Ok(conn) => {
                let socket = ClientSocket::new(tcp, deadline);
                ReplStream::ServerTls(Box::new(StreamOwned::new(conn, socket)))
            }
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
            &metrics,
        );
        stream.shutdown();
        return;
    };

    let (primary_gen, primary_lsn, primary_tid, halted) = wal.wal_generation_and_synced_lsn();
    if halted {
        send_error(
            &mut stream,
            ReplErrorCode::Halted,
            "primary WAL is halted",
            &metrics,
        );
        stream.shutdown();
        return;
    }

    let mut nonce = [0u8; 20];
    if getrandom::getrandom(&mut nonce).is_err() {
        send_error(
            &mut stream,
            ReplErrorCode::ProtocolError,
            "failed to generate CSPRNG auth nonce",
            &metrics,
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
    put_build(&mut hello);
    match write_frame(&mut stream, FRAME_SERVER_HELLO, &hello) {
        Ok(n) => metrics.add_bytes_sent(n),
        Err(_) => {
            stream.shutdown();
            return;
        }
    }

    // Read ClientAuth with tight pre-auth size cap and wall-clock deadline.
    let left = deadline.saturating_duration_since(Instant::now());
    let (kind, payload) = match read_frame_capped(&mut stream, MAX_CLIENT_AUTH_FRAME_BYTES, left) {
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
            &metrics,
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
        validate_replica_id(&replica_id)?;
        let expected_tid = take_fixed::<16>(&payload, &mut pos)?;
        let start_gen = take_u64(&payload, &mut pos)?;
        let start_lsn = take_u64(&payload, &mut pos)?;
        let claim = take_history_claim(&payload, &mut pos)?;
        if pos != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ClientAuth frame contains trailing bytes",
            ));
        }
        Ok(ClientAuthPayload {
            username,
            scramble,
            replica_id,
            expected_tid,
            start_gen,
            start_lsn,
            claim,
        })
    })();
    let ClientAuthPayload {
        username,
        scramble,
        replica_id,
        expected_tid,
        start_gen,
        start_lsn,
        claim,
    } = match auth_parsed {
        Ok(v) => v,
        Err(e) => {
            send_error(
                &mut stream,
                ReplErrorCode::ProtocolError,
                &e.to_string(),
                &metrics,
            );
            stream.shutdown();
            return;
        }
    };

    // Extract peer client certificate info AFTER `read_frame_capped(FRAME_CLIENT_AUTH)` returns
    // so TLS 1.3 post-handshake client Certificate messages have completed.
    let client_cert_info = stream.peer_client_cert_info();
    let peer_ip = normalize_ip(peer_addr.ip());
    let request = LoginRequest {
        username: &username,
        peer_ip,
        nonce: &nonce,
        response: &scramble,
        tls_active: is_tls,
        client_cert: client_cert_info.as_ref(),
    };
    let user = match accounts.check_login(&request) {
        LoginStep::Accepted(user) => Some(user),
        LoginStep::SendPassword(login) => match ask_password(&mut stream, deadline, &metrics) {
            Ok(password) => accounts.check_password(&login, &request, &password),
            Err(_) => {
                stream.shutdown();
                return;
            }
        },
        LoginStep::Denied => None,
    };
    let authorized = match user {
        Some(user) => (accounts.authorize_replica(&user, is_tls, client_cert_info.as_ref()))
            .map(|password_id| (user, password_id)),
        None if accounts.lacks_tls(&request) => Err(ReplicationAuthError::TlsRequired),
        None => Err(ReplicationAuthError::BadCredentials),
    };
    let (authed, auth_stage2) = match authorized {
        Ok(pair) => pair,
        Err(ReplicationAuthError::BadCredentials) => {
            send_error(
                &mut stream,
                ReplErrorCode::AuthFailed,
                "authentication failed for replication user",
                &metrics,
            );
            stream.shutdown();
            return;
        }
        Err(ReplicationAuthError::TlsRequired) => {
            send_error(
                &mut stream,
                ReplErrorCode::Forbidden,
                "replication user does not satisfy TLS/X509 requirement",
                &metrics,
            );
            stream.shutdown();
            return;
        }
        Err(ReplicationAuthError::MissingPrivilege) => {
            send_error(
                &mut stream,
                ReplErrorCode::Forbidden,
                "replication user requires global REPLICATION SLAVE or SUPER privilege",
                &metrics,
            );
            stream.shutdown();
            return;
        }
    };
    if let ReplStream::ServerTls(tls) = &mut stream {
        tls.sock.logged_in();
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
            &metrics,
        );
        stream.shutdown();
        return;
    }
    if start_gen == 0 {
        send_error(
            &mut stream,
            ReplErrorCode::ProtocolError,
            "start_wal_gen must be >= 1",
            &metrics,
        );
        stream.shutdown();
        return;
    }

    // Reserve `replica_id` in `peers` (pure leaf lock) BEFORE seeking archived WAL segments so
    // duplicate active `replica_id` connections fail fast without triggering disk reads/CRC scans.
    // `ActiveReplicaGuard` removes the entry and decrements `metrics` on any early return.
    let _replica = {
        let mut guard = peers.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= max_replicas {
            drop(guard);
            send_too_many_replicas(&mut stream, &metrics);
            stream.shutdown();
            return;
        }
        if guard.values().any(|p| p.info.replica_id == replica_id) {
            drop(guard);
            send_error(
                &mut stream,
                ReplErrorCode::ProtocolError,
                &format!("duplicate active replica_id '{replica_id}'"),
                &metrics,
            );
            stream.shutdown();
            return;
        }
        guard.insert(
            peer_id,
            ReplicaPeerEntry {
                info: ConnectedReplicaInfo {
                    replica_id,
                    peer_addr: peer_addr.to_string(),
                    username: authed.username.clone(),
                    wal_generation: start_gen,
                    received_lsn: start_lsn,
                    applied_lsn: start_lsn,
                    lag_lsn: primary_lsn.saturating_sub(start_lsn),
                    tls: is_tls,
                },
            },
        );
        metrics.inc_replicas();
        ActiveReplicaGuard {
            id: peer_id,
            peers: Arc::clone(&peers),
            metrics: Arc::clone(&metrics),
        }
    };
    drop(pending);

    // Locate starting `(cur_gen, cur_offset)` with strict LSN seek (`lsn > start_lsn`).
    let mut cached_archived: Option<Arc<RetainedWalSegment>> = None;
    let (mut cur_gen, mut cur_offset, cp_bridge_lsn) =
        match resume_replica(&wal, start_gen, start_lsn, claim, &mut cached_archived) {
            Ok(pos) => pos,
            Err((code, msg)) => {
                if matches!(code, ReplErrorCode::WalGap | ReplErrorCode::HistoryDiverged) {
                    eprintln!("replication: refused replica at {peer_addr}: {msg}");
                }
                send_error(&mut stream, code, &msg, &metrics);
                stream.shutdown();
                return;
            }
        };

    if cur_gen != start_gen {
        let mut guard = peers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&peer_id) {
            entry.info.wal_generation = cur_gen;
        }
    }

    // Send AuthOk with optional verified checkpoint bridge LSN (`first_frame_lsn == start_lsn + 2`
    // only when `cur_gen - 1` actually ended with a `Checkpoint` frame at `start_lsn + 1`).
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

    // Register waiter for the full streaming loop lifetime BEFORE checking `repl_notify_seq()`
    // or reading WAL state (`Ordering::SeqCst` eliminates lost-wakeup races).
    let waiter_reg = wal.register_repl_waiter();
    let mut last_heartbeat = Instant::now();
    let mut chunks_since_ack_poll = 0u32;

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if wal.is_halted() {
            send_error(
                &mut stream,
                ReplErrorCode::Halted,
                "primary WAL halted",
                &metrics,
            );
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

        // Read next synced chunk (from cached segment if already loaded, else WalCoordinator).
        let (wal_generation, offset, bytes, is_active, segment_len) = if let Some(ref seg) =
            cached_archived
            && seg.wal_generation == cur_gen
        {
            let seg_len = seg.bytes.len() as u64;
            if cur_offset >= seg_len {
                cached_archived = None;
                cur_gen = cur_gen.saturating_add(1);
                cur_offset = WAL_HEADER_SIZE as u64;
                continue;
            }
            let start = cur_offset as usize;
            let end = start
                .saturating_add(MAX_REPL_CHUNK_BYTES)
                .min(seg.bytes.len());
            (
                cur_gen,
                cur_offset,
                seg.bytes[start..end].to_vec(),
                false,
                seg_len,
            )
        } else {
            cached_archived = None;
            let seq_before = wal.repl_notify_seq();
            match wal.read_replica_source(cur_gen, cur_offset, MAX_REPL_CHUNK_BYTES) {
                Ok(WalReplicaRead::AtEnd { .. }) => {
                    // Wait for WAL advance or send heartbeat + poll ack.
                    if last_heartbeat.elapsed() >= REPL_HEARTBEAT_INTERVAL {
                        if !accounts.verify_replication_unchanged(
                            &authed.username,
                            &authed.host,
                            Some(peer_ip),
                            &auth_stage2,
                            is_tls,
                            client_cert_info.as_ref(),
                        ) {
                            send_error(
                                &mut stream,
                                ReplErrorCode::Forbidden,
                                "replication user authorization revoked or credentials changed",
                                &metrics,
                            );
                            break;
                        }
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
                        wal.wait_for_wal_advance_registered(
                            &waiter_reg,
                            seq_before,
                            Duration::from_millis(50),
                        );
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
                Ok(WalReplicaRead::ActiveData {
                    wal_generation,
                    offset,
                    bytes,
                    synced_len,
                }) => (wal_generation, offset, bytes, true, synced_len),
                Ok(WalReplicaRead::CompletedSegment(seg)) => {
                    cached_archived = Some(seg);
                    continue;
                }
                Ok(WalReplicaRead::Gap {
                    requested_gen,
                    earliest_available_gen,
                }) => {
                    let msg = format!(
                        "WAL generation {requested_gen} is no longer retained (earliest={earliest_available_gen}): the replica fell further behind than --wal-keep-bytes keeps; reseed replica required"
                    );
                    eprintln!("replication: dropped replica at {peer_addr}: {msg}");
                    send_error(&mut stream, ReplErrorCode::WalGap, &msg, &metrics);
                    break;
                }
                Err(StorageError::WalHalted(msg)) => {
                    send_error(&mut stream, ReplErrorCode::Halted, &msg, &metrics);
                    break;
                }
                Err(err) => {
                    send_error(
                        &mut stream,
                        ReplErrorCode::Halted,
                        &err.to_string(),
                        &metrics,
                    );
                    break;
                }
            }
        };

        // Re-verify replication privilege, credential digest, and RequireTls before emitting every WAL chunk.
        if !accounts.verify_replication_unchanged(
            &authed.username,
            &authed.host,
            Some(peer_ip),
            &auth_stage2,
            is_tls,
            client_cert_info.as_ref(),
        ) {
            send_error(
                &mut stream,
                ReplErrorCode::Forbidden,
                "replication user authorization revoked or credentials changed",
                &metrics,
            );
            break;
        }
        // Refresh primary_lsn during sustained bulk catch-up so standby lag_lsn stays accurate.
        if last_heartbeat.elapsed() >= REPL_HEARTBEAT_INTERVAL {
            let (p_gen, p_lsn, _, _) = wal.wal_generation_and_synced_lsn();
            if !send_heartbeat(&mut stream, p_gen, p_lsn, &metrics) {
                break;
            }
            last_heartbeat = Instant::now();
        }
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
    }
    stream.shutdown();
}

enum ReplSeekError {
    Gap(String),
    Halted(String),
    Fatal(String),
}

/// Finds where to resume streaming to a replica at `(start_gen, start_lsn)`, refusing one whose
/// history is not a prefix of this primary's: ahead of it, or holding a commit it never made.
fn resume_replica(
    wal: &WalCoordinator,
    start_gen: u64,
    start_lsn: u64,
    claim: Option<HistoryPoint>,
    cached_archived: &mut Option<Arc<RetainedWalSegment>>,
) -> Result<(u64, u64, Option<u64>), (ReplErrorCode, String)> {
    let diverged = |what: String| {
        (
            ReplErrorCode::HistoryDiverged,
            format!(
                "replica history has diverged from this primary: {what}; reseed it with rustsql replica-init"
            ),
        )
    };
    let halted = |err: StorageError| (ReplErrorCode::Halted, err.to_string());
    let (newest_gen, primary_lsn) = wal.newest_wal_position();
    if start_lsn > primary_lsn || start_gen > newest_gen {
        return Err(diverged(format!(
            "the replica is ahead (replica LSN {start_lsn} in WAL generation {start_gen}, primary LSN {primary_lsn} in generation {newest_gen})"
        )));
    }
    if start_gen > wal.wal_generation_and_synced_lsn().0 {
        // A transient code: the replica retries once the checkpoint has recycled the WAL.
        return Err((
            ReplErrorCode::ProtocolError,
            "the primary is finishing a checkpoint".to_owned(),
        ));
    }
    let claim = claim.filter(|claim| *claim != HistoryPoint::Unknown);
    let found = match claim {
        Some(_) => wal
            .last_commit_at_or_before(start_gen, start_lsn)
            .map_err(halted)?,
        None => None,
    };
    match (claim, found) {
        (Some(HistoryPoint::Commit { lsn, ts_us }), Some(found)) if found != (lsn, ts_us) => {
            return Err(diverged(format!(
                "the last commit it holds (LSN {lsn}) is not the primary's commit at or before LSN {start_lsn}"
            )));
        }
        (Some(HistoryPoint::Before { ts_us }), Some((lsn, committed))) if committed > ts_us => {
            return Err(diverged(format!(
                "the primary's commit at LSN {lsn} is newer than the backup the replica was seeded from"
            )));
        }
        _ => {}
    }
    let position = seek_start_wal_position(wal, start_gen, start_lsn, cached_archived).map_err(
        |err| match err {
            ReplSeekError::Gap(msg) => (ReplErrorCode::WalGap, msg),
            ReplSeekError::Halted(msg) | ReplSeekError::Fatal(msg) => (ReplErrorCode::Halted, msg),
        },
    )?;
    if matches!(claim, Some(HistoryPoint::Commit { .. })) && found.is_none() {
        return Err((
            ReplErrorCode::WalGap,
            format!(
                "cannot check the replica's history: the WAL holding its last commit (generation {start_gen} or earlier) is no longer retained; reseed required (see --wal-keep-bytes)"
            ),
        ));
    }
    Ok(position)
}

/// The optional tail of `ClientAuth`: tag `1`, then what the replica holds. Older replicas send
/// none.
fn take_history_claim(payload: &[u8], pos: &mut usize) -> io::Result<Option<HistoryPoint>> {
    if payload.get(*pos) != Some(&HISTORY_CLAIM_TAG) {
        return Ok(None);
    }
    *pos += 1;
    let kind = take_u8(payload, pos)?;
    let lsn = take_u64(payload, pos)?;
    let ts_us = take_i64(payload, pos)?;
    match kind {
        0 => Ok(Some(HistoryPoint::Unknown)),
        1 => Ok(Some(HistoryPoint::Commit { lsn, ts_us })),
        2 => Ok(Some(HistoryPoint::Before { ts_us })),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown replica history claim",
        )),
    }
}

fn put_history_claim(out: &mut Vec<u8>, claim: HistoryPoint) {
    let (kind, lsn, ts_us) = match claim {
        HistoryPoint::Unknown => (0u8, 0, 0),
        HistoryPoint::Commit { lsn, ts_us } => (1, lsn, ts_us),
        HistoryPoint::Before { ts_us } => (2, 0, ts_us),
    };
    out.extend_from_slice(&[HISTORY_CLAIM_TAG, kind]);
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&ts_us.to_le_bytes());
}

fn last_frame_checkpoint_lsn(frames_buf: &[u8], wal_gen: u64) -> Option<u64> {
    let mut pos = 0usize;
    let mut last_cp: Option<u64> = None;
    while pos < frames_buf.len() {
        match scan_wal_frame(frames_buf, pos, wal_gen) {
            WalFrameScan::Valid(f) => {
                if f.kind == WalFrameKind::Checkpoint {
                    last_cp = Some(f.lsn);
                } else {
                    last_cp = None;
                }
                pos += f.total_len;
            }
            WalFrameScan::EndOfWal | WalFrameScan::Truncated => break,
            WalFrameScan::Corrupt(_) => return None,
        }
    }
    last_cp
}

fn verify_prev_gen_checkpoint_bridge(
    wal: &WalCoordinator,
    target_gen: u64,
    start_lsn: u64,
    first_lsn: u64,
    last_gen_cp_lsn: Option<u64>,
) -> Option<u64> {
    if target_gen <= 1 || first_lsn != start_lsn.saturating_add(2) {
        return None;
    }
    let expected_cp_lsn = start_lsn.saturating_add(1);
    if last_gen_cp_lsn == Some(expected_cp_lsn) {
        return Some(expected_cp_lsn);
    }
    // Check the immediately preceding completed generation on disk/retained cache.
    if let Ok(Some(prev_seg)) = wal.load_completed_segment(target_gen - 1)
        && prev_seg.bytes.len() > WAL_HEADER_SIZE
        && last_frame_checkpoint_lsn(&prev_seg.bytes[WAL_HEADER_SIZE..], target_gen - 1)
            == Some(expected_cp_lsn)
    {
        return Some(expected_cp_lsn);
    }
    None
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
    cached_archived: &mut Option<Arc<RetainedWalSegment>>,
) -> Result<(u64, u64, Option<u64>), ReplSeekError> {
    let mut cur_gen = start_gen;
    let mut last_gen_cp_lsn: Option<u64> = None;
    loop {
        match wal.read_replica_source(cur_gen, WAL_HEADER_SIZE as u64, MAX_REPL_CHUNK_BYTES) {
            Ok(WalReplicaRead::AtEnd { active_wal_gen, .. }) => {
                // An empty active generation can still start after a verified checkpoint.
                let bridge = verify_prev_gen_checkpoint_bridge(
                    wal,
                    active_wal_gen,
                    start_lsn,
                    start_lsn.saturating_add(2),
                    last_gen_cp_lsn,
                );
                return Ok((active_wal_gen, WAL_HEADER_SIZE as u64, bridge));
            }
            Ok(WalReplicaRead::Gap {
                requested_gen,
                earliest_available_gen,
            }) => {
                return Err(ReplSeekError::Gap(format!(
                    "WAL generation {requested_gen} evicted/missing (earliest={earliest_available_gen}): the replica is further behind than --wal-keep-bytes keeps; reseed required"
                )));
            }
            Ok(WalReplicaRead::CompletedSegment(seg)) => {
                let frames_slice = &seg.bytes[WAL_HEADER_SIZE..];
                match scan_buf_for_lsn(frames_slice, cur_gen, start_lsn) {
                    Ok(Some((rel_off, first_lsn))) => {
                        let abs_off = WAL_HEADER_SIZE as u64 + rel_off as u64;
                        let bridge = if rel_off == 0 {
                            verify_prev_gen_checkpoint_bridge(
                                wal,
                                cur_gen,
                                start_lsn,
                                first_lsn,
                                last_gen_cp_lsn,
                            )
                        } else {
                            None
                        };
                        *cached_archived = Some(seg);
                        return Ok((cur_gen, abs_off, bridge));
                    }
                    Ok(None) => {
                        last_gen_cp_lsn = last_frame_checkpoint_lsn(frames_slice, cur_gen);
                        cur_gen = cur_gen.checked_add(1).ok_or_else(|| {
                            ReplSeekError::Fatal("WAL generation overflow".to_owned())
                        })?;
                        continue;
                    }
                    Err(e) => return Err(ReplSeekError::Fatal(e)),
                }
            }
            Ok(WalReplicaRead::ActiveData {
                bytes, synced_len, ..
            }) => {
                let mut buf = bytes;
                let mut offset = WAL_HEADER_SIZE as u64;
                let mut next = WAL_HEADER_SIZE as u64 + buf.len() as u64;
                loop {
                    match scan_buf_for_lsn(&buf, cur_gen, start_lsn) {
                        Ok(Some((rel_off, first_lsn))) => {
                            let abs_off = offset + rel_off as u64;
                            let bridge = if abs_off == WAL_HEADER_SIZE as u64 {
                                verify_prev_gen_checkpoint_bridge(
                                    wal,
                                    cur_gen,
                                    start_lsn,
                                    first_lsn,
                                    last_gen_cp_lsn,
                                )
                            } else {
                                None
                            };
                            return Ok((cur_gen, abs_off, bridge));
                        }
                        Ok(None) => {
                            if next >= synced_len {
                                return Ok((cur_gen, next, None));
                            }
                            let consumed = consumed_complete_frame_bytes(&buf, cur_gen);
                            buf.drain(..consumed);
                            offset += consumed as u64;
                            match wal.read_replica_source(cur_gen, next, MAX_REPL_CHUNK_BYTES) {
                                Ok(WalReplicaRead::ActiveData { bytes: more, .. }) => {
                                    next += more.len() as u64;
                                    buf.extend_from_slice(&more);
                                }
                                Ok(WalReplicaRead::AtEnd { synced_wal_len, .. }) => {
                                    return Ok((cur_gen, synced_wal_len, None));
                                }
                                Ok(WalReplicaRead::CompletedSegment(seg)) => {
                                    // Generation recycled while seeking — restart scan on `seg`.
                                    let frames_slice = &seg.bytes[WAL_HEADER_SIZE..];
                                    match scan_buf_for_lsn(frames_slice, cur_gen, start_lsn) {
                                        Ok(Some((rel_off, first_lsn))) => {
                                            let abs_off = WAL_HEADER_SIZE as u64 + rel_off as u64;
                                            let bridge = if rel_off == 0 {
                                                verify_prev_gen_checkpoint_bridge(
                                                    wal,
                                                    cur_gen,
                                                    start_lsn,
                                                    first_lsn,
                                                    last_gen_cp_lsn,
                                                )
                                            } else {
                                                None
                                            };
                                            *cached_archived = Some(seg);
                                            return Ok((cur_gen, abs_off, bridge));
                                        }
                                        Ok(None) => {
                                            last_gen_cp_lsn =
                                                last_frame_checkpoint_lsn(frames_slice, cur_gen);
                                            cur_gen = cur_gen.checked_add(1).ok_or_else(|| {
                                                ReplSeekError::Fatal(
                                                    "WAL generation overflow".to_owned(),
                                                )
                                            })?;
                                            break;
                                        }
                                        Err(e) => return Err(ReplSeekError::Fatal(e)),
                                    }
                                }
                                Ok(WalReplicaRead::Gap {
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
                                Err(e) => return Err(ReplSeekError::Fatal(e.to_string())),
                            }
                        }
                        Err(e) => return Err(ReplSeekError::Fatal(e)),
                    }
                }
            }
            Err(StorageError::WalHalted(m)) => return Err(ReplSeekError::Halted(m)),
            Err(e) => return Err(ReplSeekError::Fatal(e.to_string())),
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
                let (Ok(wgen), Ok(recv_lsn), Ok(app_lsn)) = (
                    take_u64(&payload, &mut pos),
                    take_u64(&payload, &mut pos),
                    take_u64(&payload, &mut pos),
                ) else {
                    return false;
                };
                if pos != payload.len() {
                    return false;
                }
                let (_, primary_lsn, _, _) = wal.wal_generation_and_synced_lsn();
                let mut guard = peers.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.get_mut(&peer_id) {
                    entry.info.wal_generation = wgen;
                    entry.info.received_lsn = recv_lsn;
                    entry.info.applied_lsn = app_lsn;
                    entry.info.lag_lsn = primary_lsn.saturating_sub(app_lsn);
                }
                continue;
            }
            Ok(Some((_, payload))) => {
                metrics.add_bytes_received((5 + payload.len()) as u64);
                return false;
            }
            Err(_) => return false,
        }
    }
    true
}

// ============================================================================
// Standby Receiver / Applier (`ReplicaController`)
// ============================================================================

struct ReplicaSharedState {
    pending_promotion: Option<(PromoteReport, [u8; 16])>,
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
    /// Serializes `start()`, `stop()`, and `promote()` (NEVER acquired by the worker thread).
    lifecycle: Mutex<()>,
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
                pending_promotion: None,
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
            lifecycle: Mutex::new(()),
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
                pending_promotion: None,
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
            lifecycle: Mutex::new(()),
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
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut worker_slot = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.role != ReplicaRole::Standby || st.pending_promotion.is_some() {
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
        let handle = match thread::Builder::new()
            .name("rustsql-repl-rx".to_owned())
            .stack_size(REPL_THREAD_STACK_BYTES)
            .spawn(move || {
                me.run_standby_loop(cfg);
            }) {
            Ok(h) => h,
            Err(e) => {
                self.stop_flag.store(true, Ordering::Release);
                self.state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .running = false;
                return Err(SqlError::storage(format!(
                    "failed to spawn replica thread: {e}"
                )));
            }
        };
        *worker_slot = Some(handle);
        Ok(())
    }

    fn stop_locked(&self) {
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
        // Contract: zero lag when explicitly stopped or promoted; preserve on transient disconnect.
        self.metrics.set_lag_lsn(0);
        self.metrics.set_lag_us(0);
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.running = false;
    }

    /// Signals the standby receiver/applier thread to stop and joins it cleanly.
    pub fn stop(&self) {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.stop_locked();
    }

    /// Halts both `PersistentStore` (`L2`) and `WalCoordinator` (`L3`) in strict `L2 -> L3` order.
    fn halt_standby(&self, wal: &WalCoordinator, reason: &str) {
        {
            let mut cat = self.catalog.lock();
            if let Some(store) = cat.persistent_store_mut() {
                store.mark_halted(reason.to_owned());
            }
        }
        wal.complete_halt(Vec::new(), reason.to_owned());
    }

    /// Online promotion: stops the standby thread, checkpoints with `old_timeline_id`, resets
    /// `rustsql.wal` to `gen + 1` FIRST (since `WalHeader` has no `timeline_id`), then writes
    /// `new_timeline_id` onto Page 0 + `sync_all()`, clears `auto_inc`, transitions role to
    /// `Promoted`, and clears `super_read_only` + `read_only` (including `rustsql.auto.cnf`).
    pub fn promote(&self) -> Result<PromoteReport, SqlError> {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pending = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_promotion
            .clone();
        if let Some((report, timeline_id)) = pending {
            return self.finish_promotion(report, timeline_id);
        }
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
        self.stop_locked();

        let wal = self
            .catalog
            .wal_coordinator()
            .cloned()
            .ok_or_else(|| SqlError::storage("PROMOTE REPLICA requires a persistent WAL"))?;

        // Pre-check halt state & generation overflow BEFORE touching Page 0 or WAL.
        let (cur_gen, _, _, halted) = wal.wal_generation_and_synced_lsn();
        if halted {
            return Err(SqlError::from(StorageError::WalHalted(
                wal.halted_reason()
                    .unwrap_or_else(|| "WAL halted".to_owned()),
            )));
        }
        cur_gen
            .checked_add(1)
            .ok_or_else(|| SqlError::storage("WAL generation overflow"))?;

        // Strict lock order: L0 write -> L1.5 write -> WriteGate -> L2 -> (release L2) ->
        // recycle_for_promotion (L3 -> L4 -> L3 sequential!) -> L2 commit_timeline_fork.
        // Order: (1) checkpoint cleanly with old_tid, (2) reset rustsql.wal (WalHeader has no
        // timeline_id), (3) write new_tid onto Page 0 + sync_all(), (4) update wal timeline_id.
        // A crash between (2) and (3) leaves a completely valid old_tid DB ready to retry promote.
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
                let old_t = store.timeline_id();
                if let Err(err) = store.checkpoint_flush_replicated(applied_lsn, cur_gen) {
                    let reason = format!("promotion checkpoint failed: {err}");
                    store.mark_halted(reason.clone());
                    drop(cat);
                    wal.complete_halt(Vec::new(), reason);
                    return Err(SqlError::from(err));
                }
                let prev_opt = (old_t != [0u8; 16]).then_some(old_t);
                let new_t = crate::storage::format::generate_distinct_timeline_id(prev_opt);
                (old_t, new_t, applied_lsn)
            };
            let new_gen = match wal.recycle_for_promotion(old_tid, promoted_lsn) {
                Ok(g) => g,
                Err(err) => {
                    let reason = format!("promotion WAL reset failed: {err}");
                    self.halt_standby(&wal, &reason);
                    return Err(SqlError::from(err));
                }
            };
            {
                let mut cat = self.catalog.lock();
                let store = match cat.persistent_store_mut() {
                    Some(s) => s,
                    None => {
                        drop(cat);
                        wal.complete_halt(
                            Vec::new(),
                            "PROMOTE REPLICA lost persistent store".to_owned(),
                        );
                        return Err(SqlError::storage(
                            "PROMOTE REPLICA requires a persistent store",
                        ));
                    }
                };
                store.mark_wal_recycled();
                if let Err(err) = store.commit_timeline_fork(new_tid, promoted_lsn, new_gen) {
                    let reason = format!("promotion Page 0 timeline fork failed: {err}");
                    store.mark_halted(reason.clone());
                    drop(cat);
                    wal.complete_halt(Vec::new(), reason);
                    return Err(SqlError::from(err));
                }
            }
            wal.set_timeline_id(new_tid);
            (old_tid, new_tid, promoted_lsn, new_gen)
        };

        let report = PromoteReport {
            old_timeline_id: format_timeline_id_hex(old_tid).unwrap_or_else(|| "none".to_owned()),
            new_timeline_id: format_timeline_id_hex(new_tid).unwrap_or_else(|| "none".to_owned()),
            promoted_lsn,
            new_wal_generation: new_wal_gen,
        };
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_promotion = Some((report.clone(), new_tid));
        self.finish_promotion(report, new_tid)
    }

    fn finish_promotion(
        &self,
        report: PromoteReport,
        new_tid: [u8; 16],
    ) -> Result<PromoteReport, SqlError> {
        // A failed config write keeps the server read-only. Retrying PROMOTE
        // completes config cleanup without forking the WAL a second time.
        if let Some(dir) = self.catalog.data_dir() {
            forget_replica_state(dir);
        }
        self.catalog.clear_auto_inc();
        // The primary may have been an older build. The server is still read-only.
        self.catalog.rebuild_old_indexes()?;
        self.runtime_config.clear_for_promotion()?;
        self.metrics.set_is_replica(false);
        self.metrics.set_connected(false);
        self.metrics.set_lag_lsn(0);
        self.metrics.set_lag_us(0);
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.pending_promotion = None;
        st.role = ReplicaRole::Promoted;
        st.running = false;
        st.timeline_id = new_tid;
        st.wal_generation = report.new_wal_generation;
        st.last_error = None;
        Ok(report)
    }

    fn last_error(&self) -> Option<String> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.last_error.clone()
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
            Some(path) => match load_tls_client_config_with_ca_and_client_auth(
                path,
                cfg.tls_client_cert_path.as_deref(),
                cfg.tls_client_key_path.as_deref(),
            ) {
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
                    eprintln!("replication: stopped: {msg}");
                    self.set_last_error(Some(msg));
                    break;
                }
                Err(StandbySessionError::OtherBuild(msg)) => {
                    if self.last_error().as_ref() != Some(&msg) {
                        eprintln!("replication: cannot follow the primary yet: {msg}");
                        self.set_last_error(Some(msg));
                    }
                    if self.sleep_interruptible(Duration::from_millis(BACKOFF_MAX_MS)) {
                        break;
                    }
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

        // Validate replica_id and resolve primary address, trying every resolved SocketAddr
        // (avoids failing when `localhost` resolves `::1` before `127.0.0.1`).
        validate_replica_id(&cfg.replica_id)
            .map_err(|e| StandbySessionError::Fatal(format!("invalid replica_id: {e}")))?;
        let (host, _port) = split_host_port(&cfg.primary_addr)
            .map_err(|e| StandbySessionError::Fatal(format!("invalid --replica-of: {e}")))?;
        let addrs: Vec<SocketAddr> = cfg
            .primary_addr
            .to_socket_addrs()
            .map_err(|e| StandbySessionError::Transient(format!("resolve failed: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(StandbySessionError::Transient(
                "primary address resolved empty".into(),
            ));
        }
        let mut last_conn_err = None;
        let mut connected_tcp = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(s) => {
                    connected_tcp = Some(s);
                    break;
                }
                Err(e) => last_conn_err = Some(e),
            }
        }
        let tcp = connected_tcp.ok_or_else(|| {
            StandbySessionError::Transient(format!(
                "connect failed: {}",
                last_conn_err.map_or_else(|| "no reachable address".to_owned(), |e| e.to_string())
            ))
        })?;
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
        let (kind, payload) =
            read_frame_capped(&mut stream, MAX_HANDSHAKE_REPLY_BYTES, REPL_IO_TIMEOUT)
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
            let older = match ver < REPL_PROTO_VERSION {
                true => "primary",
                false => "replica",
            };
            return Err(StandbySessionError::OtherBuild(format!(
                "the primary and this replica are different builds of RustSQL: replication \
                 protocol {ver} on the primary, {REPL_PROTO_VERSION} here; upgrade the {older}"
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
        check_primary_build(&payload, &mut pos)?;
        if pos != payload.len() {
            return Err(StandbySessionError::Fatal(
                "ServerHello frame contains trailing bytes".into(),
            ));
        }
        if primary_tid != expected_tid {
            return Err(StandbySessionError::Fatal(format!(
                "timeline mismatch: primary has '{}', standby has '{}'",
                format_timeline_id_hex(primary_tid).unwrap_or_else(|| "none".to_owned()),
                format_timeline_id_hex(expected_tid).unwrap_or_else(|| "none".to_owned()),
            )));
        }
        // Known as soon as the primary answers, so a refusal below still shows the backlog.
        self.metrics
            .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
        // What we hold, for the primary to find in its own history.
        let data_dir = self.catalog.data_dir().map(Path::to_path_buf);
        let mut history = standby_history(&wal, data_dir.as_deref(), cur_gen, expected_tid)
            .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;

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
        put_history_claim(&mut auth, history);
        let sent = write_frame(&mut stream, FRAME_CLIENT_AUTH, &auth)
            .map_err(|e| StandbySessionError::Transient(format!("auth write failed: {e}")))?;
        self.metrics.add_bytes_sent(sent);

        // Read AuthOk / Error.
        let read_reply = |stream: &mut ReplStream| {
            let reply = read_frame_capped(stream, MAX_HANDSHAKE_REPLY_BYTES, REPL_IO_TIMEOUT)
                .map_err(|e| StandbySessionError::Transient(format!("auth reply failed: {e}")))?;
            self.metrics.add_bytes_received((5 + reply.1.len()) as u64);
            Ok(reply)
        };
        let (mut kind, mut payload) = read_reply(&mut stream)?;
        if kind == FRAME_SEND_PASSWORD {
            // The certificate of the primary was checked against `--replica-tls-ca`.
            if !stream.is_tls() {
                return Err(StandbySessionError::Fatal(
                    "the primary asked for the password over a connection without TLS".into(),
                ));
            }
            let sent = write_frame(&mut stream, FRAME_PASSWORD, cfg.password.as_bytes())
                .map_err(|e| StandbySessionError::Transient(format!("auth write failed: {e}")))?;
            self.metrics.add_bytes_sent(sent);
            (kind, payload) = read_reply(&mut stream)?;
        }
        if kind == FRAME_ERROR {
            return Err(match decode_repl_error_frame(&payload) {
                StandbySessionError::Transient(msg) if msg.contains("trailing bytes") => {
                    StandbySessionError::Fatal(format!(
                        "{msg}: the primary is older than this replica; upgrade the primary first"
                    ))
                }
                other => other,
            });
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
        let cp_bridge_lsn =
            take_u64(&payload, &mut pos).map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
        if pos != payload.len() {
            return Err(StandbySessionError::Fatal(
                "AuthOk frame contains trailing bytes".into(),
            ));
        }

        // The primary accepted our history: from here on this directory is its replica.
        record_history(data_dir.as_deref(), expected_tid, cur_gen, history);
        self.metrics.set_connected(true);
        self.metrics
            .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
        if applied_lsn >= primary_lsn {
            self.metrics.set_lag_us(0);
        }
        self.set_last_error(None);

        let mut fpi_logged_pages: HashSet<u32> = HashSet::new();
        let mut rx_buf: Vec<u8> = Vec::new();
        let mut pending_roll_gen: Option<u64> = None;
        let mut pending_tx: Vec<RawTxFrame> = Vec::new();
        let mut pending_tx_bytes = 0usize;
        let mut prev_lsn = applied_lsn;
        // Require explicit verified checkpoint-bridge confirmation from primary (never infer a
        // bridge merely from `primary_lsn == applied_lsn + 1`).
        let mut allow_cp_bridge = wal_len <= WAL_HEADER_SIZE as u64
            && cur_gen > 1
            && cp_bridge_lsn > 0
            && cp_bridge_lsn == applied_lsn.saturating_add(1);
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
                    let (Ok(_p_gen), Ok(p_lsn), Ok(server_ts_us)) = (
                        take_u64(&payload, &mut p),
                        take_u64(&payload, &mut p),
                        take_i64(&payload, &mut p),
                    ) else {
                        stream.shutdown();
                        return Err(StandbySessionError::Fatal(
                            "malformed FRAME_HEARTBEAT payload".into(),
                        ));
                    };
                    if p != payload.len() {
                        stream.shutdown();
                        return Err(StandbySessionError::Fatal(
                            "FRAME_HEARTBEAT contains trailing bytes".into(),
                        ));
                    }
                    primary_lsn = primary_lsn.max(p_lsn);
                    self.metrics
                        .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                    if applied_lsn >= primary_lsn {
                        self.metrics.set_lag_us(0);
                    } else {
                        let now_us = current_utc_datetime_us_precise();
                        self.metrics
                            .set_lag_us(clamped_lag_us(now_us, server_ts_us));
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

                    let next_gen = cur_gen.checked_add(1);
                    if let Some(target_gen) = pending_roll_gen {
                        if chunk_gen != target_gen {
                            stream.shutdown();
                            return Err(StandbySessionError::Fatal(format!(
                                "unexpected WAL chunk generation {chunk_gen} (expected {target_gen})"
                            )));
                        }
                    } else if next_gen == Some(chunk_gen)
                        && pending_tx.is_empty()
                        && rx_buf.is_empty()
                    {
                        pending_roll_gen = Some(chunk_gen);
                    } else if chunk_gen != cur_gen {
                        stream.shutdown();
                        return Err(StandbySessionError::Fatal(format!(
                            "unexpected WAL chunk generation {chunk_gen} (expected {cur_gen})"
                        )));
                    }

                    if rx_buf.len().saturating_add(chunk_bytes.len()) > MAX_STANDBY_RX_BUF_BYTES {
                        stream.shutdown();
                        return Err(StandbySessionError::Fatal(format!(
                            "standby rx_buf exceeded {MAX_STANDBY_RX_BUF_BYTES} bytes"
                        )));
                    }
                    rx_buf.extend_from_slice(chunk_bytes);

                    if let Some(target_gen) = pending_roll_gen {
                        // Validate the first frame's header/CRC and LSN monotonicity BEFORE
                        // checkpoint-flushing and recycling the local WAL to `target_gen`.
                        if rx_buf.is_empty() {
                            continue;
                        }
                        match scan_wal_frame(&rx_buf, 0, target_gen) {
                            WalFrameScan::Truncated => continue,
                            WalFrameScan::EndOfWal => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(format!(
                                    "unexpected zero-filled end-of-WAL padding mid-stream (gen {target_gen})"
                                )));
                            }
                            WalFrameScan::Corrupt(msg) => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(format!(
                                    "corrupt WAL frame in replication stream (gen {target_gen}): {msg}"
                                )));
                            }
                            WalFrameScan::Valid(frame) => {
                                let expected_next = prev_lsn.saturating_add(1);
                                if frame.lsn != expected_next
                                    && !(allow_cp_bridge && frame.lsn == prev_lsn.saturating_add(2))
                                {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "LSN monotonicity violation: expected {expected_next}, got {} (gen {target_gen})",
                                        frame.lsn
                                    )));
                                }
                            }
                        }

                        // Primary advanced past a checkpoint we had already synced before crashing
                        // prior to local WAL reset. Checkpoint-flush `rustsql.db` + Page 0 BEFORE
                        // resetting local `rustsql.wal` (strict `L1.5 write -> WriteGate -> L2`).
                        let _checkpoint_guard = self.catalog.checkpoint_gate().write();
                        let _write_guard = self.catalog.write_gate().acquire();
                        let flush_res: Result<(), StorageError> = {
                            let mut cat = self.catalog.lock();
                            match cat.persistent_store_mut() {
                                Some(store) => {
                                    store.checkpoint_flush_replicated(applied_lsn, target_gen)
                                }
                                None => Err(StorageError::CorruptWal(
                                    "standby requires persistent store".to_owned(),
                                )),
                            }
                        };
                        if let Err(e) = flush_res {
                            let reason = format!(
                                "standby checkpoint flush prior to WAL recycle failed: {e}"
                            );
                            self.halt_standby(&wal, &reason);
                            stream.shutdown();
                            return Err(StandbySessionError::Fatal(reason));
                        }
                        record_history(data_dir.as_deref(), expected_tid, target_gen, history);
                        if let Err(e) =
                            wal.finish_replicated_wal_recycle(target_gen, applied_lsn, expected_tid)
                        {
                            let reason = format!("standby WAL recycle failed: {e}");
                            self.halt_standby(&wal, &reason);
                            stream.shutdown();
                            return Err(StandbySessionError::Fatal(reason));
                        }
                        {
                            let mut cat = self.catalog.lock();
                            if let Some(store) = cat.persistent_store_mut() {
                                store.mark_wal_recycled();
                            }
                        }
                        fpi_logged_pages.clear();
                        cur_gen = target_gen;
                        pending_roll_gen = None;
                        self.state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .wal_generation = cur_gen;
                    }

                    // Parse all complete frames currently buffered for `cur_gen`. The complete
                    // transactions among them are applied together: one append, sync and publish.
                    let mut batch: Vec<ReplicatedTx> = Vec::new();
                    let mut scan_pos = 0usize;
                    loop {
                        if scan_pos >= rx_buf.len() {
                            break;
                        }
                        let frame = match scan_wal_frame(&rx_buf, scan_pos, cur_gen) {
                            WalFrameScan::Valid(f) => f,
                            WalFrameScan::Truncated => break,
                            WalFrameScan::EndOfWal => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(format!(
                                    "unexpected zero-filled end-of-WAL padding mid-stream (gen {cur_gen})"
                                )));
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
                                if frame.tx_id == 0 {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "FpiPage frame has tx_id=0".into(),
                                    ));
                                }
                                if pending_tx.len() >= MAX_PENDING_TX_FRAMES
                                    || pending_tx_bytes.saturating_add(frame_payload.len())
                                        > MAX_PENDING_TX_BYTES
                                {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "replicated pending transaction exceeded frame/byte cap"
                                            .into(),
                                    ));
                                }
                                pending_tx_bytes =
                                    pending_tx_bytes.saturating_add(frame_payload.len());
                                pending_tx.push(RawTxFrame {
                                    lsn: frame.lsn,
                                    tx_id: frame.tx_id,
                                    page_id: frame.page_id,
                                    is_fpi: true,
                                    data: frame_payload.to_vec(),
                                });
                            }
                            WalFrameKind::PageDelta => {
                                if frame.tx_id == 0 {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "PageDelta frame has tx_id=0".into(),
                                    ));
                                }
                                if pending_tx.len() >= MAX_PENDING_TX_FRAMES
                                    || pending_tx_bytes.saturating_add(frame_payload.len())
                                        > MAX_PENDING_TX_BYTES
                                {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "replicated pending transaction exceeded frame/byte cap"
                                            .into(),
                                    ));
                                }
                                pending_tx_bytes =
                                    pending_tx_bytes.saturating_add(frame_payload.len());
                                pending_tx.push(RawTxFrame {
                                    lsn: frame.lsn,
                                    tx_id: frame.tx_id,
                                    page_id: frame.page_id,
                                    is_fpi: false,
                                    data: frame_payload.to_vec(),
                                });
                            }
                            WalFrameKind::CommitTimed => {
                                if frame.tx_id == 0 || frame.page_id != 0 {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "invalid CommitTimed frame header (tx_id={}, page_id={})",
                                        frame.tx_id, frame.page_id
                                    )));
                                }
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
                                pending_tx_bytes = 0;
                                batch.push(ReplicatedTx {
                                    frames: std::mem::take(&mut pending_tx),
                                    commit_lsn: frame.lsn,
                                    commit_tx_id: frame.tx_id,
                                    commit_ts_us: Some(commit_ts_us),
                                });
                            }
                            WalFrameKind::Commit => {
                                if frame.tx_id == 0 || frame.page_id != 0 {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "invalid Commit frame header (tx_id={}, page_id={})",
                                        frame.tx_id, frame.page_id
                                    )));
                                }
                                if expected_tid != [0u8; 16] {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(
                                        "untimelined Commit frame received on timelined standby"
                                            .into(),
                                    ));
                                }
                                received_lsn = frame.lsn;
                                self.metrics.set_received_lsn(received_lsn);
                                pending_tx_bytes = 0;
                                batch.push(ReplicatedTx {
                                    frames: std::mem::take(&mut pending_tx),
                                    commit_lsn: frame.lsn,
                                    commit_tx_id: frame.tx_id,
                                    commit_ts_us: None,
                                });
                            }
                            WalFrameKind::Checkpoint => {
                                if frame.tx_id != 0 || frame.page_id != 0 {
                                    stream.shutdown();
                                    return Err(StandbySessionError::Fatal(format!(
                                        "invalid Checkpoint frame header (tx_id={}, page_id={})",
                                        frame.tx_id, frame.page_id
                                    )));
                                }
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
                                self.apply_batch(
                                    &wal,
                                    cur_gen,
                                    &mut batch,
                                    expected_tid,
                                    &mut fpi_logged_pages,
                                    (&mut applied_lsn, &mut primary_lsn, &mut history),
                                )?;
                                let next_gen = cur_gen.checked_add(1).ok_or_else(|| {
                                    StandbySessionError::Fatal("WAL generation overflow".into())
                                })?;
                                record_history(
                                    data_dir.as_deref(),
                                    expected_tid,
                                    next_gen,
                                    history,
                                );
                                self.apply_checkpoint(
                                    &wal,
                                    cur_gen,
                                    frame.lsn,
                                    applied_lsn,
                                    expected_tid,
                                )
                                .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
                                fpi_logged_pages.clear();
                                cur_gen = next_gen;
                                applied_lsn = frame.lsn;
                                self.state
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .wal_generation = cur_gen;
                                primary_lsn = primary_lsn.max(applied_lsn);
                                self.metrics.set_applied_lsn(applied_lsn);
                                self.metrics
                                    .set_lag_lsn(primary_lsn.saturating_sub(applied_lsn));
                                if applied_lsn >= primary_lsn {
                                    self.metrics.set_lag_us(0);
                                }
                            }
                            WalFrameKind::Rollback => {
                                stream.shutdown();
                                return Err(StandbySessionError::Fatal(
                                    "unexpected Rollback frame in primary synced WAL stream".into(),
                                ));
                            }
                        }

                        scan_pos += frame.total_len;
                        if pending_tx.is_empty() && self.stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    self.apply_batch(
                        &wal,
                        cur_gen,
                        &mut batch,
                        expected_tid,
                        &mut fpi_logged_pages,
                        (&mut applied_lsn, &mut primary_lsn, &mut history),
                    )?;
                    if pending_tx.is_empty() && self.stop_flag.load(Ordering::Acquire) {
                        stream.shutdown();
                        return Ok(());
                    }
                    if scan_pos > 0 {
                        rx_buf.drain(..scan_pos);
                    }
                    // Report cumulative progress once per chunk to keep the reverse
                    // TCP stream bounded during catch-up.
                    let _ = send_ack(
                        &mut stream,
                        cur_gen,
                        received_lsn,
                        applied_lsn,
                        &self.metrics,
                    );
                }
                _ => {}
            }
        }
    }

    /// Applies the buffered transactions and records how far that got. Empties `batch`.
    fn apply_batch(
        &self,
        wal: &WalCoordinator,
        wal_gen: u64,
        batch: &mut Vec<ReplicatedTx>,
        timeline_id: [u8; 16],
        fpi_logged_pages: &mut HashSet<u32>,
        (applied_lsn, primary_lsn, history): (&mut u64, &mut u64, &mut HistoryPoint),
    ) -> Result<(), StandbySessionError> {
        let Some(last) = batch.last() else {
            return Ok(());
        };
        let (commit_lsn, commit_ts_us) = (last.commit_lsn, last.commit_ts_us);
        self.apply_transactions(
            wal,
            wal_gen,
            std::mem::take(batch),
            timeline_id,
            fpi_logged_pages,
        )
        .map_err(|e| StandbySessionError::Fatal(e.to_string()))?;
        *applied_lsn = commit_lsn;
        *primary_lsn = (*primary_lsn).max(commit_lsn);
        self.metrics.set_applied_lsn(commit_lsn);
        self.metrics
            .set_lag_lsn(primary_lsn.saturating_sub(commit_lsn));
        if commit_lsn >= *primary_lsn {
            self.metrics.set_lag_us(0);
        } else if let Some(ts_us) = commit_ts_us {
            let now_us = current_utc_datetime_us_precise();
            self.metrics.set_lag_us(clamped_lag_us(now_us, ts_us));
        }
        if let Some(ts_us) = commit_ts_us {
            *history = HistoryPoint::Commit {
                lsn: commit_lsn,
                ts_us,
            };
        }
        Ok(())
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)] // The shape the unit tests drive one commit with.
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
        let tx = ReplicatedTx {
            frames,
            commit_lsn,
            commit_tx_id,
            commit_ts_us,
        };
        self.apply_transactions(wal, wal_gen, vec![tx], timeline_id, fpi_logged_pages)
    }

    /// Makes `txs` (in commit order) durable in the local WAL with one sync and publishes them
    /// together. Returns the new WAL length.
    fn apply_transactions(
        &self,
        wal: &WalCoordinator,
        wal_gen: u64,
        txs: Vec<ReplicatedTx>,
        timeline_id: [u8; 16],
        fpi_logged_pages: &mut HashSet<u32>,
    ) -> Result<u64, StorageError> {
        let Some(last) = txs.last() else {
            return Ok(wal.wal_len());
        };
        let (commit_lsn, commit_ts_us) = (last.commit_lsn, last.commit_ts_us);
        let commits = txs.len() as u64;
        // 1. Collect page IDs that need base images from Pager (only if any PageDelta is present).
        let mut need_base: HashSet<u32> = HashSet::new();
        let mut saw_fpi: HashSet<u32> = HashSet::new();
        // They are written here with one sync, however the primary wrote them.
        let batch_first = txs
            .first()
            .map(|tx| tx.frames.first().map_or(tx.commit_lsn, |f| f.lsn));
        let batch = Batch {
            first: batch_first.unwrap_or(commit_lsn),
            last: commit_lsn,
            until_us: commit_ts_us.unwrap_or(0),
        };
        let is_marker = |f: &RawTxFrame| !f.is_fpi && batch_of_marker(&f.data, f.lsn).is_some();
        for tx in &txs {
            for f in &tx.frames {
                if f.tx_id != tx.commit_tx_id {
                    return Err(StorageError::CorruptWal(format!(
                        "mismatched tx_id inside replicated commit (expected {}, got {})",
                        tx.commit_tx_id, f.tx_id
                    )));
                }
                if f.is_fpi {
                    saw_fpi.insert(f.page_id);
                } else if !saw_fpi.contains(&f.page_id) {
                    need_base.insert(f.page_id);
                }
            }
        }

        // Brief L2 read to get current `total_pages` and copy base pages ONLY if needed (zero
        // locks during delta apply/verify).
        let mut base_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
        let current_total_pages = {
            let mut cat = self.catalog.lock();
            let store = cat.persistent_store_mut().ok_or_else(|| {
                StorageError::CorruptWal("standby requires persistent store".to_owned())
            })?;
            let total = store.total_pages();
            for pid in need_base {
                let img = store.read_page_raw_for_replica(pid)?;
                base_pages.insert(pid, img);
            }
            total
        }; // L2 released!

        // 2. Reconstruct & verify every 8 KiB page image outside ALL locks, re-encoding the first
        //    touch of every page in this local WAL generation as a full 8 KiB FPI (prevents
        //    double-crash PageDelta CRC32 corruption on `wal::recover_with_expected_timeline`).
        let mut latest: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
        let mut decoded_new_sb: Option<Superblock> = None;
        let mut reencoded = Vec::new();
        let mut newly_fpi: HashSet<u32> = HashSet::new();
        let mut fpi_count = 0u64;
        let mut delta_count = 0u64;
        let mut next_tx_id_floor = 0u64;
        for tx in txs {
            for f in tx.frames {
                if is_marker(&f) {
                    encode_batch_marker_frame(
                        &mut reencoded,
                        wal_gen,
                        f.lsn,
                        f.tx_id,
                        f.page_id,
                        batch,
                    );
                    continue;
                }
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
                    if f.page_id != 0 {
                        verify_page(&boxed, f.page_id)?;
                    }
                    boxed
                } else {
                    let mut base = latest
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
                if f.page_id == 0 {
                    let (sb, _hdr) = Superblock::decode_without_size_check(&full_page)?;
                    decoded_new_sb = Some(sb);
                }
                let need_fpi =
                    !fpi_logged_pages.contains(&f.page_id) && newly_fpi.insert(f.page_id);
                if need_fpi || f.is_fpi {
                    encode_fpi_frame(
                        &mut reencoded,
                        wal_gen,
                        f.lsn,
                        f.tx_id,
                        f.page_id,
                        full_page.as_ref(),
                    );
                    fpi_count += 1;
                } else {
                    encode_page_delta_frame(
                        &mut reencoded,
                        wal_gen,
                        f.lsn,
                        f.tx_id,
                        f.page_id,
                        &f.data,
                    );
                    delta_count += 1;
                }
                latest.insert(f.page_id, full_page);
            }
            if let Some(ts_us) = tx.commit_ts_us {
                encode_commit_timed_with_timeline_frame(
                    &mut reencoded,
                    wal_gen,
                    tx.commit_lsn,
                    tx.commit_tx_id,
                    ts_us,
                    timeline_id,
                );
            } else {
                encode_commit_frame(&mut reencoded, wal_gen, tx.commit_lsn, tx.commit_tx_id);
            }
            next_tx_id_floor = next_tx_id_floor.max(tx.commit_tx_id.saturating_add(1));
        }

        // Validate every non-zero page_id against effective `total_pages` BEFORE writing local WAL!
        let effective_total_pages = decoded_new_sb.map_or(current_total_pages, |sb| sb.total_pages);
        for &page_id in latest.keys() {
            if page_id != 0 && (page_id == INVALID_PAGE_ID || page_id >= effective_total_pages) {
                return Err(StorageError::CorruptWal(format!(
                    "replicated page_id {page_id} exceeds effective superblock total_pages {effective_total_pages}"
                )));
            }
        }

        // 3. Append & fsync under `L4` ONLY (zero L0/L2/L3 held!).
        let new_wal_len = match wal.append_replicated_frames_and_sync(&reencoded) {
            Ok(len) => len,
            Err(err) => {
                if wal.is_halted() {
                    let reason = wal.halted_reason().unwrap_or_else(|| err.to_string());
                    let mut cat = self.catalog.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        store.mark_halted(reason);
                    }
                }
                return Err(err);
            }
        };
        for pid in newly_fpi {
            fpi_logged_pages.insert(pid);
        }

        // Prepare batch for Pager publish (separate Page 0 superblock from data pages >= 1).
        let new_page0 = latest.remove(&0);
        let new_sb = decoded_new_sb;
        let mut data_pages: Vec<(u32, Box<[u8; PAGE_SIZE]>)> = latest.into_iter().collect();
        data_pages.sort_unstable_by_key(|(pid, _)| *pid);

        // 4. In-memory publish (`L0 try_write_timeout -> L2 -> L3`, microseconds!).
        //    Once WAL `fsync` succeeded, NEVER abort on `stop_flag`: escalate to blocking
        //    `schema_lock().write()` so the durable tx is ALWAYS published before exiting.
        let l0_guard = loop {
            if let Some(g) = self
                .catalog
                .schema_lock()
                .try_write_timeout(Duration::from_millis(25))
            {
                break g;
            }
            if self.stop_flag.load(Ordering::Acquire) {
                break self.catalog.schema_lock().write();
            }
        };
        let (catalog_touched, new_stats, needs_dirty) = {
            let mut cat = self.catalog.lock();
            let store = match cat.persistent_store_mut() {
                Some(s) => s,
                None => {
                    let reason = "standby lost persistent store after WAL sync".to_owned();
                    drop(cat);
                    wal.complete_halt(Vec::new(), reason.clone());
                    return Err(StorageError::WalHalted(reason));
                }
            };
            let touched = match store.apply_replicated_batch(data_pages, new_sb, new_page0) {
                Ok(t) => t,
                Err(err) => {
                    let reason = format!("standby apply_replicated_batch failed: {err}");
                    store.mark_halted(reason.clone());
                    drop(cat);
                    wal.complete_halt(Vec::new(), reason.clone());
                    return Err(StorageError::WalHalted(reason));
                }
            };
            let dirty = store.needs_dirty_flush();
            let stats = if touched {
                Some(cat.all_table_stats_arc())
            } else {
                None
            };
            (touched, stats, dirty)
        };
        wal.advance_replicated_state(crate::storage::tx::ReplicatedCommitState {
            commits,
            commit_lsn,
            next_tx_id_floor,
            wal_len: new_wal_len,
            commit_ts_us,
            timeline_id,
            fpi_frames: fpi_count,
            delta_frames: delta_count,
            bytes_written: reencoded.len() as u64,
        });
        // Keep schema/stats/auto_inc publication strictly inside `L0 write`.
        if catalog_touched {
            self.catalog.bump_schema_version();
            if let Some(stats) = new_stats {
                self.catalog.replace_stats_cache(stats);
            }
            self.catalog.clear_auto_inc();
        }
        drop(l0_guard);

        // 5. Mid-generation dirty pressure (>= 75%): flush dirty data pages ONLY (no synthetic
        //    LSNs, no WAL recycle, no Page 0 mutation!).
        if needs_dirty {
            let _l15 = self.catalog.checkpoint_gate().write();
            let mut cat = self.catalog.lock();
            if let Some(store) = cat.persistent_store_mut()
                && let Err(err) = store.flush_dirty_data_pages_only()
            {
                let reason = format!("standby dirty page flush failed: {err}");
                store.mark_halted(reason.clone());
                drop(cat);
                wal.complete_halt(Vec::new(), reason.clone());
                return Err(StorageError::WalHalted(reason));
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
        // Keep hot backup fences outside the entire checkpoint/recycle operation.
        let _checkpoint_guard = self.catalog.checkpoint_gate().write();
        let _write_guard = self.catalog.write_gate().acquire();
        // 1. Persist the replicated Checkpoint frame with L4 as the leaf at cp_frame_lsn so every
        //    crash point recovers `synced_lsn == cp_frame_lsn` (exact `prev_lsn + 1` resume).
        if let Err(err) = wal.append_replicated_checkpoint_and_sync(
            wal_gen,
            cp_frame_lsn,
            applied_lsn,
            timeline_id,
        ) {
            let reason = format!("standby checkpoint WAL append failed: {err}");
            self.halt_standby(wal, &reason);
            return Err(err);
        }
        // 2. Checkpoint flush `rustsql.db` + Page 0 (`checkpoint_lsn = cp_frame_lsn`) + sync_all()
        //    under `L1.5 write -> WriteGate -> L2`.
        {
            let mut cat = self.catalog.lock();
            let store = match cat.persistent_store_mut() {
                Some(s) => s,
                None => {
                    let reason = "standby requires persistent store for checkpoint".to_owned();
                    drop(cat);
                    wal.complete_halt(Vec::new(), reason.clone());
                    return Err(StorageError::WalHalted(reason));
                }
            };
            if let Err(err) = store.checkpoint_flush_replicated(cp_frame_lsn, new_gen) {
                let reason = format!("standby checkpoint_flush_replicated failed: {err}");
                store.mark_halted(reason.clone());
                drop(cat);
                wal.complete_halt(Vec::new(), reason.clone());
                return Err(StorageError::WalHalted(reason));
            }
        }
        // 3. Recycle local `rustsql.wal` to `new_gen` under `L4`, then update `L3` (never nested!).
        if let Err(err) = wal.finish_replicated_wal_recycle(new_gen, cp_frame_lsn, timeline_id) {
            let reason = format!("standby finish_replicated_wal_recycle failed: {err}");
            self.halt_standby(wal, &reason);
            return Err(err);
        }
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
    claim: Option<HistoryPoint>,
}

/// One complete transaction buffered from the primary's stream.
struct ReplicatedTx {
    frames: Vec<RawTxFrame>,
    commit_lsn: u64,
    commit_tx_id: u64,
    commit_ts_us: Option<i64>,
}

/// After the timeline fork: the replica marker (already stale, as it names the old timeline) and
/// any WAL retained under that timeline no longer apply.
fn forget_replica_state(data_dir: &Path) {
    if let Err(err) = remove_standby_marker(data_dir).and_then(|()| replwal::reset(data_dir)) {
        eprintln!("replication: promotion could not remove replica state: {err}");
    }
}

/// What the standby holds: its last applied commit from the local WAL, else (the WAL was just
/// recycled, or never written) what its marker recorded for this generation.
fn standby_history(
    wal: &WalCoordinator,
    data_dir: Option<&Path>,
    wal_gen: u64,
    timeline_id: [u8; 16],
) -> Result<HistoryPoint, StorageError> {
    if let Some((lsn, ts_us)) = wal.last_active_commit()? {
        return Ok(HistoryPoint::Commit { lsn, ts_us });
    }
    let Some(data_dir) = data_dir else {
        return Ok(HistoryPoint::Unknown);
    };
    Ok(read_standby_marker(data_dir)?
        .filter(|m| m.timeline_id == timeline_id && m.wal_generation == wal_gen)
        .map_or(HistoryPoint::Unknown, |m| m.history))
}

/// Marks `data_dir` as a replica and notes what it holds as of WAL generation `wal_gen`.
fn record_history(
    data_dir: Option<&Path>,
    timeline_id: [u8; 16],
    wal_gen: u64,
    history: HistoryPoint,
) {
    let Some(data_dir) = data_dir else { return };
    let marker = StandbyMarker {
        timeline_id,
        wal_generation: wal_gen,
        history,
    };
    if let Err(err) = write_standby_marker(data_dir, &marker) {
        eprintln!("replication: could not update the replica marker: {err}");
    }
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
    /// Goes away once the other side is upgraded.
    OtherBuild(String),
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
        | ReplErrorCode::Halted
        | ReplErrorCode::HistoryDiverged => StandbySessionError::Fatal(full),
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
    use crate::storage::wal::{
        FileWalStore, WalHeader, WalStore, check_log_present, recover_with_expected_timeline,
    };

    let dir = data_dir.as_ref();
    // Checked before anything is opened: on any other directory, change nothing.
    if !is_standby_dir(dir).map_err(SqlError::from)? {
        return Err(SqlError::storage(format!(
            "'{}' is not a replica (standby) data directory, so there is nothing to promote and nothing was changed. A replica is created by `rustsql replica-init`. One set up by an older version is marked once this version has attached it to its primary; if the primary is gone, start it with `rustsql serve --replica-of <HOST:PORT>` and run PROMOTE REPLICA",
            dir.display()
        )));
    }
    let mut page_store = FilePageStore::open(dir).map_err(SqlError::from)?;
    let settings = crate::runtime_config::OfflinePromotionSettings::load(dir)?;
    check_log_present(dir).map_err(SqlError::from)?;
    let mut wal_store = FileWalStore::open(dir).map_err(SqlError::from)?;

    let report = recover_with_expected_timeline(&mut page_store, &mut wal_store, None)
        .map_err(SqlError::from)?;
    let mut page0 = Box::new([0u8; PAGE_SIZE]);
    page_store
        .read_page(0, &mut page0)
        .map_err(SqlError::from)?;
    let (mut sb, hdr) = Superblock::decode_without_size_check(&page0).map_err(SqlError::from)?;
    crate::storage::check_not_behind(dir, &sb, report.last_lsn, Some(report.wal_generation))
        .map_err(SqlError::from)?;
    let promoted_lsn = report.last_lsn.max(sb.checkpoint_lsn).max(hdr.lsn);
    // Pre-check WAL generation overflow BEFORE modifying Page 0 or WAL.
    let new_wal_gen = report
        .wal_generation
        .checked_add(1)
        .ok_or_else(|| SqlError::storage("WAL generation overflow"))?;
    let old_tid = sb.timeline_id;
    let prev_opt = (old_tid != [0u8; 16]).then_some(old_tid);
    let new_tid = crate::storage::format::generate_distinct_timeline_id(prev_opt);

    // Order (since `WalHeader` has no `timeline_id` field):
    // 1. Persist `promoted_lsn` onto Page 0 with `old_tid` first + `sync_all()`.
    // 2. Reset `rustsql.wal` to empty 32-byte header at `new_wal_gen` + `sync_all()`.
    // 3. Write `new_tid` onto Page 0 (`generation += 1`) + `sync_all()`.
    // A crash between (2) and (3) leaves a valid `old_tid` DB at `promoted_lsn` ready to retry.
    if promoted_lsn > sb.checkpoint_lsn {
        sb.checkpoint_lsn = promoted_lsn;
        sb.generation = sb.generation.saturating_add(1);
        let cp_page0 = sb.encode_page();
        page_store
            .write_page(0, &cp_page0)
            .map_err(SqlError::from)?;
        page_store.sync_all().map_err(SqlError::from)?;
    }
    wal_store
        .reset(&WalHeader::new(new_wal_gen).encode())
        .map_err(SqlError::from)?;

    sb.timeline_id = new_tid;
    sb.log_generation = new_wal_gen;
    // The accounts of a standby are its own, and it has none before its first start.
    sb.has_accounts =
        dir.join("rustsql.auth").exists() || crate::storage::standby::had_accounts(dir);
    sb.generation = sb.generation.saturating_add(1);
    let new_page0 = sb.encode_page();
    page_store
        .write_page(0, &new_page0)
        .map_err(SqlError::from)?;
    page_store.sync_all().map_err(SqlError::from)?;
    forget_replica_state(dir);
    let report = PromoteReport {
        old_timeline_id: format_timeline_id_hex(old_tid).unwrap_or_else(|| "none".to_owned()),
        new_timeline_id: format_timeline_id_hex(new_tid).unwrap_or_else(|| "none".to_owned()),
        promoted_lsn,
        new_wal_generation: new_wal_gen,
    };
    settings.publish(dir).map_err(|err| {
        SqlError::storage(format!(
            "Promotion committed timeline {} at WAL generation {}, but could not clear persisted read-only settings: {}. Start without --replica-of and clear the read-only settings as an administrator.",
            report.new_timeline_id, report.new_wal_generation, err.message
        ))
    })?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::server::ServerConfig;
    use crate::storage::format::{PageHeader, PageType, stamp_page_lsn_and_checksum};
    use crate::storage::pager::MemPageStore;
    use crate::storage::tx::{DEFAULT_CHECKPOINT_WAL_BYTES, WriteGate};
    use crate::storage::wal::{MemWalStore, WalStore};
    use crate::storage::{PersistentStore, PersistentStoreConfig};

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        // 170 * 3 = 510 bytes, followed by a 3-byte char spanning bytes 510..513.
        let mut s = "€".repeat(171);
        assert_eq!(s.len(), 513);
        let t = truncate_utf8(&s, 512);
        assert_eq!(t.len(), 510);
        assert!(std::str::from_utf8(t.as_bytes()).is_ok());

        // 4-byte emoji spanning bytes 510..514.
        s.truncate(510);
        s.push('🦀');
        assert_eq!(s.len(), 514);
        assert_eq!(truncate_utf8(&s, 512).len(), 510);
    }

    /// The host with the most connections loses its oldest one, not a replica somewhere else.
    #[test]
    fn a_full_house_of_pending_logins_keeps_other_hosts() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let logins = PendingLogins::new(3);
        let connect = |id: u64, host: u8| {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, host));
            let place = logins.enter(id, peer, &server).unwrap();
            thread::spawn(move || {
                let _place = place;
                server.read(&mut [0])
            });
            client
        };
        let inside = || -> Vec<u64> { logins.open.lock().unwrap().keys().copied().collect() };
        let _replica = connect(1, 1);
        let _strangers: Vec<_> = (2..8).map(|id| connect(id, 2)).collect();
        assert_eq!(inside(), [1, 6, 7]);
        let _others = [connect(8, 3), connect(9, 4)];
        assert_eq!(inside(), [7, 8, 9], "one of each host: the oldest goes");
    }

    #[test]
    fn validate_replica_id_and_clamped_lag_us() {
        assert!(validate_replica_id("").is_err());
        assert!(validate_replica_id(&"a".repeat(129)).is_err());
        assert!(validate_replica_id("bad\nid").is_err());
        assert!(validate_replica_id("bad\x00id").is_err());
        assert!(validate_replica_id("good-replica_1").is_ok());
        assert!(validate_replica_id(&"a".repeat(128)).is_ok());

        assert_eq!(clamped_lag_us(1000, 0), 0);
        assert_eq!(clamped_lag_us(1000, 2000), 0);
        assert_eq!(clamped_lag_us(2500, 2000), 500);
        assert_eq!(clamped_lag_us(i64::MAX, 1), MAX_CLAMPED_LAG_US);
    }

    struct FaultWalStore {
        inner: MemWalStore,
        fail_sync: Arc<AtomicBool>,
        fail_truncate: Arc<AtomicBool>,
    }

    impl WalStore for FaultWalStore {
        fn len(&self) -> Result<u64, StorageError> {
            self.inner.len()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_at(offset, buf)
        }
        fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
            if self.fail_truncate.load(Ordering::Acquire) {
                return Err(StorageError::Io(io::Error::other("injected append fault")));
            }
            self.inner.append(bytes)
        }
        fn sync_data(&mut self) -> Result<(), StorageError> {
            if self.fail_sync.load(Ordering::Acquire) {
                return Err(StorageError::Io(io::Error::other(
                    "injected sync_data fault",
                )));
            }
            self.inner.sync_data()
        }
        fn sync_all(&mut self) -> Result<(), StorageError> {
            self.inner.sync_all()
        }
        fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
            if self.fail_truncate.load(Ordering::Acquire) {
                return Err(StorageError::Io(io::Error::other(
                    "injected truncate fault",
                )));
            }
            self.inner.truncate(new_len)
        }
        fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
            self.inner.reset(header)
        }
    }

    #[test]
    fn standby_wal_sync_and_rollback_failures_halt_coordinator() {
        use crate::storage::wal::WalHeader;
        let fail_sync = Arc::new(AtomicBool::new(false));
        let fail_truncate = Arc::new(AtomicBool::new(false));
        let mut inner = MemWalStore::new();
        inner.reset(&WalHeader::new(1).encode()).unwrap();
        let wal = WalCoordinator::new(
            Box::new(FaultWalStore {
                inner,
                fail_sync: Arc::clone(&fail_sync),
                fail_truncate: Arc::clone(&fail_truncate),
            }),
            Arc::new(WriteGate::new()),
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        );

        fail_sync.store(true, Ordering::Release);
        let err = wal
            .append_replicated_frames_and_sync(b"frame")
            .expect_err("sync_data failure must halt");
        assert!(matches!(err, StorageError::WalHalted(_)), "{err}");
        assert!(wal.is_halted());

        // Also test failed rollback on append failure.
        let fail_sync2 = Arc::new(AtomicBool::new(false));
        let fail_truncate2 = Arc::new(AtomicBool::new(true));
        let mut inner2 = MemWalStore::new();
        inner2.reset(&WalHeader::new(1).encode()).unwrap();
        let wal2 = WalCoordinator::new(
            Box::new(FaultWalStore {
                inner: inner2,
                fail_sync: fail_sync2,
                fail_truncate: fail_truncate2,
            }),
            Arc::new(WriteGate::new()),
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        );
        let err2 = wal2
            .append_replicated_frames_and_sync(b"frame")
            .expect_err("rollback failure must halt");
        assert!(matches!(err2, StorageError::WalHalted(_)), "{err2}");
        assert!(wal2.is_halted());
    }

    #[test]
    fn apply_complete_tx_escalates_l0_after_wal_fsync_and_rejects_oob_page() {
        let ps = Box::new(MemPageStore::new());
        let ws = Box::new(MemWalStore::new());
        let (store, _) = PersistentStore::open_with_stores(
            ps,
            ws,
            PersistentStoreConfig {
                standby_mode: true,
                ..PersistentStoreConfig::default()
            },
        )
        .unwrap();
        let tid = store.timeline_id();
        let wal = store.wal_coordinator();
        let catalog = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        let rt = RuntimeConfig::from_server_config(
            &ServerConfig::new(0, "root", "pw", "app"),
            None,
            None,
        )
        .unwrap();
        let cfg = ReplicaConfig::new("127.0.0.1:1", "root", "pw");
        let ctrl = ReplicaController::standby(cfg, catalog.clone(), rt);

        // 1. Out-of-bounds page_id must fail BEFORE writing anything to local WAL!
        let mut oob_page = [0u8; PAGE_SIZE];
        PageHeader::new(PageType::BTreeLeaf, 9999).encode(&mut oob_page);
        stamp_page_lsn_and_checksum(&mut oob_page, 1);
        let mut fpi_set = HashSet::new();
        let oob_err = ctrl
            .apply_complete_tx(
                &wal,
                1,
                vec![RawTxFrame {
                    lsn: 1,
                    tx_id: 1,
                    page_id: 9999,
                    is_fpi: true,
                    data: oob_page.to_vec(),
                }],
                2,
                1,
                None,
                tid,
                &mut fpi_set,
            )
            .expect_err("oob page_id must fail");
        assert!(oob_err.to_string().contains("total_pages"), "{oob_err}");
        assert_eq!(wal.wal_len(), WAL_HEADER_SIZE as u64);

        // 2. Hold L0 read lock while calling apply_complete_tx with a valid Page 0 FPI.
        //    Once WAL fsync completes, set stop_flag = true BEFORE releasing L0 read lock.
        //    apply_complete_tx MUST escalate to blocking L0 write and publish (NEVER abort)!
        let mut p0_sb = {
            let cat = catalog.lock();
            *cat.persistent_store().unwrap().pager().superblock()
        };
        p0_sb.generation = p0_sb.generation.saturating_add(1);
        let p0_bytes = p0_sb.encode_page_with_lsn(2);
        let l0_read = catalog.schema_lock().read();
        let ctrl_w = Arc::clone(&ctrl);
        let wal_w = Arc::clone(&wal);
        let worker = thread::spawn(move || {
            let mut fpis = HashSet::new();
            ctrl_w.apply_complete_tx(
                &wal_w,
                1,
                vec![RawTxFrame {
                    lsn: 1,
                    tx_id: 1,
                    page_id: 0,
                    is_fpi: true,
                    data: p0_bytes.to_vec(),
                }],
                2,
                1,
                None,
                tid,
                &mut fpis,
            )
        });
        // Wait until WAL fsync has landed on local WAL (synced_lsn still 0 because L0 is held).
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(WalReplicaRead::ActiveData { .. }) =
                wal.read_replica_source(1, WAL_HEADER_SIZE as u64, 64)
            {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(wal.synced_lsn(), 0);
        // Raise stop_flag while worker is waiting on L0 write!
        ctrl.stop_flag.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(60));
        drop(l0_read);
        let new_wal_len = worker
            .join()
            .unwrap()
            .expect("apply_complete_tx MUST NOT abort after WAL fsync");
        assert!(new_wal_len > WAL_HEADER_SIZE as u64);
        assert_eq!(wal.synced_lsn(), 2);
        assert_eq!(
            catalog
                .lock()
                .persistent_store()
                .unwrap()
                .pager()
                .superblock()
                .generation,
            p0_sb.generation
        );
    }
}
