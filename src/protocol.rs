use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::{ServerConfig as RustlsServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::auth::{AccountStore, CancelRegistry, ClientCertInfo};
use crate::binary_proto::{
    COM_RESET_CONNECTION, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET,
    COM_STMT_SEND_LONG_DATA, PreparedStmtStore, decode_stmt_execute_full,
    extract_peer_client_cert_info, write_binary_resultset, write_stmt_prepare_response,
};
use crate::catalog::SharedCatalog;
use crate::collation::Collation;
use crate::error::SqlError;
use crate::exec::bind_param_types;
use crate::log;
use crate::observability::{
    ObservabilityRegistry, QueryEvent, SimpleCommand, classify_sql_statement,
};
use crate::row_stream::{ResultFormat, RowStream};
use crate::session::{SERVER_VERSION, Session, SessionConfig, WireQueryOutput};
use crate::storage::WireTextRowBatch;
use crate::types::{ColumnMeta, ColumnType, QueryOutput, Value, lob_max_bytes};

/// Block O: records one finished statement into the server registry + session counters.
/// Shared by `COM_QUERY` and `COM_STMT_EXECUTE` instrumentation.
#[allow(clippy::too_many_arguments)]
fn record_query_observability(
    observability: &ObservabilityRegistry,
    session: &mut Session,
    sql: &str,
    no_backslash_escapes: bool,
    command: &'static str,
    duration_us: u64,
    lock_wait_before: u64,
    rows_sent: u64,
    rows_affected: u64,
    errno: u16,
    conn_id: u32,
) {
    let kind = classify_sql_statement(sql);
    let lock_wait_us = session
        .session_lock_wait_us()
        .saturating_sub(lock_wait_before);
    let threshold_us = session.effective_long_query_time_us();
    let is_slow = duration_us >= threshold_us;
    let user = session.config().current_user_display();
    let schema = session.config().database.as_deref();
    observability.record_query(&QueryEvent {
        kind,
        command,
        sql,
        no_backslash_escapes,
        schema,
        duration_us,
        lock_wait_us,
        rows_sent,
        rows_affected,
        errno,
        conn_id,
        user: &user,
        threshold_us,
    });
    // Per-session lock waits are already accumulated in `session.session_counters` during
    // statement execution, so pass `0` here to avoid double-counting.
    session.record_session_query(kind, duration_us, 0, errno != 0, is_slow);
}

/// Block O: extracts `(rows_sent, rows_affected, errno)` accounting triples from wire outputs.
fn wire_output_accounting(res: &Result<WireQueryOutput, SqlError>) -> (u64, u64, u16) {
    match res {
        Ok(WireQueryOutput::Exec { affected_rows, .. }) => (0, *affected_rows, 0u16),
        Ok(WireQueryOutput::Rows { rows, .. }) => (rows.len() as u64, 0, 0u16),
        Ok(WireQueryOutput::WireTextRows { batch, .. }) => (batch.rows.len() as u64, 0, 0u16),
        Err(err) => (0, 0, err.errno),
    }
}

fn query_output_accounting(res: &Result<QueryOutput, SqlError>) -> (u64, u64, u16) {
    match res {
        Ok(QueryOutput::Exec { affected_rows, .. }) => (0, *affected_rows, 0u16),
        Ok(QueryOutput::Rows { rows, .. }) => (rows.len() as u64, 0, 0u16),
        Err(err) => (0, 0, err.errno),
    }
}

// MySQL 8.4 classic client/server capability flags.
pub const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
pub const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
pub const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
pub const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
pub const CLIENT_NO_SCHEMA: u32 = 0x0000_0010;
pub const CLIENT_COMPRESS: u32 = 0x0000_0020;
pub const CLIENT_ODBC: u32 = 0x0000_0040;
pub const CLIENT_LOCAL_FILES: u32 = 0x0000_0080;
pub const CLIENT_IGNORE_SPACE: u32 = 0x0000_0100;
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub const CLIENT_INTERACTIVE: u32 = 0x0000_0400;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_IGNORE_SIGPIPE: u32 = 0x0000_1000;
pub const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
pub const CLIENT_RESERVED: u32 = 0x0000_4000;
pub const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
pub const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
pub const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
pub const CLIENT_PS_MULTI_RESULTS: u32 = 0x0004_0000;
pub const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
pub const CLIENT_CONNECT_ATTRS: u32 = 0x0010_0000;
pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
pub const CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS: u32 = 0x0040_0000;
pub const CLIENT_SESSION_TRACK: u32 = 0x0080_0000;
pub const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;
pub const CLIENT_OPTIONAL_RESULTSET_METADATA: u32 = 0x0200_0000;
pub const CLIENT_ZSTD_COMPRESSION_ALGORITHM: u32 = 0x0400_0000;
pub const CLIENT_QUERY_ATTRIBUTES: u32 = 0x0800_0000;
pub const CLIENT_MULTI_FACTOR_AUTHENTICATION: u32 = 0x1000_0000;
pub const CLIENT_CAPABILITY_EXTENSION: u32 = 0x2000_0000;
pub const CLIENT_SSL_VERIFY_SERVER_CERT: u32 = 0x4000_0000;
pub const CLIENT_REMEMBER_OPTIONS: u32 = 0x8000_0000;

/// Server capability mask advertised in `HandshakeV10`.
pub const SERVER_CAPABILITIES: u32 = CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_LOCAL_FILES
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    | CLIENT_DEPRECATE_EOF;

/// Client capability flags that change wire transport framing and must be rejected explicitly
/// at handshake in Stage 2.
pub const REJECTED_CLIENT_CAPABILITIES: u32 =
    CLIENT_SSL | CLIENT_COMPRESS | CLIENT_ZSTD_COMPRESSION_ALGORITHM;

// Server status flags.
pub const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
pub const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
pub const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;

/// Maximum number of statements executed in one `COM_QUERY` multi-statement batch.
pub const MAX_MULTI_STATEMENTS_PER_QUERY: usize = 1024;

// MySQL command phase bytes.
pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_PING: u8 = 0x0E;

// MySQL character sets / collations.
pub const CHARSET_UTF8MB4_BIN: u16 = 46;
pub const CHARSET_BINARY: u16 = 63;
pub const CHARSET_UTF8MB4_DEFAULT: u8 = 255;

// MySQL column definition flags.
pub const FIELD_FLAG_NOT_NULL: u16 = 0x0001;
pub const FIELD_FLAG_PRI_KEY: u16 = 0x0002;
pub const FIELD_FLAG_BLOB: u16 = 0x0010;
pub const FIELD_FLAG_UNSIGNED: u16 = 0x0020;
pub const FIELD_FLAG_ZEROFILL: u16 = 0x0040;
pub const FIELD_FLAG_BINARY: u16 = 0x0080;
pub const FIELD_FLAG_ENUM: u16 = 0x0100;
pub const FIELD_FLAG_AUTO_INCREMENT: u16 = 0x0200;
pub const FIELD_FLAG_SET: u16 = 0x0800;
pub const FIELD_FLAG_NUM: u16 = 0x8000;

/// Default MySQL authentication plugin advertised in Stage 2.
pub const AUTH_PLUGIN_CACHING_SHA2_PASSWORD: &str = "caching_sha2_password";

/// Default `max_allowed_packet` (64 MiB, as in MySQL 8.4).
pub const DEFAULT_MAX_PACKET_BYTES: usize = 64 * 1024 * 1024;

/// Limit on the packets of the connection phase, which anyone can send.
const MAX_HANDSHAKE_PACKET_BYTES: usize = 1024 * 1024;
/// Longest statement text kept for telemetry.
const MAX_TELEMETRY_QUERY_BYTES: usize = 1024;

const MAX_MYSQL_PACKET_CHUNK: usize = 0x00FF_FFFF;
const MAX_TELEMETRY_CONNECTIONS: usize = 1024;
const MAX_TELEMETRY_STARTUP_QUERIES: usize = 64;

/// Returns human-readable MySQL capability names for every set bit in `mask`.
pub fn capability_names(mask: u32) -> Vec<&'static str> {
    const TABLE: &[(u32, &str)] = &[
        (CLIENT_LONG_PASSWORD, "LONG_PASSWORD"),
        (CLIENT_FOUND_ROWS, "FOUND_ROWS"),
        (CLIENT_LONG_FLAG, "LONG_FLAG"),
        (CLIENT_CONNECT_WITH_DB, "CONNECT_WITH_DB"),
        (CLIENT_NO_SCHEMA, "NO_SCHEMA"),
        (CLIENT_COMPRESS, "COMPRESS"),
        (CLIENT_ODBC, "ODBC"),
        (CLIENT_LOCAL_FILES, "LOCAL_FILES"),
        (CLIENT_IGNORE_SPACE, "IGNORE_SPACE"),
        (CLIENT_PROTOCOL_41, "PROTOCOL_41"),
        (CLIENT_INTERACTIVE, "INTERACTIVE"),
        (CLIENT_SSL, "SSL"),
        (CLIENT_IGNORE_SIGPIPE, "IGNORE_SIGPIPE"),
        (CLIENT_TRANSACTIONS, "TRANSACTIONS"),
        (CLIENT_RESERVED, "RESERVED"),
        (CLIENT_SECURE_CONNECTION, "SECURE_CONNECTION"),
        (CLIENT_MULTI_STATEMENTS, "MULTI_STATEMENTS"),
        (CLIENT_MULTI_RESULTS, "MULTI_RESULTS"),
        (CLIENT_PS_MULTI_RESULTS, "PS_MULTI_RESULTS"),
        (CLIENT_PLUGIN_AUTH, "PLUGIN_AUTH"),
        (CLIENT_CONNECT_ATTRS, "CONNECT_ATTRS"),
        (
            CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
            "PLUGIN_AUTH_LENENC_CLIENT_DATA",
        ),
        (
            CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS,
            "CAN_HANDLE_EXPIRED_PASSWORDS",
        ),
        (CLIENT_SESSION_TRACK, "SESSION_TRACK"),
        (CLIENT_DEPRECATE_EOF, "DEPRECATE_EOF"),
        (
            CLIENT_OPTIONAL_RESULTSET_METADATA,
            "OPTIONAL_RESULTSET_METADATA",
        ),
        (
            CLIENT_ZSTD_COMPRESSION_ALGORITHM,
            "ZSTD_COMPRESSION_ALGORITHM",
        ),
        (CLIENT_QUERY_ATTRIBUTES, "CLIENT_QUERY_ATTRIBUTES"),
        (
            CLIENT_MULTI_FACTOR_AUTHENTICATION,
            "MULTI_FACTOR_AUTHENTICATION",
        ),
        (CLIENT_CAPABILITY_EXTENSION, "CAPABILITY_EXTENSION"),
        (CLIENT_SSL_VERIFY_SERVER_CERT, "SSL_VERIFY_SERVER_CERT"),
        (CLIENT_REMEMBER_OPTIONS, "REMEMBER_OPTIONS"),
    ];
    TABLE
        .iter()
        .filter_map(|&(bit, name)| ((mask & bit) != 0).then_some(name))
        .collect()
}

/// Hashed credentials for the single disposable Stage 2 account (plaintext is never stored).
#[derive(Clone)]
pub struct AuthCredentials {
    username: String,
    stage1: [u8; 32],
    stage2: [u8; 32],
}

impl fmt::Debug for AuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthCredentials")
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

impl AuthCredentials {
    pub fn new(username: impl Into<String>, password: &str) -> Result<Self, String> {
        let username = username.into();
        if username.is_empty() {
            return Err("Username must not be empty".to_owned());
        }
        if password.is_empty() {
            return Err("Password must not be empty (no default password is permitted)".to_owned());
        }
        let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        let stage2: [u8; 32] = Sha256::digest(stage1).into();
        Ok(Self {
            username,
            stage1,
            stage2,
        })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// Computes the expected `caching_sha2_password` fast-auth scramble for `nonce`.
    pub fn expected_scramble(&self, nonce: &[u8; 20]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.stage2);
        hasher.update(nonce);
        let stage3: [u8; 32] = hasher.finalize().into();

        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = self.stage1[i] ^ stage3[i];
        }
        out
    }

    /// Constant-time verification of username and 32-byte `caching_sha2_password` token.
    pub fn verify_scramble(&self, username: &str, nonce: &[u8; 20], response: &[u8]) -> bool {
        let expected = self.expected_scramble(nonce);
        let user_ok = username.as_bytes().ct_eq(self.username.as_bytes());
        let token_ok = if response.len() == 32 {
            response.ct_eq(&expected[..])
        } else {
            let _ = [0u8; 32].ct_eq(&expected[..]);
            subtle::Choice::from(0u8)
        };
        bool::from(user_ok & token_ok)
    }
}

/// Computes `XOR(SHA256(pw), SHA256(SHA256(SHA256(pw)) || nonce))` for `caching_sha2_password`.
pub fn compute_caching_sha2_scramble(password: &str, nonce: &[u8; 20]) -> [u8; 32] {
    let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let stage2: [u8; 32] = Sha256::digest(stage1).into();
    let mut hasher = Sha256::new();
    hasher.update(stage2);
    hasher.update(nonce);
    let stage3: [u8; 32] = hasher.finalize().into();

    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = stage1[i] ^ stage3[i];
    }
    out
}

/// Generates a 20-byte CSPRNG handshake nonce mapped uniformly to printable non-zero ASCII
/// (`0x21..=0x7E`) so NUL never truncates C-string parsers.
pub fn generate_nonce() -> io::Result<[u8; 20]> {
    const RANGE: u8 = 0x7E - 0x21 + 1; // 94 printable ASCII chars
    const LIMIT: u8 = (u8::MAX / RANGE) * RANGE; // 188 (exact multiple of 94)

    let mut nonce = [0u8; 20];
    let mut filled = 0usize;
    let mut raw = [0u8; 32];
    while filled < nonce.len() {
        getrandom::getrandom(&mut raw)
            .map_err(|err| io::Error::other(format!("OS CSPRNG failure: {err}")))?;
        for &b in &raw {
            if b < LIMIT {
                nonce[filled] = 0x21 + (b % RANGE);
                filled += 1;
                if filled == nonce.len() {
                    break;
                }
            }
        }
    }
    Ok(nonce)
}

/// Per-connection handshake and startup-query telemetry (passwords/tokens are NEVER recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTelemetry {
    pub connection_id: u32,
    pub username: String,
    pub auth_plugin_sent: Option<String>,
    pub database_requested: Option<String>,
    pub offered_capabilities: u32,
    pub client_capabilities: u32,
    pub negotiated_capabilities: u32,
    pub authenticated: bool,
    pub tls_active: bool,
    pub rejection_reason: Option<String>,
    pub startup_queries: Vec<String>,
}

/// Point-in-time snapshot of `ServerTelemetry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub connections: Vec<ConnectionTelemetry>,
}

#[derive(Debug, Default)]
struct TelemetryInner {
    total_connections: u64,
    rejected_connections: u64,
    connections: Vec<ConnectionTelemetry>,
}

/// Thread-safe server telemetry collecting capability masks and startup queries without secrets.
#[derive(Debug, Default, Clone)]
pub struct ServerTelemetry {
    inner: Arc<Mutex<TelemetryInner>>,
}

impl ServerTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_rejected_limit(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.total_connections += 1;
        guard.rejected_connections += 1;
    }

    pub fn record_connection(&self, entry: ConnectionTelemetry) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.total_connections += 1;
        if !entry.authenticated {
            guard.rejected_connections += 1;
        }
        if guard.connections.len() >= MAX_TELEMETRY_CONNECTIONS {
            guard.connections.remove(0);
        }
        guard.connections.push(entry);
    }

    pub fn record_startup_query(&self, connection_id: u32, query: String) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard
            .connections
            .iter_mut()
            .rev()
            .find(|c| c.connection_id == connection_id)
            && entry.startup_queries.len() < MAX_TELEMETRY_STARTUP_QUERIES
        {
            entry.startup_queries.push(query);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TelemetrySnapshot {
            total_connections: guard.total_connections,
            rejected_connections: guard.rejected_connections,
            connections: guard.connections.clone(),
        }
    }
}

/// Errors encountered while reading a MySQL framed packet.
#[derive(Debug)]
pub enum PacketReadError {
    TooLarge { len: usize, max: usize, seq: u8 },
    Io(io::Error),
}

impl From<io::Error> for PacketReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reads one MySQL classic packet, returning `Ok(None)` on clean EOF before the header.
pub fn read_packet<R: Read>(
    reader: &mut R,
    max_packet_bytes: usize,
) -> Result<Option<(u8, Vec<u8>)>, PacketReadError> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) if read_so_far == 0 => return Ok(None),
            Ok(0) => {
                return Err(PacketReadError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated MySQL packet header",
                )));
            }
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(PacketReadError::Io(err)),
        }
    }

    let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    let seq = header[3];
    if len > max_packet_bytes {
        return Err(PacketReadError::TooLarge {
            len,
            max: max_packet_bytes,
            seq,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some((seq, payload)))
}

const PACKET_READER_INITIAL_BUF: usize = 8192;
const PACKET_READER_MAX_RETAINED_BUF: usize = 16 * 1024;
const SPLIT_READ_STEP: usize = 256 * 1024;
const OUT_BUF_MAX_RETAINED_CAP: usize = 64 * 1024;

/// Buffered MySQL packet reader for the post-handshake command loop.
///
/// Reads TCP/TLS segments in chunks into a reusable buffer so a normal command
/// (`4`-byte header + payload) completes in a single `read()` syscall with zero
/// per-packet heap allocations.
struct PacketReader {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    /// A payload of 16 MiB - 1 or more, which arrives as several packets, while it is put
    /// together. Freed before the next packet is awaited.
    split: Option<SplitPayload>,
    /// Bytes taken from the socket, to tell a slow transfer from an idle connection.
    received: u64,
}

struct SplitPayload {
    data: Vec<u8>,
    /// Bytes of the current packet still to come.
    chunk_left: usize,
    /// The current packet is a full one, so another follows.
    more: bool,
    seq: u8,
    /// Handed to the caller.
    complete: bool,
}

fn truncated_payload() -> PacketReadError {
    PacketReadError::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated MySQL packet payload",
    ))
}

impl PacketReader {
    fn new() -> Self {
        Self {
            buf: vec![0u8; PACKET_READER_INITIAL_BUF],
            pos: 0,
            filled: 0,
            split: None,
            received: 0,
        }
    }

    fn compact(&mut self) {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0 {
            let unread = self.filled - self.pos;
            self.buf.copy_within(self.pos..self.filled, 0);
            self.pos = 0;
            self.filled = unread;
        }
    }

    fn read_more<R: Read>(&mut self, reader: &mut R) -> io::Result<usize> {
        loop {
            match reader.read(&mut self.buf[self.filled..]) {
                Ok(n) => {
                    self.filled += n;
                    self.received += n as u64;
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Releases oversized receive buffer capacity after a large command finishes so idle
    /// pooled connections do not retain multi-hundred-KiB buffers, preserving any unread
    /// bytes belonging to a pipelined next packet.
    fn shrink_if_oversized(&mut self) {
        if self.buf.capacity() > PACKET_READER_MAX_RETAINED_BUF {
            let unread = self.filled - self.pos;
            if unread <= PACKET_READER_INITIAL_BUF {
                let mut fresh = vec![0u8; PACKET_READER_INITIAL_BUF];
                if unread > 0 {
                    fresh[..unread].copy_from_slice(&self.buf[self.pos..self.filled]);
                }
                self.buf = fresh;
                self.pos = 0;
                self.filled = unread;
            }
        }
    }

    fn read_packet<R: Read>(
        &mut self,
        reader: &mut R,
        max_packet_bytes: usize,
    ) -> Result<Option<(u8, &[u8])>, PacketReadError> {
        if self.split.as_ref().is_some_and(|split| split.complete) {
            self.split = None;
        }
        if let Some(split) = self.split.take() {
            return self.read_split(reader, split, max_packet_bytes);
        }
        self.shrink_if_oversized();
        if self.filled - self.pos < 4 {
            self.compact();
            while self.filled < 4 {
                let n = self.read_more(reader)?;
                if n == 0 {
                    if self.filled == 0 {
                        return Ok(None);
                    }
                    return Err(PacketReadError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated MySQL packet header",
                    )));
                }
            }
        }

        let hdr_start = self.pos;
        let len = u32::from_le_bytes([
            self.buf[hdr_start],
            self.buf[hdr_start + 1],
            self.buf[hdr_start + 2],
            0,
        ]) as usize;
        let seq = self.buf[hdr_start + 3];
        // MySQL refuses a payload of `max_allowed_packet` bytes or more.
        if len >= max_packet_bytes {
            return Err(PacketReadError::TooLarge {
                len,
                max: max_packet_bytes,
                seq,
            });
        }
        if len == MAX_MYSQL_PACKET_CHUNK {
            self.pos += 4;
            let split = SplitPayload {
                data: Vec::new(),
                chunk_left: len,
                more: true,
                seq,
                complete: false,
            };
            return self.read_split(reader, split, max_packet_bytes);
        }

        let total_needed = 4 + len;
        if self.filled - self.pos < total_needed {
            self.compact();
            if self.buf.len() < total_needed {
                self.buf.resize(total_needed, 0);
            }
            while self.filled < total_needed {
                let n = self.read_more(reader)?;
                if n == 0 {
                    return Err(PacketReadError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated MySQL packet payload",
                    )));
                }
            }
        }

        let payload_start = self.pos + 4;
        let payload_end = payload_start + len;
        self.pos = payload_end;
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        }
        Ok(Some((seq, &self.buf[payload_start..payload_end])))
    }

    /// Continues a split payload, keeping what has arrived if the read times out.
    fn read_split<R: Read>(
        &mut self,
        reader: &mut R,
        mut split: SplitPayload,
        max_packet_bytes: usize,
    ) -> Result<Option<(u8, &[u8])>, PacketReadError> {
        let result = self.fill_split(reader, &mut split, max_packet_bytes);
        let split = self.split.insert(split);
        result?;
        split.complete = true;
        Ok(Some((split.seq, &split.data)))
    }

    fn fill_split<R: Read>(
        &mut self,
        reader: &mut R,
        split: &mut SplitPayload,
        max_packet_bytes: usize,
    ) -> Result<(), PacketReadError> {
        loop {
            let buffered = split.chunk_left.min(self.filled - self.pos);
            split
                .data
                .extend_from_slice(&self.buf[self.pos..self.pos + buffered]);
            self.pos += buffered;
            split.chunk_left -= buffered;
            if split.chunk_left > 0 {
                // Nothing is buffered any more: read straight into the payload.
                self.pos = 0;
                self.filled = 0;
                let start = split.data.len();
                split
                    .data
                    .resize(start + split.chunk_left.min(SPLIT_READ_STEP), 0);
                let read = reader.read(&mut split.data[start..]);
                split
                    .data
                    .truncate(start + read.as_ref().copied().unwrap_or(0));
                match read {
                    Ok(0) => return Err(truncated_payload()),
                    Ok(n) => {
                        split.chunk_left -= n;
                        self.received += n as u64;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err.into()),
                }
                continue;
            }
            if !split.more {
                return Ok(());
            }
            while self.filled - self.pos < 4 {
                self.compact();
                if self.read_more(reader)? == 0 {
                    return Err(truncated_payload());
                }
            }
            let header = &self.buf[self.pos..self.pos + 4];
            let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
            let seq = header[3];
            if seq != split.seq.wrapping_add(1) {
                return Err(PacketReadError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MySQL packets out of order",
                )));
            }
            if split.data.len() + len >= max_packet_bytes {
                return Err(PacketReadError::TooLarge {
                    len: split.data.len() + len,
                    max: max_packet_bytes,
                    seq,
                });
            }
            self.pos += 4;
            split.chunk_left = len;
            split.more = len == MAX_MYSQL_PACKET_CHUNK;
            split.seq = seq;
        }
    }
}

/// Writes one logical MySQL packet (splitting at `0xFFFFFF` if needed) and returns the next seq.
pub fn write_packet<W: Write>(writer: &mut W, mut seq: u8, payload: &[u8]) -> io::Result<u8> {
    if payload.is_empty() {
        writer.write_all(&[0, 0, 0, seq])?;
        return Ok(seq.wrapping_add(1));
    }

    let mut offset = 0usize;
    while offset < payload.len() {
        let chunk_len = (payload.len() - offset).min(MAX_MYSQL_PACKET_CHUNK);
        let len_bytes = (chunk_len as u32).to_le_bytes();
        writer.write_all(&[len_bytes[0], len_bytes[1], len_bytes[2], seq])?;
        writer.write_all(&payload[offset..offset + chunk_len])?;
        seq = seq.wrapping_add(1);
        offset += chunk_len;
        if chunk_len == MAX_MYSQL_PACKET_CHUNK && offset == payload.len() {
            writer.write_all(&[0, 0, 0, seq])?;
            seq = seq.wrapping_add(1);
        }
    }
    Ok(seq)
}

/// Encodes one logical MySQL packet directly into `out_buf`, patching the 3-byte
/// little-endian payload length in place to avoid an intermediate payload `Vec`.
/// Falls back to multi-packet splitting via `write_packet` when the payload
/// reaches `MAX_MYSQL_PACKET_CHUNK` (`0xFFFFFF` bytes).
pub(crate) fn write_packet_in_place(
    out_buf: &mut Vec<u8>,
    seq: u8,
    encode_fn: impl FnOnce(&mut Vec<u8>),
) -> u8 {
    let hdr_pos = out_buf.len();
    out_buf.extend_from_slice(&[0, 0, 0, seq]);
    encode_fn(out_buf);
    let payload_len = out_buf.len() - hdr_pos - 4;
    if payload_len < MAX_MYSQL_PACKET_CHUNK {
        let len_bytes = (payload_len as u32).to_le_bytes();
        out_buf[hdr_pos..hdr_pos + 3].copy_from_slice(&len_bytes[..3]);
        seq.wrapping_add(1)
    } else {
        let big_payload = out_buf.split_off(hdr_pos + 4);
        out_buf.truncate(hdr_pos);
        write_packet(out_buf, seq, &big_payload).expect("writing to Vec<u8> is infallible")
    }
}

pub fn write_lenenc_int(buf: &mut Vec<u8>, n: u64) {
    if n < 251 {
        buf.push(n as u8);
    } else if n < 65_536 {
        buf.push(0xFC);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < 16_777_216 {
        buf.push(0xFD);
        let bytes = (n as u32).to_le_bytes();
        buf.extend_from_slice(&bytes[..3]);
    } else {
        buf.push(0xFE);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

pub fn write_lenenc_str(buf: &mut Vec<u8>, s: &[u8]) {
    write_lenenc_int(buf, s.len() as u64);
    buf.extend_from_slice(s);
}

pub fn read_lenenc_int(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| "unexpected EOF reading length-encoded integer".to_owned())?;
    *pos += 1;
    match first {
        0..=250 => Ok(u64::from(first)),
        0xFC => {
            if *pos + 2 > data.len() {
                return Err("truncated 2-byte length-encoded integer".to_owned());
            }
            let val = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
            *pos += 2;
            Ok(u64::from(val))
        }
        0xFD => {
            if *pos + 3 > data.len() {
                return Err("truncated 3-byte length-encoded integer".to_owned());
            }
            let val = u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], 0]);
            *pos += 3;
            Ok(u64::from(val))
        }
        0xFE => {
            if *pos + 8 > data.len() {
                return Err("truncated 8-byte length-encoded integer".to_owned());
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&data[*pos..*pos + 8]);
            *pos += 8;
            Ok(u64::from_le_bytes(bytes))
        }
        other => Err(format!(
            "invalid length-encoded integer prefix 0x{other:02X}"
        )),
    }
}

fn read_nul_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let rest = data
        .get(*pos..)
        .ok_or_else(|| "unexpected EOF reading NUL-terminated field".to_owned())?;
    let nul_offset = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| "unterminated NUL string in handshake".to_owned())?;
    let slice = &rest[..nul_offset];
    *pos += nul_offset + 1;
    Ok(slice)
}

fn read_nul_string(data: &[u8], pos: &mut usize) -> Result<String, String> {
    let bytes = read_nul_bytes(data, pos)?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| "invalid UTF-8 in handshake field".to_owned())
}

/// Encodes the initial MySQL `HandshakeV10` packet payload using default `SERVER_CAPABILITIES`.
pub fn encode_handshake_v10(connection_id: u32, nonce: &[u8; 20]) -> Vec<u8> {
    encode_handshake_v10_with_caps(connection_id, nonce, SERVER_CAPABILITIES)
}

/// Encodes the initial MySQL `HandshakeV10` packet payload with explicit server capability flags
/// (e.g. `SERVER_CAPABILITIES | CLIENT_SSL` when TLS is configured).
pub fn encode_handshake_v10_with_caps(
    connection_id: u32,
    nonce: &[u8; 20],
    server_capabilities: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.push(10); // protocol_version = 10
    buf.extend_from_slice(SERVER_VERSION.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&connection_id.to_le_bytes());
    buf.extend_from_slice(&nonce[..8]); // auth_plugin_data_part_1 (8 bytes)
    buf.push(0); // filler
    let cap_lo = (server_capabilities & 0xFFFF) as u16;
    let cap_hi = ((server_capabilities >> 16) & 0xFFFF) as u16;
    buf.extend_from_slice(&cap_lo.to_le_bytes());
    buf.push(CHARSET_UTF8MB4_DEFAULT); // 255 (utf8mb4)
    buf.extend_from_slice(&SERVER_STATUS_AUTOCOMMIT.to_le_bytes());
    buf.extend_from_slice(&cap_hi.to_le_bytes());
    buf.push(21); // auth_plugin_data_len (8 + 12 + NUL)
    buf.extend_from_slice(&[0u8; 10]); // reserved
    buf.extend_from_slice(&nonce[8..20]); // auth_plugin_data_part_2 (12 bytes)
    buf.push(0); // NUL terminator for part 2 (total 13 bytes)
    buf.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    buf.push(0);
    buf
}

/// Parsed `HandshakeResponse41` payload (auth token bytes are redacted from `Debug`).
#[derive(Clone)]
pub struct HandshakeResponse41 {
    pub client_capabilities: u32,
    pub max_packet_size: u32,
    pub charset: u8,
    pub username: String,
    pub auth_response: Vec<u8>,
    pub database: Option<String>,
    pub auth_plugin_name: Option<String>,
    pub connect_attrs: Vec<(String, String)>,
}

impl fmt::Debug for HandshakeResponse41 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeResponse41")
            .field(
                "client_capabilities",
                &format_args!("0x{:08x}", self.client_capabilities),
            )
            .field("max_packet_size", &self.max_packet_size)
            .field("charset", &self.charset)
            .field("username", &self.username)
            .field(
                "auth_response",
                &format_args!("<redacted {} bytes>", self.auth_response.len()),
            )
            .field("database", &self.database)
            .field("auth_plugin_name", &self.auth_plugin_name)
            .field("connect_attrs_count", &self.connect_attrs.len())
            .finish()
    }
}

/// Reason a client `HandshakeResponse41` was rejected before authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeReject {
    UnsupportedCapabilities {
        client_capabilities: u32,
        reason: String,
    },
    Malformed {
        client_capabilities: u32,
        reason: String,
    },
}

/// Parses and capability-validates a client `HandshakeResponse41` payload (rejecting `CLIENT_SSL`).
pub fn parse_handshake_response(payload: &[u8]) -> Result<HandshakeResponse41, HandshakeReject> {
    parse_handshake_response_with_ssl(payload, false)
}

/// Parses and capability-validates a client `HandshakeResponse41` payload, optionally allowing
/// `CLIENT_SSL` after a negotiated `SSLRequest` TLS upgrade.
pub fn parse_handshake_response_with_ssl(
    payload: &[u8],
    allow_ssl: bool,
) -> Result<HandshakeResponse41, HandshakeReject> {
    if payload.len() < 32 {
        return Err(HandshakeReject::Malformed {
            client_capabilities: 0,
            reason: format!(
                "HandshakeResponse41 packet too short ({} bytes, need at least 32)",
                payload.len()
            ),
        });
    }

    let client_capabilities = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let max_packet_size = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let charset = payload[8];

    // Check required / unsupported capability flags BEFORE reading username/auth so a 32-byte
    // SSLRequest packet receives an explicit capability error instead of a framing error.
    if (client_capabilities & CLIENT_PROTOCOL_41) == 0 {
        return Err(HandshakeReject::UnsupportedCapabilities {
            client_capabilities,
            reason: "Client did not negotiate CLIENT_PROTOCOL_41".to_owned(),
        });
    }
    let rejected_mask = if allow_ssl {
        REJECTED_CLIENT_CAPABILITIES & !CLIENT_SSL
    } else {
        REJECTED_CLIENT_CAPABILITIES
    };
    let bad_flags = client_capabilities & rejected_mask;
    if bad_flags != 0 {
        let names = capability_names(bad_flags).join(", ");
        return Err(HandshakeReject::UnsupportedCapabilities {
            client_capabilities,
            reason: format!("Unsupported client capability flag(s): {names}"),
        });
    }

    let mut pos = 32usize;
    let map_malformed = |reason: String| HandshakeReject::Malformed {
        client_capabilities,
        reason,
    };

    let username = read_nul_string(payload, &mut pos).map_err(map_malformed)?;

    let auth_response = if (client_capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        let len = usize::try_from(read_lenenc_int(payload, &mut pos).map_err(map_malformed)?)
            .map_err(|_| map_malformed("auth response length overflow".to_owned()))?;
        let end_pos = pos
            .checked_add(len)
            .ok_or_else(|| map_malformed("auth response length overflow".to_owned()))?;
        if end_pos > payload.len() {
            return Err(map_malformed(
                "truncated length-encoded auth response".to_owned(),
            ));
        }
        let bytes = payload[pos..end_pos].to_vec();
        pos = end_pos;
        bytes
    } else if (client_capabilities & CLIENT_SECURE_CONNECTION) != 0 {
        let len = *payload
            .get(pos)
            .ok_or_else(|| map_malformed("missing auth response length byte".to_owned()))?
            as usize;
        pos += 1;
        let end_pos = pos
            .checked_add(len)
            .ok_or_else(|| map_malformed("auth response length overflow".to_owned()))?;
        if end_pos > payload.len() {
            return Err(map_malformed("truncated auth response".to_owned()));
        }
        let bytes = payload[pos..end_pos].to_vec();
        pos = end_pos;
        bytes
    } else {
        read_nul_bytes(payload, &mut pos)
            .map_err(map_malformed)?
            .to_vec()
    };

    let database = if (client_capabilities & CLIENT_CONNECT_WITH_DB) != 0 && pos < payload.len() {
        let db = read_nul_string(payload, &mut pos).map_err(map_malformed)?;
        if db.is_empty() { None } else { Some(db) }
    } else {
        None
    };

    let auth_plugin_name = if (client_capabilities & CLIENT_PLUGIN_AUTH) != 0 && pos < payload.len()
    {
        let plugin = read_nul_string(payload, &mut pos).map_err(map_malformed)?;
        if plugin.is_empty() {
            None
        } else {
            Some(plugin)
        }
    } else {
        None
    };

    let mut connect_attrs = Vec::new();
    if (client_capabilities & CLIENT_CONNECT_ATTRS) != 0 && pos < payload.len() {
        let total_len = usize::try_from(read_lenenc_int(payload, &mut pos).map_err(map_malformed)?)
            .map_err(|_| map_malformed("connect_attrs length overflow".to_owned()))?;
        let end = pos
            .checked_add(total_len)
            .ok_or_else(|| map_malformed("connect_attrs length overflow".to_owned()))?;
        if end > payload.len() {
            return Err(map_malformed("truncated connect_attrs section".to_owned()));
        }
        while pos < end {
            let k_len = usize::try_from(read_lenenc_int(payload, &mut pos).map_err(map_malformed)?)
                .map_err(|_| map_malformed("connect_attrs key length overflow".to_owned()))?;
            let k_end = pos
                .checked_add(k_len)
                .ok_or_else(|| map_malformed("connect_attrs key length overflow".to_owned()))?;
            if k_end > end {
                return Err(map_malformed("truncated connect_attrs key".to_owned()));
            }
            let key = String::from_utf8_lossy(&payload[pos..k_end]).into_owned();
            pos = k_end;

            let v_len = usize::try_from(read_lenenc_int(payload, &mut pos).map_err(map_malformed)?)
                .map_err(|_| map_malformed("connect_attrs value length overflow".to_owned()))?;
            let v_end = pos
                .checked_add(v_len)
                .ok_or_else(|| map_malformed("connect_attrs value length overflow".to_owned()))?;
            if v_end > end {
                return Err(map_malformed("truncated connect_attrs value".to_owned()));
            }
            let val = String::from_utf8_lossy(&payload[pos..v_end]).into_owned();
            pos = v_end;
            connect_attrs.push((key, val));
        }
    }

    Ok(HandshakeResponse41 {
        client_capabilities,
        max_packet_size,
        charset,
        username,
        auth_response,
        database,
        auth_plugin_name,
        connect_attrs,
    })
}

pub fn encode_auth_switch_request(nonce: &[u8; 20]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.push(0xFE);
    buf.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
    buf.push(0);
    buf.extend_from_slice(nonce);
    buf.push(0);
    buf
}

fn encode_ok_packet_into(
    buf: &mut Vec<u8>,
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
    warnings: u16,
    info: Option<&str>,
    lenenc_info: bool,
) {
    buf.push(0x00);
    write_lenenc_int(buf, affected_rows);
    write_lenenc_int(buf, last_insert_id);
    buf.extend_from_slice(&status_flags.to_le_bytes());
    buf.extend_from_slice(&warnings.to_le_bytes());
    if let Some(info_str) = info
        && !info_str.is_empty()
    {
        if lenenc_info {
            write_lenenc_str(buf, info_str.as_bytes());
        } else {
            buf.extend_from_slice(info_str.as_bytes());
        }
    }
}

pub fn encode_ok_packet(
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
    warnings: u16,
    info: Option<&str>,
    lenenc_info: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + info.map_or(0, str::len));
    encode_ok_packet_into(
        &mut buf,
        affected_rows,
        last_insert_id,
        status_flags,
        warnings,
        info,
        lenenc_info,
    );
    buf
}

pub fn encode_eof_packet(warnings: u16, status_flags: u16) -> [u8; 5] {
    let w = warnings.to_le_bytes();
    let s = status_flags.to_le_bytes();
    [0xFE, w[0], w[1], s[0], s[1]]
}

pub fn encode_resultset_ok_terminator(status_flags: u16, warnings: u16) -> [u8; 7] {
    let s = status_flags.to_le_bytes();
    let w = warnings.to_le_bytes();
    [0xFE, 0x00, 0x00, s[0], s[1], w[0], w[1]]
}

fn encode_err_packet_into(buf: &mut Vec<u8>, errno: u16, sqlstate: &str, message: &str) {
    buf.push(0xFF);
    buf.extend_from_slice(&errno.to_le_bytes());
    buf.push(b'#');
    let state_bytes = sqlstate.as_bytes();
    if state_bytes.len() == 5 {
        buf.extend_from_slice(state_bytes);
    } else {
        buf.extend_from_slice(b"HY000");
    }
    buf.extend_from_slice(message.as_bytes());
}

pub fn encode_err_packet(errno: u16, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9 + message.len());
    encode_err_packet_into(&mut buf, errno, sqlstate, message);
    buf
}

fn encode_column_definition_into_with_charset(
    buf: &mut Vec<u8>,
    col: &ColumnMeta,
    schema: &str,
    binary_results: bool,
) {
    write_lenenc_str(buf, b"def");
    let db = match col.schema.as_deref() {
        Some(s) => s,
        None => {
            if col.table.is_empty() {
                ""
            } else {
                schema
            }
        }
    };
    write_lenenc_str(buf, db.as_bytes());
    write_lenenc_str(buf, col.table.as_bytes());
    write_lenenc_str(buf, col.table.as_bytes());
    // MySQL cuts the name of a long expression to 255 bytes; an alias may be 256 long.
    let name = if col.name.len() > 256 {
        crate::auth::clip_text(&col.name, 255)
    } else {
        &col.name
    };
    write_lenenc_str(buf, name.as_bytes());
    write_lenenc_str(buf, name.as_bytes());
    buf.push(0x0C);

    let text_charset = if binary_results {
        CHARSET_BINARY
    } else if col.collation_id != 0 {
        col.collation_id
    } else {
        CHARSET_UTF8MB4_BIN
    };
    let text_coll = Collation::from_wire_id(col.collation_id).unwrap_or(Collation::Utf8mb4Bin);
    let text_bin_flag = if binary_results || text_coll.is_binary() {
        FIELD_FLAG_BINARY
    } else {
        0
    };

    let (charset, mut column_length, mut flags): (u16, u32, u16) = match col.col_type {
        ColumnType::TinyInt if col.display_width == Some(1) => (CHARSET_BINARY, 1, FIELD_FLAG_NUM),
        ColumnType::TinyInt => (CHARSET_BINARY, 4, FIELD_FLAG_NUM),
        ColumnType::TinyIntUnsigned => (CHARSET_BINARY, 3, FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED),
        ColumnType::SmallInt => (CHARSET_BINARY, 6, FIELD_FLAG_NUM),
        ColumnType::SmallIntUnsigned => (CHARSET_BINARY, 5, FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED),
        ColumnType::MediumInt => (CHARSET_BINARY, 9, FIELD_FLAG_NUM),
        ColumnType::MediumIntUnsigned => (CHARSET_BINARY, 8, FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED),
        ColumnType::Int => (CHARSET_BINARY, 11, FIELD_FLAG_NUM),
        ColumnType::IntUnsigned => (CHARSET_BINARY, 10, FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED),
        ColumnType::BigInt => (CHARSET_BINARY, 20, FIELD_FLAG_NUM),
        ColumnType::BigIntUnsigned => (CHARSET_BINARY, 20, FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED),
        ColumnType::Float => (CHARSET_BINARY, 12, FIELD_FLAG_NUM),
        ColumnType::Double => (CHARSET_BINARY, 22, FIELD_FLAG_NUM),
        ColumnType::Decimal { precision, scale } => {
            // The sign, and the point if there is one.
            let length = u32::from(precision) + 1 + u32::from(scale > 0);
            (CHARSET_BINARY, length, FIELD_FLAG_NUM)
        }
        ColumnType::Date => (CHARSET_BINARY, 10, FIELD_FLAG_BINARY),
        ColumnType::DateTime | ColumnType::Timestamp => {
            let extra = if col.decimals > 0 {
                u32::from(col.decimals) + 1
            } else {
                0
            };
            (CHARSET_BINARY, 19 + extra, FIELD_FLAG_BINARY)
        }
        ColumnType::Time => {
            let extra = if col.decimals > 0 {
                u32::from(col.decimals) + 1
            } else {
                0
            };
            (CHARSET_BINARY, 10 + extra, FIELD_FLAG_BINARY)
        }
        ColumnType::Year => (
            CHARSET_BINARY,
            4,
            FIELD_FLAG_NUM | FIELD_FLAG_UNSIGNED | FIELD_FLAG_ZEROFILL,
        ),
        ColumnType::Bit(w) => (CHARSET_BINARY, u32::from(w), FIELD_FLAG_UNSIGNED),
        ColumnType::Char(len) => (text_charset, len.saturating_mul(4), text_bin_flag),
        ColumnType::Varchar(len) => (text_charset, len.saturating_mul(4), text_bin_flag),
        ColumnType::Text => {
            // Room for the characters in 4 bytes each, except for LONGTEXT, which has no more.
            let length = lob_max_bytes(col.col_type, col.display_width).unwrap_or(65_535);
            (text_charset, length.saturating_mul(4), text_bin_flag)
        }
        ColumnType::Enum => (text_charset, 255 * 4, text_bin_flag | FIELD_FLAG_ENUM),
        ColumnType::Set => (text_charset, 255 * 4, text_bin_flag | FIELD_FLAG_SET),
        ColumnType::Json => (text_charset, u32::MAX, FIELD_FLAG_BINARY | FIELD_FLAG_BLOB),
        ColumnType::Blob => (
            CHARSET_BINARY,
            lob_max_bytes(col.col_type, col.display_width).unwrap_or(65_535),
            FIELD_FLAG_BINARY | FIELD_FLAG_BLOB,
        ),
        ColumnType::VarBinary(len) | ColumnType::Binary(len) => {
            (CHARSET_BINARY, len, FIELD_FLAG_BINARY)
        }
    };
    if let Some(length) = col.length {
        column_length = length;
    }
    if col.unsigned {
        flags |= FIELD_FLAG_UNSIGNED;
    }
    if col.zerofill {
        flags |= FIELD_FLAG_ZEROFILL;
        if let Some(w) = col.display_width {
            column_length = column_length.max(u32::from(w));
        }
    }
    if col.is_enum {
        flags |= FIELD_FLAG_ENUM;
    }
    if col.is_set {
        flags |= FIELD_FLAG_SET;
    }
    if col.not_null {
        flags |= FIELD_FLAG_NOT_NULL;
    }
    if col.primary_key {
        flags |= FIELD_FLAG_PRI_KEY;
    }
    if col.auto_increment {
        flags |= FIELD_FLAG_AUTO_INCREMENT;
    }

    buf.extend_from_slice(&charset.to_le_bytes());
    buf.extend_from_slice(&column_length.to_le_bytes());
    buf.push(col.mysql_type);
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.push(col.decimals); // decimals
    buf.extend_from_slice(&[0, 0]); // filler
}

pub fn encode_column_definition(col: &ColumnMeta, schema: &str) -> Vec<u8> {
    encode_column_definition_with_charset(col, schema, false)
}

pub fn encode_column_definition_with_charset(
    col: &ColumnMeta,
    schema: &str,
    binary_results: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    encode_column_definition_into_with_charset(&mut buf, col, schema, binary_results);
    buf
}

fn encode_text_row_into(buf: &mut Vec<u8>, columns: &[ColumnMeta], row: &[Value]) {
    crate::exec::append_text_row(buf, columns, row);
}

fn session_status_flags(session: &Session) -> u16 {
    let mut flags = 0u16;
    if session.in_transaction() {
        flags |= SERVER_STATUS_IN_TRANS;
    }
    if session.autocommit() {
        flags |= SERVER_STATUS_AUTOCOMMIT;
    }
    flags
}

/// Writes what comes before the rows of a result.
pub(crate) fn write_result_head(
    out_buf: &mut Vec<u8>,
    mut seq: u8,
    columns: &[ColumnMeta],
    schema: &str,
    deprecate_eof: bool,
    status_flags: u16,
    binary_results: bool,
) -> u8 {
    seq = write_packet_in_place(out_buf, seq, |buf| {
        write_lenenc_int(buf, columns.len() as u64);
    });

    for col in columns {
        seq = write_packet_in_place(out_buf, seq, |buf| {
            encode_column_definition_into_with_charset(buf, col, schema, binary_results);
        });
    }

    if !deprecate_eof {
        // NEVER set SERVER_MORE_RESULTS_EXISTS on the column-definition EOF packet.
        let eof = encode_eof_packet(0, status_flags);
        seq = write_packet_in_place(out_buf, seq, |buf| {
            buf.extend_from_slice(&eof);
        });
    }
    seq
}

/// Writes what comes after the rows of a result.
fn write_result_end(
    out_buf: &mut Vec<u8>,
    seq: u8,
    deprecate_eof: bool,
    status_flags: u16,
    more_results: bool,
) -> u8 {
    let final_status = if more_results {
        status_flags | SERVER_MORE_RESULTS_EXISTS
    } else {
        status_flags
    };
    if deprecate_eof {
        let term = encode_resultset_ok_terminator(final_status, 0);
        write_packet_in_place(out_buf, seq, |buf| {
            buf.extend_from_slice(&term);
        })
    } else {
        let eof = encode_eof_packet(0, final_status);
        write_packet_in_place(out_buf, seq, |buf| {
            buf.extend_from_slice(&eof);
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn write_text_resultset_into(
    out_buf: &mut Vec<u8>,
    mut seq: u8,
    columns: &[ColumnMeta],
    rows: &[Vec<Value>],
    schema: &str,
    deprecate_eof: bool,
    status_flags: u16,
    binary_results: bool,
    more_results: bool,
) -> u8 {
    let col_est = columns.len().saturating_mul(64).min(64 * 1024);
    let row_est = rows
        .len()
        .saturating_mul(columns.len().saturating_mul(16).max(32))
        .min(256 * 1024);
    out_buf.reserve(col_est.saturating_add(row_est).saturating_add(32));

    seq = write_result_head(
        out_buf,
        seq,
        columns,
        schema,
        deprecate_eof,
        status_flags,
        binary_results,
    );

    for row in rows {
        seq = write_packet_in_place(out_buf, seq, |buf| {
            encode_text_row_into(buf, columns, row);
        });
    }

    write_result_end(out_buf, seq, deprecate_eof, status_flags, more_results)
}

#[allow(clippy::too_many_arguments)]
fn write_text_resultset_from_wire_batch_into(
    out_buf: &mut Vec<u8>,
    mut seq: u8,
    columns: &[ColumnMeta],
    batch: &WireTextRowBatch,
    schema: &str,
    deprecate_eof: bool,
    status_flags: u16,
    binary_results: bool,
    more_results: bool,
) -> u8 {
    let col_est = columns.len().saturating_mul(64).min(64 * 1024);
    let row_est = batch
        .arena
        .len()
        .saturating_add(batch.rows.len().saturating_mul(4));
    out_buf.reserve(col_est.saturating_add(row_est).saturating_add(32));

    seq = write_result_head(
        out_buf,
        seq,
        columns,
        schema,
        deprecate_eof,
        status_flags,
        binary_results,
    );

    for &(start, len) in &batch.rows {
        let payload = &batch.arena[start..start + len];
        if payload.len() < MAX_MYSQL_PACKET_CHUNK {
            let l = payload.len() as u32;
            out_buf.push((l & 0xFF) as u8);
            out_buf.push(((l >> 8) & 0xFF) as u8);
            out_buf.push(((l >> 16) & 0xFF) as u8);
            out_buf.push(seq);
            out_buf.extend_from_slice(payload);
            seq = seq.wrapping_add(1);
        } else {
            seq = write_packet(out_buf, seq, payload).expect("Vec write is infallible");
        }
    }

    write_result_end(out_buf, seq, deprecate_eof, status_flags, more_results)
}

/// Fast zero-alloc check for whether a single SQL statement begins with `LOAD` (skipping leading
/// whitespace and SQL comments) so normal `INSERT`/`SELECT` queries are never double-parsed.
fn starts_with_load_keyword(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut pos = 0usize;
    let mut in_exec = false;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if in_exec && pos + 1 < bytes.len() && bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
            pos += 2;
            in_exec = false;
            continue;
        }
        if pos + 1 < bytes.len()
            && bytes[pos] == b'-'
            && bytes[pos + 1] == b'-'
            && bytes.get(pos + 2).is_none_or(|&b| b <= 0x20)
        {
            pos += 2;
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        if pos < bytes.len() && bytes[pos] == b'#' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        if pos + 1 < bytes.len() && bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
            if matches!(bytes.get(pos + 2), Some(b'M' | b'm')) && bytes.get(pos + 3) == Some(&b'!')
            {
                // MariaDB executable comments are rejected by the lexer with 1235.
                return false;
            }
            if bytes.get(pos + 2) == Some(&b'!') {
                match crate::lexer::parse_exec_comment_version(bytes, pos + 3) {
                    Some((ver, digits)) if ver <= crate::lexer::MYSQL_EXEC_COMMENT_VERSION => {
                        pos += 3 + digits;
                        in_exec = true;
                        continue;
                    }
                    None => {
                        pos += 3;
                        in_exec = true;
                        continue;
                    }
                    Some((_, _)) => {
                        // Future version (`ver > 80409`): skip as a regular block comment.
                    }
                }
            }
            pos += 2;
            while pos + 1 < bytes.len() && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            pos = (pos + 2).min(bytes.len());
            continue;
        }
        break;
    }
    let start = pos;
    while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        pos += 1;
    }
    sql[start..pos].eq_ignore_ascii_case("load")
}

/// Identifies startup/session statements safe to record verbatim in telemetry without user data.
fn is_telemetry_startup_query(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let first_word = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if first_word.eq_ignore_ascii_case("SET")
        || first_word.eq_ignore_ascii_case("SHOW")
        || first_word.eq_ignore_ascii_case("USE")
    {
        return true;
    }
    if first_word.eq_ignore_ascii_case("SELECT") {
        let rest = trimmed[first_word.len()..].trim_start();
        return rest.starts_with("@@");
    }
    false
}

/// The socket of a client. Until it has logged in, all it does together has to be done by a
/// deadline: a timeout per read alone would let it keep a connection slot by sending a byte now
/// and then.
pub struct ClientSocket {
    pub(crate) tcp: TcpStream,
    read_timeout: Option<Duration>,
    login_deadline: Option<Instant>,
    /// Another handle on the same socket, for rows that are sent while a query runs.
    for_rows: Option<Arc<TcpStream>>,
}

impl ClientSocket {
    pub(crate) fn new(tcp: TcpStream, login_deadline: Instant) -> Self {
        Self {
            read_timeout: tcp.read_timeout().ok().flatten(),
            for_rows: None,
            tcp,
            login_deadline: Some(login_deadline),
        }
    }

    pub(crate) fn logged_in(&mut self) {
        self.login_deadline = None;
        self.for_rows = self.tcp.try_clone().ok().map(Arc::new);
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
        let _ = self.tcp.set_read_timeout(timeout);
    }
}

impl Read for ClientSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.login_deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let timeout = self.read_timeout.map_or(left, |timeout| timeout.min(left));
            self.tcp.set_read_timeout(Some(timeout))?;
        }
        self.tcp.read(buf)
    }
}

impl Write for ClientSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Transport stream for a MySQL client connection supporting plain TCP and `rustls` TLS upgrade.
pub enum ConnStream {
    Plain(ClientSocket),
    Tls(Box<StreamOwned<ServerConnection, ClientSocket>>),
}

impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

impl ConnStream {
    fn socket(&mut self) -> &mut ClientSocket {
        match self {
            Self::Plain(socket) => socket,
            Self::Tls(tls) => &mut tls.sock,
        }
    }

    /// Where rows can go while a query runs. What goes over TLS has to be encrypted first, which only
    /// this stream can do.
    fn for_rows(&self) -> Option<Arc<TcpStream>> {
        match self {
            Self::Plain(socket) => socket.for_rows.clone(),
            Self::Tls(_) => None,
        }
    }

    /// Protocol version and cipher suite of a TLS connection, under MySQL's names.
    fn tls_info(&self) -> Option<(String, String)> {
        let Self::Tls(tls) = self else {
            return None;
        };
        let version = format!("{:?}", tls.conn.protocol_version()?).replace('_', ".");
        let cipher = format!("{:?}", tls.conn.negotiated_cipher_suite()?.suite());
        Some((version, cipher.replace("TLS13_", "TLS_")))
    }

    /// Reads and drops what a client is still sending, so that it gets as far as reading the
    /// error instead of failing on a reset connection.
    fn discard_input(&mut self) {
        let sock = self.socket();
        sock.set_read_timeout(Some(Duration::from_millis(500)));
        let mut scratch = vec![0u8; 64 * 1024];
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            match sock.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    fn peer_client_cert_info(&self) -> Option<ClientCertInfo> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(tls) => extract_peer_client_cert_info(&tls.conn),
        }
    }

    fn shutdown_write_and_drain(&mut self) {
        let mut scratch = [0u8; 1024];
        match self {
            Self::Plain(tcp) => {
                let _ = tcp.tcp.shutdown(Shutdown::Write);
                tcp.set_read_timeout(Some(Duration::from_millis(100)));
                let mut drained = 0usize;
                while drained < 64 * 1024 {
                    match tcp.read(&mut scratch) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained += n,
                    }
                }
            }
            Self::Tls(tls) => {
                tls.conn.send_close_notify();
                let _ = tls.flush();
                let _ = tls.sock.tcp.shutdown(Shutdown::Write);
                tls.sock.set_read_timeout(Some(Duration::from_millis(100)));
                let mut drained = 0usize;
                while drained < 64 * 1024 {
                    match tls.sock.read(&mut scratch) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained += n,
                    }
                }
            }
        }
    }
}

/// Tells a client that has not logged in by the deadline why the connection ends.
fn send_login_timeout(
    conn: &mut ConnStream,
    seq: u8,
    err: &io::Error,
    obs: &ObservabilityRegistry,
) {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        let message = "Got timeout reading communication packets";
        send_terminal_err(conn, seq, 1159, "08S01", message, obs);
    }
}

/// Sends a terminal `ERR` packet and performs a graceful half-close + bounded drain so Windows
/// and Linux peers reliably receive the `ERR` frame rather than a racing TCP RST when unread bytes
/// remain in the kernel receive buffer (e.g. after rejecting an oversized packet).
/// Returns the number of wire bytes successfully written.
fn send_terminal_err(
    conn: &mut ConnStream,
    seq: u8,
    errno: u16,
    sqlstate: &str,
    message: &str,
    observability: &ObservabilityRegistry,
) -> u64 {
    let pkt = encode_err_packet(errno, sqlstate, message);
    let mut out = Vec::with_capacity(4 + pkt.len());
    let _ = write_packet(&mut out, seq, &pkt);
    let sent = if conn.write_all(&out).is_ok() {
        let _ = conn.flush();
        let n = out.len() as u64;
        observability.record_bytes_out(n);
        n
    } else {
        0
    };
    conn.shutdown_write_and_drain();
    sent
}

fn flush_wire_buf(
    conn: &mut ConnStream,
    out_buf: &mut Vec<u8>,
    observability: &ObservabilityRegistry,
) -> io::Result<u64> {
    if !out_buf.is_empty() {
        let len = out_buf.len() as u64;
        conn.write_all(out_buf)?;
        conn.flush()?;
        observability.record_bytes_out(len);
        out_buf.clear();
        if out_buf.capacity() > OUT_BUF_MAX_RETAINED_CAP {
            *out_buf = Vec::with_capacity(4096);
        }
        return Ok(len);
    }
    Ok(0)
}

/// Context passed into `serve_connection` for one accepted TCP client.
pub struct ConnectionContext {
    pub connection_id: u32,
    pub peer_ip: IpAddr,
    pub peer_addr: String,
    pub server_port: u16,
    pub database: String,
    pub max_packet_bytes: usize,
    pub accounts: AccountStore,
    pub catalog: SharedCatalog,
    pub telemetry: ServerTelemetry,
    pub tls_config: Option<Arc<RustlsServerConfig>>,
    pub require_secure_transport: bool,
    /// How long a client may take from connecting to having logged in.
    pub connect_timeout: Duration,
    pub cancel_registry: CancelRegistry,
    pub max_execution_time_ms: Option<u64>,
    /// Block O: server-wide observability registry shared across all connections.
    pub observability: crate::observability::ObservabilityRegistry,
    /// Block R2: optional base directory confining SQL `BACKUP DATABASE TO '<dir>'`.
    pub backup_base_dir: Option<std::path::PathBuf>,
    /// Block N1: lock-free runtime server config and `rustsql.auto.cnf` persistence.
    pub runtime_config: crate::runtime_config::RuntimeConfig,
    /// Block R3: replica lifecycle controller + optional primary listener for `SHOW REPLICAS`.
    pub replica_controller: Option<Arc<crate::replication::ReplicaController>>,
    pub replication_server: Option<Arc<crate::replication::ReplicationServer>>,
}

/// Block O: RAII guard pairing `record_connection_accepted` with exact classification of
/// `Aborted_clients` (authenticated disconnect without `COM_QUIT`) vs `Aborted_connects`
/// (pre-auth handshake/connect abort not already counted via `record_auth_failure`).
struct ConnMetricsGuard<'a> {
    obs: &'a ObservabilityRegistry,
    authenticated: bool,
    clean_quit: bool,
    connect_err_recorded: bool,
}

impl ConnMetricsGuard<'_> {
    fn mark_authenticated(&mut self) {
        self.authenticated = true;
    }

    fn mark_connect_err_recorded(&mut self) {
        self.connect_err_recorded = true;
    }
}

impl Drop for ConnMetricsGuard<'_> {
    fn drop(&mut self) {
        if self.authenticated {
            self.obs.record_connection_closed(!self.clean_quit);
        } else {
            self.obs.record_connection_closed(false);
            if !self.connect_err_recorded {
                self.obs.record_aborted_connect();
            }
        }
    }
}

fn result_format(session: &Session, deprecate_eof: bool) -> ResultFormat {
    let config = session.config();
    ResultFormat {
        schema: config.database.clone().unwrap_or_default(),
        deprecate_eof,
        status_flags: session_status_flags(session),
        binary_results: config.character_set_results.eq_ignore_ascii_case("binary"),
    }
}

/// Handles one `COM_QUERY` command (single-statement or `CLIENT_MULTI_STATEMENTS` batch,
/// including `LOAD DATA LOCAL INFILE` `0xFB` exchange). Returns `false` when the connection must
/// be closed immediately (I/O error, kill, or mid-stream framing abort).
#[allow(clippy::too_many_arguments)]
fn handle_com_query(
    sql: &str,
    mut pkt_reader: Option<&mut PacketReader>,
    conn: &mut ConnStream,
    out_buf: &mut Vec<u8>,
    reply_seq: u8,
    multi_enabled: bool,
    deprecate_eof: bool,
    lenenc_ok_info: bool,
    configured_read_timeout: Option<Duration>,
    session: &mut Session,
    cancel_guard: &crate::auth::CancelGuard,
    observability: &ObservabilityRegistry,
    telemetry: &ServerTelemetry,
    runtime_config: &crate::runtime_config::RuntimeConfig,
    connection_id: u32,
) -> bool {
    let mut next_seq = reply_seq;
    let mut remaining = sql;
    let mut first_stmt = true;
    let mut stmt_count = 0usize;
    let _run_guard = observability.begin_running_query();
    let mut keep_open = true;

    loop {
        let nbe_before = session.config().no_backslash_escapes;
        let stmt_sql = if !multi_enabled {
            if !first_stmt {
                break;
            }
            first_stmt = false;
            remaining = "";
            sql
        } else if first_stmt {
            first_stmt = false;
            match crate::lexer::take_next_statement_for_exec(remaining, nbe_before) {
                Some((s, rest)) => {
                    remaining = rest;
                    s
                }
                None => {
                    // Preserve standalone `""` -> 1065 and `"/* comment */"` -> OK.
                    remaining = "";
                    sql
                }
            }
        } else {
            match crate::lexer::take_next_statement_for_exec(remaining, nbe_before) {
                Some((s, rest)) => {
                    remaining = rest;
                    s
                }
                None => break,
            }
        };

        if cancel_guard.is_killed() {
            keep_open = false;
            break;
        }
        if stmt_count > 0 && cancel_guard.flag().load(Ordering::Acquire) {
            let err = SqlError::query_interrupted();
            let lock_wait_now = session.session_lock_wait_us();
            record_query_observability(
                observability,
                session,
                stmt_sql,
                nbe_before,
                "Query",
                0,
                lock_wait_now,
                0,
                0,
                err.errno,
                connection_id,
            );
            write_packet_in_place(out_buf, next_seq, |buf| {
                encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
            });
            break;
        }
        if stmt_count >= MAX_MULTI_STATEMENTS_PER_QUERY {
            let err = SqlError::syntax(
                format!(
                    "Multi-statement query exceeds maximum of {MAX_MULTI_STATEMENTS_PER_QUERY} statements"
                ),
                None,
            );
            let lock_wait_now = session.session_lock_wait_us();
            record_query_observability(
                observability,
                session,
                stmt_sql,
                nbe_before,
                "Query",
                0,
                lock_wait_now,
                0,
                0,
                err.errno,
                connection_id,
            );
            write_packet_in_place(out_buf, next_seq, |buf| {
                encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
            });
            break;
        }
        stmt_count += 1;

        if is_telemetry_startup_query(stmt_sql) {
            telemetry.record_startup_query(
                connection_id,
                crate::auth::clip_text(stmt_sql.trim(), MAX_TELEMETRY_QUERY_BYTES).to_owned(),
            );
        }
        cancel_guard.set_command_with_mode("Query", "executing", Some(stmt_sql), nbe_before);

        let local_load_stmt = if pkt_reader.is_some() && starts_with_load_keyword(stmt_sql) {
            match crate::parser::parse_statement(stmt_sql, session.config()) {
                Ok(crate::ast::Statement::LoadData(ld)) if ld.local => Some(ld),
                _ => None,
            }
        } else {
            None
        };

        let t0 = Instant::now();
        let lock_wait_before = session.session_lock_wait_us();
        let mut sent_rows: Option<RowStream> = None;
        let exec_res = if let Some(ld) = local_load_stmt {
            let deadline = session.compute_deadline();
            match session.prepare_load_data_local(&ld) {
                Err(err) => Err(err),
                Ok(()) => {
                    next_seq = write_packet_in_place(out_buf, next_seq, |buf| {
                        buf.push(0xFB);
                        buf.extend_from_slice(ld.file_name.as_bytes());
                    });
                    let Ok(sent) = flush_wire_buf(conn, out_buf, observability) else {
                        record_query_observability(
                            observability,
                            session,
                            stmt_sql,
                            nbe_before,
                            "Query",
                            t0.elapsed().as_micros() as u64,
                            lock_wait_before,
                            0,
                            0,
                            1158,
                            connection_id,
                        );
                        keep_open = false;
                        break;
                    };
                    session.record_bytes_sent(sent);

                    let reader = pkt_reader
                        .as_deref_mut()
                        .expect("pkt_reader present for LOAD DATA LOCAL");
                    let max_load_bytes = runtime_config.max_load_data_bytes();
                    let mut payload: Vec<u8> = Vec::new();
                    let mut wait_start = Instant::now();
                    let mut stream_ok = true;
                    loop {
                        if cancel_guard.is_killed() {
                            record_query_observability(
                                observability,
                                session,
                                stmt_sql,
                                nbe_before,
                                "Query",
                                t0.elapsed().as_micros() as u64,
                                lock_wait_before,
                                0,
                                0,
                                1317,
                                connection_id,
                            );
                            stream_ok = false;
                            keep_open = false;
                            break;
                        }
                        if cancel_guard.flag().load(Ordering::Acquire)
                            || deadline.is_some_and(|end| Instant::now() >= end)
                        {
                            let err = SqlError::query_interrupted();
                            record_query_observability(
                                observability,
                                session,
                                stmt_sql,
                                nbe_before,
                                "Query",
                                t0.elapsed().as_micros() as u64,
                                lock_wait_before,
                                0,
                                0,
                                err.errno,
                                connection_id,
                            );
                            let sent = send_terminal_err(
                                conn,
                                next_seq,
                                err.errno,
                                &err.sqlstate,
                                &err.message,
                                observability,
                            );
                            session.record_bytes_sent(sent);
                            stream_ok = false;
                            keep_open = false;
                            break;
                        }
                        let eff_max_pkt = runtime_config.max_allowed_packet();
                        match reader.read_packet(conn, eff_max_pkt) {
                            Ok(Some((pkt_seq, data))) => {
                                if pkt_seq != next_seq {
                                    let err = SqlError::new(
                                        crate::error::ErrorCategory::Protocol,
                                        1156,
                                        "08S01",
                                        format!(
                                            "Got packets out of order (expected {next_seq}, got {pkt_seq})"
                                        ),
                                        None,
                                    );
                                    record_query_observability(
                                        observability,
                                        session,
                                        stmt_sql,
                                        nbe_before,
                                        "Query",
                                        t0.elapsed().as_micros() as u64,
                                        lock_wait_before,
                                        0,
                                        0,
                                        err.errno,
                                        connection_id,
                                    );
                                    let sent = send_terminal_err(
                                        conn,
                                        pkt_seq.wrapping_add(1),
                                        err.errno,
                                        &err.sqlstate,
                                        &err.message,
                                        observability,
                                    );
                                    session.record_bytes_sent(sent);
                                    stream_ok = false;
                                    keep_open = false;
                                    break;
                                }
                                wait_start = Instant::now();
                                let bytes_in = (data.len() + 4) as u64;
                                observability.record_bytes_in(bytes_in);
                                session.record_bytes_received(bytes_in);
                                next_seq = pkt_seq.wrapping_add(1);
                                if data.is_empty() {
                                    break;
                                }
                                let exceeds = payload
                                    .len()
                                    .checked_add(data.len())
                                    .is_none_or(|t| t > max_load_bytes);
                                if exceeds {
                                    let err = SqlError::new(
                                        crate::error::ErrorCategory::LimitExceeded,
                                        1153,
                                        "42000",
                                        format!(
                                            "LOAD DATA LOCAL file exceeds maximum allowed size of {max_load_bytes} bytes"
                                        ),
                                        None,
                                    );
                                    record_query_observability(
                                        observability,
                                        session,
                                        stmt_sql,
                                        nbe_before,
                                        "Query",
                                        t0.elapsed().as_micros() as u64,
                                        lock_wait_before,
                                        0,
                                        0,
                                        err.errno,
                                        connection_id,
                                    );
                                    let sent = send_terminal_err(
                                        conn,
                                        next_seq,
                                        err.errno,
                                        &err.sqlstate,
                                        &err.message,
                                        observability,
                                    );
                                    session.record_bytes_sent(sent);
                                    stream_ok = false;
                                    keep_open = false;
                                    break;
                                }
                                payload.extend_from_slice(data);
                            }
                            Ok(None) => {
                                record_query_observability(
                                    observability,
                                    session,
                                    stmt_sql,
                                    nbe_before,
                                    "Query",
                                    t0.elapsed().as_micros() as u64,
                                    lock_wait_before,
                                    0,
                                    0,
                                    1158,
                                    connection_id,
                                );
                                stream_ok = false;
                                keep_open = false;
                                break;
                            }
                            Err(PacketReadError::TooLarge { seq, .. }) => {
                                let err = SqlError::packet_too_large(eff_max_pkt);
                                record_query_observability(
                                    observability,
                                    session,
                                    stmt_sql,
                                    nbe_before,
                                    "Query",
                                    t0.elapsed().as_micros() as u64,
                                    lock_wait_before,
                                    0,
                                    0,
                                    err.errno,
                                    connection_id,
                                );
                                let sent = send_terminal_err(
                                    conn,
                                    seq.wrapping_add(1),
                                    err.errno,
                                    &err.sqlstate,
                                    &err.message,
                                    observability,
                                );
                                session.record_bytes_sent(sent);
                                stream_ok = false;
                                keep_open = false;
                                break;
                            }
                            Err(PacketReadError::Io(ref err))
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) =>
                            {
                                if cancel_guard.is_killed()
                                    || configured_read_timeout
                                        .is_some_and(|lim| wait_start.elapsed() >= lim)
                                {
                                    let errno = if cancel_guard.is_killed() { 1317 } else { 1158 };
                                    record_query_observability(
                                        observability,
                                        session,
                                        stmt_sql,
                                        nbe_before,
                                        "Query",
                                        t0.elapsed().as_micros() as u64,
                                        lock_wait_before,
                                        0,
                                        0,
                                        errno,
                                        connection_id,
                                    );
                                    stream_ok = false;
                                    keep_open = false;
                                    break;
                                }
                                continue;
                            }
                            Err(PacketReadError::Io(_)) => {
                                record_query_observability(
                                    observability,
                                    session,
                                    stmt_sql,
                                    nbe_before,
                                    "Query",
                                    t0.elapsed().as_micros() as u64,
                                    lock_wait_before,
                                    0,
                                    0,
                                    1158,
                                    connection_id,
                                );
                                stream_ok = false;
                                keep_open = false;
                                break;
                            }
                        }
                    }
                    if !stream_ok {
                        break;
                    }
                    session
                        .execute_load_data_until(&ld, &payload, deadline)
                        .map(|out| match out {
                            QueryOutput::Exec {
                                matched_rows,
                                changed_rows,
                                affected_rows,
                            } => WireQueryOutput::Exec {
                                matched_rows,
                                changed_rows,
                                affected_rows,
                            },
                            QueryOutput::Rows { columns, rows } => {
                                WireQueryOutput::Rows { columns, rows }
                            }
                        })
                }
            }
        } else {
            // What is in `out_buf` has to arrive first.
            let socket = conn.for_rows().filter(|_| out_buf.is_empty());
            let to_client = socket.map(|socket| {
                RowStream::new(socket, result_format(session, deprecate_eof), next_seq)
            });
            let (result, stream) = session.execute_one_wire_to(stmt_sql, to_client);
            // Before anything was sent, an error needs nothing but its own packet.
            sent_rows = stream.filter(|s| result.is_ok() || s.bytes_sent() > 0);
            result
        };

        let duration_us = t0.elapsed().as_micros() as u64;
        let (mut rows_sent, rows_affected, errno) = wire_output_accounting(&exec_res);
        if let Some(stream) = &sent_rows {
            rows_sent = stream.rows();
        }
        record_query_observability(
            observability,
            session,
            stmt_sql,
            nbe_before,
            "Query",
            duration_us,
            lock_wait_before,
            rows_sent,
            rows_affected,
            errno,
            connection_id,
        );
        if cancel_guard.is_killed() && matches!(&exec_res, Err(e) if e.errno == 1317) {
            keep_open = false;
            break;
        }

        let nbe_after = session.config().no_backslash_escapes;
        let more_results = exec_res.is_ok()
            && multi_enabled
            && crate::lexer::take_next_statement_for_exec(remaining, nbe_after).is_some();

        let has_sent_rows = sent_rows.is_some();
        if let Some(stream) = sent_rows {
            let sent = stream.bytes_sent();
            observability.record_bytes_out(sent);
            session.record_bytes_sent(sent);
            if stream.is_broken() {
                keep_open = false;
                break;
            }
            (*out_buf, next_seq) = stream.into_rest();
        }
        match exec_res {
            Ok(_) if has_sent_rows => {
                let status = session_status_flags(session);
                next_seq = write_result_end(out_buf, next_seq, deprecate_eof, status, more_results);
            }
            Ok(WireQueryOutput::Exec { affected_rows, .. }) => {
                let mut status = session_status_flags(session);
                if more_results {
                    status |= SERVER_MORE_RESULTS_EXISTS;
                }
                let info = session.last_info();
                let last_insert_id = session.last_ok_insert_id();
                let warnings = u16::try_from(session.last_warnings().len()).unwrap_or(u16::MAX);
                next_seq = write_packet_in_place(out_buf, next_seq, |buf| {
                    encode_ok_packet_into(
                        buf,
                        affected_rows,
                        last_insert_id,
                        status,
                        warnings,
                        info,
                        lenenc_ok_info,
                    );
                });
            }
            Ok(WireQueryOutput::Rows {
                mut columns,
                mut rows,
            }) => {
                if let Some(charset) = session.results_charset() {
                    charset.recode_result(&mut columns, &mut rows);
                }
                let status = session_status_flags(session);
                let current_db = session.config().database.as_deref().unwrap_or("");
                let binary_results = session
                    .config()
                    .character_set_results
                    .eq_ignore_ascii_case("binary");
                next_seq = write_text_resultset_into(
                    out_buf,
                    next_seq,
                    &columns,
                    &rows,
                    current_db,
                    deprecate_eof,
                    status,
                    binary_results,
                    more_results,
                );
            }
            Ok(WireQueryOutput::WireTextRows { columns, batch }) => {
                let status = session_status_flags(session);
                let current_db = session.config().database.as_deref().unwrap_or("");
                let binary_results = session
                    .config()
                    .character_set_results
                    .eq_ignore_ascii_case("binary");
                next_seq = write_text_resultset_from_wire_batch_into(
                    out_buf,
                    next_seq,
                    &columns,
                    &batch,
                    current_db,
                    deprecate_eof,
                    status,
                    binary_results,
                    more_results,
                );
            }
            Err(err) => {
                write_packet_in_place(out_buf, next_seq, |buf| {
                    encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                });
                break;
            }
        }

        if !more_results {
            break;
        }
        if out_buf.len() > 256 * 1024 {
            let Ok(sent) = flush_wire_buf(conn, out_buf, observability) else {
                keep_open = false;
                break;
            };
            session.record_bytes_sent(sent);
        }
    }

    cancel_guard.set_idle();
    cancel_guard.set_db(session.config().database.clone());
    cancel_guard.clear();
    keep_open
}

/// Handles one MySQL 8.4 classic/binary wire protocol connection from `HandshakeV10` to `COM_QUIT`.
pub fn serve_connection(stream: TcpStream, ctx: ConnectionContext) {
    let _ = stream.set_nodelay(true);
    let peer_tcp = stream.try_clone().ok();
    let login_deadline = Instant::now() + ctx.connect_timeout;
    let mut conn = ConnStream::Plain(ClientSocket::new(stream, login_deadline));
    let mut out_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut handshake_bytes_in: u64 = 0;
    let mut handshake_bytes_out: u64 = 0;

    // Block O: count every accepted connection; the RAII guard records the close exactly once.
    ctx.observability.record_connection_accepted();
    let mut conn_metrics = ConnMetricsGuard {
        obs: &ctx.observability,
        authenticated: false,
        clean_quit: false,
        connect_err_recorded: false,
    };

    let Ok(nonce) = generate_nonce() else {
        return;
    };

    let offered_caps = if ctx.tls_config.is_some() {
        SERVER_CAPABILITIES | CLIENT_SSL
    } else {
        SERVER_CAPABILITIES
    };

    // 1. Send initial HandshakeV10 (seq 0).
    let greeting = encode_handshake_v10_with_caps(ctx.connection_id, &nonce, offered_caps);
    if write_packet(&mut out_buf, 0, &greeting).is_err() {
        return;
    }
    let Ok(sent) = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability) else {
        return;
    };
    handshake_bytes_out = handshake_bytes_out.saturating_add(sent);

    // 2. Read client HandshakeResponse41 OR 32-byte SSLRequest (seq 1).
    let (mut last_seq, mut payload) = match read_packet(
        &mut conn,
        ctx.max_packet_bytes.min(MAX_HANDSHAKE_PACKET_BYTES),
    ) {
        Ok(Some(pkt)) => {
            let n = (pkt.1.len() + 4) as u64;
            ctx.observability.record_bytes_in(n);
            handshake_bytes_in = handshake_bytes_in.saturating_add(n);
            pkt
        }
        Ok(None) => return,
        Err(PacketReadError::TooLarge { seq, .. }) => {
            let err = SqlError::packet_too_large(ctx.max_packet_bytes);
            send_terminal_err(
                &mut conn,
                seq.wrapping_add(1),
                err.errno,
                &err.sqlstate,
                &err.message,
                &ctx.observability,
            );
            return;
        }
        Err(PacketReadError::Io(err)) => {
            send_login_timeout(&mut conn, 1, &err, &ctx.observability);
            return;
        }
    };

    // 2b. Optional TLS upgrade when server has TLS configured and client sent SSLRequest.
    let mut tls_active = false;
    if let Some(ref tls_cfg) = ctx.tls_config
        && payload.len() >= 4
    {
        let raw_caps = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if (raw_caps & CLIENT_SSL) != 0 {
            if (raw_caps & CLIENT_PROTOCOL_41) == 0 {
                let reason = "Client did not negotiate CLIENT_PROTOCOL_41".to_owned();
                ctx.telemetry.record_connection(ConnectionTelemetry {
                    connection_id: ctx.connection_id,
                    username: String::new(),
                    auth_plugin_sent: None,
                    database_requested: None,
                    offered_capabilities: offered_caps,
                    client_capabilities: raw_caps,
                    negotiated_capabilities: offered_caps & raw_caps,
                    authenticated: false,
                    tls_active: false,
                    rejection_reason: Some(reason.clone()),
                    startup_queries: Vec::new(),
                });
                send_terminal_err(
                    &mut conn,
                    last_seq.wrapping_add(1),
                    1235,
                    "42000",
                    &reason,
                    &ctx.observability,
                );
                return;
            }
            let bad_non_ssl = raw_caps & (REJECTED_CLIENT_CAPABILITIES & !CLIENT_SSL);
            if bad_non_ssl != 0 {
                let names = capability_names(bad_non_ssl).join(", ");
                let reason = format!("Unsupported client capability flag(s): {names}");
                ctx.telemetry.record_connection(ConnectionTelemetry {
                    connection_id: ctx.connection_id,
                    username: String::new(),
                    auth_plugin_sent: None,
                    database_requested: None,
                    offered_capabilities: offered_caps,
                    client_capabilities: raw_caps,
                    negotiated_capabilities: offered_caps & raw_caps,
                    authenticated: false,
                    tls_active: false,
                    rejection_reason: Some(reason.clone()),
                    startup_queries: Vec::new(),
                });
                send_terminal_err(
                    &mut conn,
                    last_seq.wrapping_add(1),
                    1235,
                    "42000",
                    &reason,
                    &ctx.observability,
                );
                return;
            }
            if payload.len() != 32 {
                let reason = format!(
                    "Malformed SSLRequest packet ({} bytes, expected 32)",
                    payload.len()
                );
                ctx.telemetry.record_connection(ConnectionTelemetry {
                    connection_id: ctx.connection_id,
                    username: String::new(),
                    auth_plugin_sent: None,
                    database_requested: None,
                    offered_capabilities: offered_caps,
                    client_capabilities: raw_caps,
                    negotiated_capabilities: offered_caps & raw_caps,
                    authenticated: false,
                    tls_active: false,
                    rejection_reason: Some(reason.clone()),
                    startup_queries: Vec::new(),
                });
                send_terminal_err(
                    &mut conn,
                    last_seq.wrapping_add(1),
                    1043,
                    "08S01",
                    &format!("Bad handshake: {reason}"),
                    &ctx.observability,
                );
                return;
            }

            let ConnStream::Plain(tcp) = conn else {
                return;
            };
            let Ok(server_conn) = ServerConnection::new(Arc::clone(tls_cfg)) else {
                return;
            };
            conn = ConnStream::Tls(Box::new(StreamOwned::new(server_conn, tcp)));
            tls_active = true;

            // Read encrypted HandshakeResponse41 (seq 2).
            match read_packet(
                &mut conn,
                ctx.max_packet_bytes.min(MAX_HANDSHAKE_PACKET_BYTES),
            ) {
                Ok(Some((seq2, payload2))) => {
                    let n = (payload2.len() + 4) as u64;
                    ctx.observability.record_bytes_in(n);
                    handshake_bytes_in = handshake_bytes_in.saturating_add(n);
                    last_seq = seq2;
                    payload = payload2;
                }
                Ok(None) => {
                    ctx.telemetry.record_connection(ConnectionTelemetry {
                        connection_id: ctx.connection_id,
                        username: String::new(),
                        auth_plugin_sent: None,
                        database_requested: None,
                        offered_capabilities: offered_caps,
                        client_capabilities: raw_caps,
                        negotiated_capabilities: offered_caps & raw_caps,
                        authenticated: false,
                        tls_active: true,
                        rejection_reason: Some(
                            "TLS peer closed before HandshakeResponse41".to_owned(),
                        ),
                        startup_queries: Vec::new(),
                    });
                    return;
                }
                Err(PacketReadError::TooLarge { seq, .. }) => {
                    let err = SqlError::packet_too_large(ctx.max_packet_bytes);
                    send_terminal_err(
                        &mut conn,
                        seq.wrapping_add(1),
                        err.errno,
                        &err.sqlstate,
                        &err.message,
                        &ctx.observability,
                    );
                    return;
                }
                Err(PacketReadError::Io(err)) => {
                    ctx.telemetry.record_connection(ConnectionTelemetry {
                        connection_id: ctx.connection_id,
                        username: String::new(),
                        auth_plugin_sent: None,
                        database_requested: None,
                        offered_capabilities: offered_caps,
                        client_capabilities: raw_caps,
                        negotiated_capabilities: offered_caps & raw_caps,
                        authenticated: false,
                        tls_active: true,
                        rejection_reason: Some(format!("TLS handshake error: {err}")),
                        startup_queries: Vec::new(),
                    });
                    send_login_timeout(&mut conn, 2, &err, &ctx.observability);
                    return;
                }
            }
        }
    }

    if ctx.require_secure_transport && !tls_active {
        let err = SqlError::secure_transport_required();
        let client_capabilities = if payload.len() >= 4 {
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
        } else {
            0
        };
        ctx.telemetry.record_connection(ConnectionTelemetry {
            connection_id: ctx.connection_id,
            username: String::new(),
            auth_plugin_sent: None,
            database_requested: None,
            offered_capabilities: offered_caps,
            client_capabilities,
            negotiated_capabilities: 0,
            authenticated: false,
            tls_active: false,
            rejection_reason: Some(err.message.clone()),
            startup_queries: Vec::new(),
        });
        send_terminal_err(
            &mut conn,
            last_seq.wrapping_add(1),
            err.errno,
            &err.sqlstate,
            &err.message,
            &ctx.observability,
        );
        return;
    }

    // 3. Parse and validate capabilities.
    let resp = match parse_handshake_response_with_ssl(&payload, tls_active) {
        Ok(r) => r,
        Err(HandshakeReject::UnsupportedCapabilities {
            client_capabilities,
            reason,
        }) => {
            ctx.telemetry.record_connection(ConnectionTelemetry {
                connection_id: ctx.connection_id,
                username: String::new(),
                auth_plugin_sent: None,
                database_requested: None,
                offered_capabilities: offered_caps,
                client_capabilities,
                negotiated_capabilities: offered_caps & client_capabilities,
                authenticated: false,
                tls_active,
                rejection_reason: Some(reason.clone()),
                startup_queries: Vec::new(),
            });
            send_terminal_err(
                &mut conn,
                last_seq.wrapping_add(1),
                1235,
                "42000",
                &reason,
                &ctx.observability,
            );
            return;
        }
        Err(HandshakeReject::Malformed {
            client_capabilities,
            reason,
        }) => {
            ctx.telemetry.record_connection(ConnectionTelemetry {
                connection_id: ctx.connection_id,
                username: String::new(),
                auth_plugin_sent: None,
                database_requested: None,
                offered_capabilities: offered_caps,
                client_capabilities,
                negotiated_capabilities: offered_caps & client_capabilities,
                authenticated: false,
                tls_active,
                rejection_reason: Some(reason.clone()),
                startup_queries: Vec::new(),
            });
            send_terminal_err(
                &mut conn,
                last_seq.wrapping_add(1),
                1043,
                "08S01",
                &format!("Bad handshake: {reason}"),
                &ctx.observability,
            );
            return;
        }
    };

    let negotiated = offered_caps & resp.client_capabilities;
    let found_rows = (negotiated & CLIENT_FOUND_ROWS) != 0;
    let deprecate_eof = (negotiated & CLIENT_DEPRECATE_EOF) != 0;
    // Oracle libmysqlclient (mysql.exe 8.4.9) parses OK.info as a length-encoded string whenever
    // its own CLIENT_SESSION_TRACK bit is set in client_capabilities, even when unoffered by the
    // server; mysql2 drops CLIENT_SESSION_TRACK when unoffered and reads OK.info to EOF.
    let lenenc_ok_info = (resp.client_capabilities & CLIENT_SESSION_TRACK) != 0;

    // 4. Optional AuthSwitchRequest if client used a plugin other than caching_sha2_password.
    let auth_response = match resp.auth_plugin_name.as_deref() {
        Some(plugin) if plugin != AUTH_PLUGIN_CACHING_SHA2_PASSWORD => {
            let switch_pkt = encode_auth_switch_request(&nonce);
            if write_packet(&mut out_buf, last_seq.wrapping_add(1), &switch_pkt).is_err() {
                return;
            }
            let Ok(sent) = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability) else {
                return;
            };
            handshake_bytes_out = handshake_bytes_out.saturating_add(sent);
            match read_packet(
                &mut conn,
                ctx.max_packet_bytes.min(MAX_HANDSHAKE_PACKET_BYTES),
            ) {
                Ok(Some((seq, switch_reply))) => {
                    let n = (switch_reply.len() + 4) as u64;
                    ctx.observability.record_bytes_in(n);
                    handshake_bytes_in = handshake_bytes_in.saturating_add(n);
                    last_seq = seq;
                    switch_reply
                }
                Ok(None) => return,
                Err(PacketReadError::Io(err)) => {
                    let seq = last_seq.wrapping_add(2);
                    send_login_timeout(&mut conn, seq, &err, &ctx.observability);
                    return;
                }
                Err(PacketReadError::TooLarge { seq, .. }) => {
                    let err = SqlError::packet_too_large(ctx.max_packet_bytes);
                    send_terminal_err(
                        &mut conn,
                        seq.wrapping_add(1),
                        err.errno,
                        &err.sqlstate,
                        &err.message,
                        &ctx.observability,
                    );
                    return;
                }
            }
        }
        _ => resp.auth_response.clone(),
    };

    // 5. Constant-time caching_sha2_password fast-auth verification via AccountStore (stage2 only).
    // Extract peer client cert info AFTER reading decrypted HandshakeResponse41 / AuthSwitchReply
    // so TLS 1.3 post-handshake client certificate messages have completed.
    let client_cert_info = conn.peer_client_cert_info();
    let client_cert_verified = client_cert_info.is_some();
    let Some(authed_user) = ctx.accounts.authenticate_connection(
        &resp.username,
        ctx.peer_ip,
        &nonce,
        &auth_response,
        tls_active,
        client_cert_info.as_ref(),
    ) else {
        let err = SqlError::access_denied_for_host(
            &resp.username,
            &ctx.peer_ip.to_string(),
            !auth_response.is_empty(),
        );
        ctx.observability.record_auth_failure();
        log::login_failed(&resp.username, &ctx.peer_addr, "access denied");
        conn_metrics.mark_connect_err_recorded();
        ctx.telemetry.record_connection(ConnectionTelemetry {
            connection_id: ctx.connection_id,
            username: resp.username.clone(),
            auth_plugin_sent: resp.auth_plugin_name.clone(),
            database_requested: resp.database.clone(),
            offered_capabilities: offered_caps,
            client_capabilities: resp.client_capabilities,
            negotiated_capabilities: negotiated,
            authenticated: false,
            tls_active,
            rejection_reason: Some("access denied".to_owned()),
            startup_queries: Vec::new(),
        });
        send_terminal_err(
            &mut conn,
            last_seq.wrapping_add(1),
            err.errno,
            &err.sqlstate,
            &err.message,
            &ctx.observability,
        );
        return;
    };

    // Fast-auth success marker (AuthMoreData [0x01, 0x03]).
    let Ok(next_seq) = write_packet(&mut out_buf, last_seq.wrapping_add(1), &[0x01, 0x03]) else {
        return;
    };

    // Validate requested initial database (if non-empty) against real catalog databases & privileges.
    let initial_database: Option<String> = if let Some(ref db) = resp.database {
        if crate::catalog::is_performance_schema_name(db) {
            if !ctx
                .accounts
                .has_super_or_admin(&authed_user.username, &authed_user.host)
            {
                let _ = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability);
                let err = SqlError::db_access_denied(
                    &authed_user.username,
                    &authed_user.host,
                    "performance_schema",
                    None,
                );
                ctx.observability.record_auth_failure();
                log::login_failed(
                    &resp.username,
                    &ctx.peer_addr,
                    "no access to the requested database",
                );
                conn_metrics.mark_connect_err_recorded();
                ctx.telemetry.record_connection(ConnectionTelemetry {
                    connection_id: ctx.connection_id,
                    username: resp.username.clone(),
                    auth_plugin_sent: resp.auth_plugin_name.clone(),
                    database_requested: resp.database.clone(),
                    offered_capabilities: offered_caps,
                    client_capabilities: resp.client_capabilities,
                    negotiated_capabilities: negotiated,
                    authenticated: false,
                    tls_active,
                    rejection_reason: Some(err.message.clone()),
                    startup_queries: Vec::new(),
                });
                send_terminal_err(
                    &mut conn,
                    next_seq,
                    err.errno,
                    &err.sqlstate,
                    &err.message,
                    &ctx.observability,
                );
                return;
            }
            Some("performance_schema".to_owned())
        } else if crate::catalog::is_reserved_database_name(db) {
            Some("information_schema".to_owned())
        } else if !db.eq_ignore_ascii_case(&ctx.database)
            && !ctx.accounts.has_any_database_privilege(
                &authed_user.username,
                &authed_user.host,
                db,
            )
        {
            let _ = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability);
            let err =
                SqlError::db_access_denied(&authed_user.username, &authed_user.host, db, None);
            ctx.observability.record_auth_failure();
            log::login_failed(
                &resp.username,
                &ctx.peer_addr,
                "no access to the requested database",
            );
            conn_metrics.mark_connect_err_recorded();
            ctx.telemetry.record_connection(ConnectionTelemetry {
                connection_id: ctx.connection_id,
                username: resp.username.clone(),
                auth_plugin_sent: resp.auth_plugin_name.clone(),
                database_requested: resp.database.clone(),
                offered_capabilities: offered_caps,
                client_capabilities: resp.client_capabilities,
                negotiated_capabilities: negotiated,
                authenticated: false,
                tls_active,
                rejection_reason: Some(err.message.clone()),
                startup_queries: Vec::new(),
            });
            send_terminal_err(
                &mut conn,
                next_seq,
                err.errno,
                &err.sqlstate,
                &err.message,
                &ctx.observability,
            );
            return;
        } else if let Some(canonical_db) = ctx.catalog.resolve_database(db) {
            Some(canonical_db)
        } else {
            // Flush fast-auth success before sending terminal ERR on next_seq.
            let _ = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability);
            let err = SqlError::unknown_database(db, None);
            ctx.telemetry.record_connection(ConnectionTelemetry {
                connection_id: ctx.connection_id,
                username: resp.username.clone(),
                auth_plugin_sent: resp.auth_plugin_name.clone(),
                database_requested: resp.database.clone(),
                offered_capabilities: offered_caps,
                client_capabilities: resp.client_capabilities,
                negotiated_capabilities: negotiated,
                authenticated: false,
                tls_active,
                rejection_reason: Some(err.message.clone()),
                startup_queries: Vec::new(),
            });
            send_terminal_err(
                &mut conn,
                next_seq,
                err.errno,
                &err.sqlstate,
                &err.message,
                &ctx.observability,
            );
            return;
        }
    } else {
        None
    };

    ctx.telemetry.record_connection(ConnectionTelemetry {
        connection_id: ctx.connection_id,
        username: authed_user.username.clone(),
        auth_plugin_sent: resp.auth_plugin_name.clone(),
        database_requested: resp.database.clone(),
        offered_capabilities: offered_caps,
        client_capabilities: resp.client_capabilities,
        negotiated_capabilities: negotiated,
        authenticated: true,
        tls_active,
        rejection_reason: None,
        startup_queries: Vec::new(),
    });

    // Final handshake OK packet.
    let ok = encode_ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0, None, lenenc_ok_info);
    if write_packet(&mut out_buf, next_seq, &ok).is_err() {
        return;
    }
    let Ok(sent) = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability) else {
        return;
    };
    handshake_bytes_out = handshake_bytes_out.saturating_add(sent);
    conn_metrics.mark_authenticated();
    conn.socket().logged_in();

    // 6. Initialize per-connection Session, CancelGuard, and PreparedStmtStore.
    let cancel_guard = ctx.cancel_registry.register_connection(
        ctx.connection_id,
        authed_user.username.clone(),
        authed_user.host.clone(),
        ctx.peer_addr.clone(),
        initial_database.clone(),
        peer_tcp,
    );
    let rt_snap = ctx.runtime_config.snapshot();
    let session_cfg = SessionConfig {
        found_rows,
        database: initial_database,
        connection_id: ctx.connection_id,
        port: ctx.server_port,
        current_user: Some(authed_user.username),
        current_host: authed_user.host,
        peer_host: ctx.peer_ip.to_string(),
        tls_active,
        client_cert_verified,
        max_execution_time_ms: (rt_snap.max_execution_time_ms > 0)
            .then_some(rt_snap.max_execution_time_ms),
        lock_wait_timeout_ms: rt_snap.innodb_lock_wait_timeout_secs.saturating_mul(1_000),
        cte_max_recursion_depth: usize::try_from(rt_snap.cte_max_recursion_depth)
            .unwrap_or(usize::MAX),
        max_packet_bytes: rt_snap.max_allowed_packet,
        max_sql_bytes: rt_snap.max_allowed_packet,
        ..SessionConfig::default()
    };
    let mut session = Session::with_shared_catalog(session_cfg, ctx.catalog)
        .with_account_store(ctx.accounts.for_logged_in())
        .with_cancel_flag(cancel_guard.flag())
        .with_cancel_registry(ctx.cancel_registry)
        .with_runtime_config(ctx.runtime_config.clone())
        .with_client_local_files((negotiated & CLIENT_LOCAL_FILES) != 0)
        .with_replication_handles(ctx.replica_controller, ctx.replication_server);
    if let Some(backup_dir) = ctx.backup_base_dir {
        session = session.with_backup_dir(backup_dir);
    }
    session.set_client_address(&ctx.peer_addr);
    session.set_handshake_collation(resp.charset);
    session.set_tls(conn.tls_info());
    session.set_observability(ctx.observability.clone());
    session.record_bytes_received(handshake_bytes_in);
    session.record_bytes_sent(handshake_bytes_out);
    // The limit is the server's `max_prepared_stmt_count`, so one connection has none of its own.
    let prepared_stmt_gauge = ctx.observability.prepared_stmt_gauge();
    let mut prepared_stmts = PreparedStmtStore::new(usize::MAX)
        .counted_in(Arc::clone(&prepared_stmt_gauge), ctx.runtime_config.clone());
    let mut pkt_reader = PacketReader::new();
    let configured_read_timeout = conn.socket().read_timeout;
    let kill_poll_slice = Duration::from_millis(25);
    let effective_poll =
        configured_read_timeout.map_or(kill_poll_slice, |t| t.min(kill_poll_slice));
    conn.socket().set_read_timeout(Some(effective_poll));

    // 7. Command phase loop.
    'cmd_loop: loop {
        if cancel_guard.is_killed() {
            break;
        }
        let mut idle_start = Instant::now();
        let mut received = pkt_reader.received;
        let at_start = received;
        let idle_limit = session.wait_timeout().or(configured_read_timeout);
        let idle_limit = idle_limit.unwrap_or(Duration::from_secs(28_800));
        let (seq, cmd_pkt) = loop {
            let eff_max_pkt = ctx.runtime_config.max_allowed_packet();
            match pkt_reader.read_packet(&mut conn, eff_max_pkt) {
                Ok(Some(pkt)) => {
                    let bytes_in = (pkt.1.len() + 4) as u64;
                    ctx.observability.record_bytes_in(bytes_in);
                    session.record_bytes_received(bytes_in);
                    break pkt;
                }
                Ok(None) => break 'cmd_loop,
                Err(PacketReadError::TooLarge { seq, .. }) => {
                    ctx.observability.record_command_error();
                    session.record_session_error();
                    let err = SqlError::packet_too_large(eff_max_pkt);
                    let sent = send_terminal_err(
                        &mut conn,
                        seq.wrapping_add(1),
                        err.errno,
                        &err.sqlstate,
                        &err.message,
                        &ctx.observability,
                    );
                    session.record_bytes_sent(sent);
                    conn.discard_input();
                    break 'cmd_loop;
                }
                Err(PacketReadError::Io(ref err))
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancel_guard.is_killed() {
                        break 'cmd_loop;
                    }
                    if received != pkt_reader.received {
                        received = pkt_reader.received;
                        idle_start = Instant::now();
                    } else if idle_start.elapsed()
                        >= if received == at_start {
                            idle_limit
                        } else {
                            session.net_read_timeout()
                        }
                    {
                        break 'cmd_loop;
                    }
                    continue;
                }
                Err(PacketReadError::Io(_)) => break 'cmd_loop,
            }
        };

        let reply_seq = seq.wrapping_add(1);
        let Some((&cmd, body)) = cmd_pkt.split_first() else {
            ctx.observability.record_command_error();
            session.record_session_error();
            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                encode_err_packet_into(buf, 1235, "42000", "Empty command packet");
            });
            let Ok(sent) = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability) else {
                break;
            };
            session.record_bytes_sent(sent);
            continue;
        };

        if session.release_requested() {
            break;
        }

        let write_res = match cmd {
            COM_QUIT => {
                conn_metrics.clean_quit = true;
                break;
            }
            COM_PING => {
                ctx.observability.record_simple_command(SimpleCommand::Ping);
                session.record_session_simple_command(SimpleCommand::Ping);
                let status = session_status_flags(&session);
                write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                    encode_ok_packet_into(buf, 0, 0, status, 0, None, lenenc_ok_info);
                });
                Ok(())
            }
            COM_INIT_DB => {
                ctx.observability
                    .record_simple_command(SimpleCommand::InitDb);
                session.record_session_simple_command(SimpleCommand::InitDb);
                let trimmed = body.strip_suffix(&[0]).unwrap_or(body);
                match std::str::from_utf8(trimmed) {
                    Ok(db_name) => {
                        ctx.telemetry.record_startup_query(
                            ctx.connection_id,
                            format!("COM_INIT_DB {db_name}"),
                        );
                        match session.use_database(db_name, None) {
                            Ok(_) => {
                                cancel_guard.set_db(session.config().database.clone());
                                let status = session_status_flags(&session);
                                write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                    encode_ok_packet_into(
                                        buf,
                                        0,
                                        0,
                                        status,
                                        0,
                                        None,
                                        lenenc_ok_info,
                                    );
                                });
                            }
                            Err(err) => {
                                ctx.observability.record_command_error();
                                session.record_session_error();
                                write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                    encode_err_packet_into(
                                        buf,
                                        err.errno,
                                        &err.sqlstate,
                                        &err.message,
                                    );
                                });
                            }
                        }
                    }
                    Err(_) => {
                        ctx.observability.record_command_error();
                        session.record_session_error();
                        write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                            encode_err_packet_into(
                                buf,
                                1049,
                                "42000",
                                "Invalid UTF-8 database name",
                            );
                        });
                    }
                }
                Ok(())
            }
            COM_QUERY => {
                // `mysql < dump.sql` sends the raw bytes of binary values in `_binary` literals.
                let escapes_off = session.config().no_backslash_escapes;
                let text = match session.client_charset() {
                    Some(charset) => crate::dump_text::narrow_sql_text(body, charset, escapes_off)
                        .map(std::borrow::Cow::Owned)
                        .map_err(|_| 0),
                    None => crate::dump_text::sql_text_from_bytes(body, escapes_off),
                };
                match text {
                    Ok(raw_sql) => {
                        let multi_enabled = (negotiated & CLIENT_MULTI_STATEMENTS) != 0;
                        // Release `pkt_reader`'s borrow only when a query may trigger a
                        // `LOAD DATA LOCAL INFILE` (`0xFB`) client packet exchange; all normal
                        // queries remain strictly zero-allocation.
                        let may_load_local = starts_with_load_keyword(&raw_sql)
                            || (multi_enabled
                                && raw_sql
                                    .as_bytes()
                                    .windows(5)
                                    .any(|w| w.eq_ignore_ascii_case(b"local")));
                        let keep_open = if may_load_local {
                            let owned = raw_sql.into_owned();
                            handle_com_query(
                                &owned,
                                Some(&mut pkt_reader),
                                &mut conn,
                                &mut out_buf,
                                reply_seq,
                                multi_enabled,
                                deprecate_eof,
                                lenenc_ok_info,
                                configured_read_timeout,
                                &mut session,
                                &cancel_guard,
                                &ctx.observability,
                                &ctx.telemetry,
                                &ctx.runtime_config,
                                ctx.connection_id,
                            )
                        } else {
                            handle_com_query(
                                &raw_sql,
                                None,
                                &mut conn,
                                &mut out_buf,
                                reply_seq,
                                multi_enabled,
                                deprecate_eof,
                                lenenc_ok_info,
                                configured_read_timeout,
                                &mut session,
                                &cancel_guard,
                                &ctx.observability,
                                &ctx.telemetry,
                                &ctx.runtime_config,
                                ctx.connection_id,
                            )
                        };
                        if !keep_open {
                            break 'cmd_loop;
                        }
                    }
                    Err(_) => {
                        ctx.observability.record_command_error();
                        session.record_session_error();
                        write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                            encode_err_packet_into(
                                buf,
                                1064,
                                "42000",
                                "Query payload is not valid UTF-8",
                            );
                        });
                    }
                }
                Ok(())
            }
            COM_STMT_PREPARE => {
                ctx.observability
                    .record_simple_command(SimpleCommand::StmtPrepare);
                session.record_session_simple_command(SimpleCommand::StmtPrepare);
                let text = match session.client_charset() {
                    Some(charset) => charset
                        .decode(body)
                        .map(std::borrow::Cow::Owned)
                        .map_err(|_| ()),
                    None => std::str::from_utf8(body)
                        .map(std::borrow::Cow::Borrowed)
                        .map_err(|_| ()),
                };
                match text.as_deref() {
                    Ok(sql) => {
                        // Checked again when the statement is stored, but refuse before parsing.
                        let max_stmts = ctx.runtime_config.max_prepared_stmt_count();
                        if prepared_stmt_gauge.count() >= max_stmts {
                            ctx.observability.record_command_error();
                            session.record_session_error();
                            let err = SqlError::max_prepared_stmts_exceeded(max_stmts);
                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                            });
                            Ok(())
                        } else {
                            match session.prepare_statement(sql) {
                                Ok((num_params, cols)) => {
                                    let param_types = session.config().functions.take_param_types();
                                    let prepare_db = session.config().database.clone();
                                    match prepared_stmts.insert_with_db(
                                        sql.to_owned(),
                                        prepare_db,
                                        num_params,
                                        cols.len(),
                                    ) {
                                        Ok(stmt_id) => {
                                            let status = session_status_flags(&session);
                                            let current_db =
                                                session.config().database.as_deref().unwrap_or("");
                                            let binary_results = session
                                                .config()
                                                .character_set_results
                                                .eq_ignore_ascii_case("binary");
                                            let sent = write_stmt_prepare_response(
                                                &mut out_buf,
                                                reply_seq,
                                                stmt_id,
                                                num_params,
                                                &param_types,
                                                &cols,
                                                current_db,
                                                deprecate_eof,
                                                status,
                                                binary_results,
                                            );
                                            prepared_stmts.set_param_types(stmt_id, param_types);
                                            sent.map(|_| ())
                                        }
                                        Err(err) => {
                                            ctx.observability.record_command_error();
                                            session.record_session_error();
                                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                                encode_err_packet_into(
                                                    buf,
                                                    err.errno,
                                                    &err.sqlstate,
                                                    &err.message,
                                                );
                                            });
                                            Ok(())
                                        }
                                    }
                                }
                                Err(err) => {
                                    ctx.observability.record_command_error();
                                    session.record_session_error();
                                    write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                        encode_err_packet_into(
                                            buf,
                                            err.errno,
                                            &err.sqlstate,
                                            &err.message,
                                        );
                                    });
                                    Ok(())
                                }
                            }
                        }
                    }
                    Err(_) => {
                        ctx.observability.record_command_error();
                        session.record_session_error();
                        write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                            encode_err_packet_into(
                                buf,
                                1064,
                                "42000",
                                "Prepare payload is not valid UTF-8",
                            );
                        });
                        Ok(())
                    }
                }
            }
            COM_STMT_EXECUTE => match decode_stmt_execute_full(body, &mut prepared_stmts) {
                Ok(mut decoded) => {
                    if let Some(charset) = session.client_charset() {
                        for (param, is_string) in
                            decoded.params.iter_mut().zip(&decoded.string_wire_raw)
                        {
                            let bytes = match param {
                                Value::Text(t) => t.as_bytes(),
                                Value::Bytes(b) if *is_string => b,
                                _ => continue,
                            };
                            if let Ok(text) = charset.decode(bytes) {
                                *param = Value::Text(text);
                            }
                        }
                    }
                    bind_param_types(&decoded.param_types, &mut decoded.params);
                    let no_backslash_escapes = session.config().no_backslash_escapes;
                    cancel_guard.set_command_with_mode(
                        "Execute",
                        "executing",
                        Some(&decoded.sql),
                        no_backslash_escapes,
                    );
                    let _run_guard = ctx.observability.begin_running_query();
                    let t0 = Instant::now();
                    let lock_wait_before = session.session_lock_wait_us();
                    let exec_res = session.execute_with_params_in_db_and_meta(
                        &decoded.sql,
                        &decoded.params,
                        decoded.prepare_db.as_deref(),
                        &decoded.string_wire_raw,
                    );
                    let duration_us = t0.elapsed().as_micros() as u64;
                    let (rows_sent, rows_affected, errno) = query_output_accounting(&exec_res);
                    session.record_session_stmt_execute();
                    record_query_observability(
                        &ctx.observability,
                        &mut session,
                        &decoded.sql,
                        no_backslash_escapes,
                        "Execute",
                        duration_us,
                        lock_wait_before,
                        rows_sent,
                        rows_affected,
                        errno,
                        ctx.connection_id,
                    );
                    cancel_guard.set_idle();
                    cancel_guard.set_db(session.config().database.clone());
                    cancel_guard.clear();
                    if cancel_guard.is_killed() && matches!(&exec_res, Err(e) if e.errno == 1317) {
                        break;
                    }
                    match exec_res {
                        Ok(QueryOutput::Exec { affected_rows, .. }) => {
                            let status = session_status_flags(&session);
                            let info = session.last_info();
                            let last_insert_id = session.last_ok_insert_id();
                            let warnings =
                                u16::try_from(session.last_warnings().len()).unwrap_or(u16::MAX);
                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                encode_ok_packet_into(
                                    buf,
                                    affected_rows,
                                    last_insert_id,
                                    status,
                                    warnings,
                                    info,
                                    lenenc_ok_info,
                                );
                            });
                            Ok(())
                        }
                        Ok(QueryOutput::Rows {
                            mut columns,
                            mut rows,
                        }) => {
                            if let Some(charset) = session.results_charset() {
                                charset.recode_result(&mut columns, &mut rows);
                            }
                            let status = session_status_flags(&session);
                            let current_db = session.config().database.as_deref().unwrap_or("");
                            let binary_results = session
                                .config()
                                .character_set_results
                                .eq_ignore_ascii_case("binary");
                            write_binary_resultset(
                                &mut out_buf,
                                reply_seq,
                                &columns,
                                &rows,
                                current_db,
                                deprecate_eof,
                                status,
                                binary_results,
                            )
                        }
                        Err(err) => {
                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                            });
                            Ok(())
                        }
                    }
                }
                Err(err) => {
                    ctx.observability.record_command_error();
                    session.record_session_error();
                    write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                        encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                    });
                    Ok(())
                }
            },
            COM_STMT_SEND_LONG_DATA => {
                // MySQL never replies to this command, not even with an error.
                prepared_stmts.send_long_data(body, ctx.runtime_config.max_allowed_packet());
                continue;
            }
            COM_STMT_CLOSE => {
                ctx.observability
                    .record_simple_command(SimpleCommand::StmtClose);
                session.record_session_simple_command(SimpleCommand::StmtClose);
                if body.len() >= 4 {
                    let stmt_id = u32::from_le_bytes(body[0..4].try_into().expect("4 bytes"));
                    prepared_stmts.remove(stmt_id);
                }
                // MySQL spec: COM_STMT_CLOSE sends NO response packet.
                continue;
            }
            COM_STMT_RESET => {
                ctx.observability
                    .record_simple_command(SimpleCommand::StmtReset);
                session.record_session_simple_command(SimpleCommand::StmtReset);
                if body.len() < 4 {
                    ctx.observability.record_command_error();
                    session.record_session_error();
                    let err = SqlError::invalid_stmt_args("Truncated COM_STMT_RESET packet");
                    write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                        encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                    });
                } else {
                    let stmt_id = u32::from_le_bytes(body[0..4].try_into().expect("4 bytes"));
                    match prepared_stmts.reset_stmt(stmt_id) {
                        Ok(()) => {
                            let status = session_status_flags(&session);
                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                encode_ok_packet_into(buf, 0, 0, status, 0, None, lenenc_ok_info);
                            });
                        }
                        Err(err) => {
                            ctx.observability.record_command_error();
                            session.record_session_error();
                            write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                                encode_err_packet_into(buf, err.errno, &err.sqlstate, &err.message);
                            });
                        }
                    }
                }
                Ok(())
            }
            COM_RESET_CONNECTION => {
                ctx.observability
                    .record_simple_command(SimpleCommand::ResetConnection);
                session.record_session_simple_command(SimpleCommand::ResetConnection);
                session.reset_connection();
                prepared_stmts.clear();
                cancel_guard.set_db(session.config().database.clone());
                cancel_guard.clear();
                let status = session_status_flags(&session);
                write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                    encode_ok_packet_into(buf, 0, 0, status, 0, None, lenenc_ok_info);
                });
                Ok(())
            }
            other => {
                ctx.observability.record_command_error();
                session.record_session_error();
                let msg = format!("Unsupported command 0x{other:02X}");
                write_packet_in_place(&mut out_buf, reply_seq, |buf| {
                    encode_err_packet_into(buf, 1235, "42000", &msg);
                });
                Ok(())
            }
        };

        if write_res.is_err() {
            break;
        }
        let Ok(sent) = flush_wire_buf(&mut conn, &mut out_buf, &ctx.observability) else {
            break;
        };
        session.record_bytes_sent(sent);
        if cancel_guard.is_killed() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caching_sha2_password_scramble_verifies_in_constant_time() {
        let creds = AuthCredentials::new("lab", "secret-pw-123").unwrap();
        let nonce = generate_nonce().unwrap();
        assert!(nonce.iter().all(|&b| (0x21..=0x7E).contains(&b)));

        let token = compute_caching_sha2_scramble("secret-pw-123", &nonce);
        assert!(creds.verify_scramble("lab", &nonce, &token));
        assert!(!creds.verify_scramble("other", &nonce, &token));
        assert!(!creds.verify_scramble("lab", &nonce, &[0u8; 32]));
        assert!(!creds.verify_scramble("lab", &nonce, &[]));
    }

    #[test]
    fn credentials_reject_empty_password_and_redact_debug() {
        assert!(AuthCredentials::new("lab", "").is_err());
        assert!(AuthCredentials::new("", "pw").is_err());
        let creds = AuthCredentials::new("lab", "super-secret-value").unwrap();
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn lenenc_int_roundtrip() {
        for &n in &[
            0u64,
            1,
            250,
            251,
            65_535,
            65_536,
            16_777_215,
            16_777_216,
            1u64 << 40,
        ] {
            let mut buf = Vec::new();
            write_lenenc_int(&mut buf, n);
            let mut pos = 0;
            assert_eq!(read_lenenc_int(&buf, &mut pos).unwrap(), n);
            assert_eq!(pos, buf.len());
        }
    }

    struct ChunkedReader<'a> {
        chunks: &'a [Result<&'a [u8], io::ErrorKind>],
        idx: usize,
        offset: usize,
        read_calls: usize,
    }

    impl<'a> ChunkedReader<'a> {
        fn new(chunks: &'a [Result<&'a [u8], io::ErrorKind>]) -> Self {
            Self {
                chunks,
                idx: 0,
                offset: 0,
                read_calls: 0,
            }
        }
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_calls += 1;
            let Some(item) = self.chunks.get(self.idx) else {
                return Ok(0);
            };
            match *item {
                Err(kind) => {
                    self.idx += 1;
                    self.offset = 0;
                    Err(io::Error::new(kind, "injected error"))
                }
                Ok(data) => {
                    let rem = &data[self.offset..];
                    let n = rem.len().min(buf.len());
                    buf[..n].copy_from_slice(&rem[..n]);
                    self.offset += n;
                    if self.offset == data.len() {
                        self.idx += 1;
                        self.offset = 0;
                    }
                    Ok(n)
                }
            }
        }
    }

    #[test]
    fn packet_reader_reads_single_pipelined_drip_and_large_packets() {
        // 1. Multiple pipelined packets fetched in a single read() call.
        let mut wire = Vec::new();
        write_packet(&mut wire, 0, b"\x03SELECT 1").unwrap();
        write_packet(&mut wire, 1, b"").unwrap();
        write_packet(&mut wire, 2, b"\x0e").unwrap();

        let chunks = [Ok(wire.as_slice())];
        let mut src = ChunkedReader::new(&chunks);
        let mut reader = PacketReader::new();

        let (seq0, p0) = reader
            .read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!((seq0, p0), (0, b"\x03SELECT 1".as_slice()));
        assert_eq!(src.read_calls, 1);

        let (seq1, p1) = reader
            .read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!((seq1, p1), (1, b"".as_slice()));
        assert_eq!(src.read_calls, 1);

        let (seq2, p2) = reader
            .read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!((seq2, p2), (2, b"\x0e".as_slice()));
        assert_eq!(src.read_calls, 1);

        assert!(
            reader
                .read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .is_none()
        );

        // 2. Fragmented header + payload + Interrupted retries + compaction across packets.
        let mut frag_wire = Vec::new();
        write_packet(&mut frag_wire, 7, b"abcd").unwrap();
        write_packet(&mut frag_wire, 8, b"efghij").unwrap();
        let frag_chunks = [
            Err(io::ErrorKind::Interrupted),
            Ok(&frag_wire[..2]),
            Ok(&frag_wire[2..5]),
            Err(io::ErrorKind::Interrupted),
            Ok(&frag_wire[5..10]),
            Ok(&frag_wire[10..13]),
            Ok(&frag_wire[13..]),
        ];
        let mut frag_src = ChunkedReader::new(&frag_chunks);
        let mut frag_reader = PacketReader::new();
        assert_eq!(
            frag_reader
                .read_packet(&mut frag_src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap(),
            Some((7, b"abcd".as_slice()))
        );
        assert_eq!(
            frag_reader
                .read_packet(&mut frag_src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap(),
            Some((8, b"efghij".as_slice()))
        );
        assert!(
            frag_reader
                .read_packet(&mut frag_src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .is_none()
        );

        // 3. Payload larger than initial 8192-byte buffer grows safely.
        let big_payload = vec![b'X'; PACKET_READER_INITIAL_BUF + 2048];
        let mut big_wire = Vec::new();
        write_packet(&mut big_wire, 3, &big_payload).unwrap();
        let big_chunks = [Ok(&big_wire[..4096]), Ok(&big_wire[4096..])];
        let mut big_src = ChunkedReader::new(&big_chunks);
        let mut big_reader = PacketReader::new();
        let (seq_big, p_big) = big_reader
            .read_packet(&mut big_src, DEFAULT_MAX_PACKET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(seq_big, 3);
        assert_eq!(p_big, big_payload.as_slice());
        assert!(
            big_reader
                .read_packet(&mut big_src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn packet_reader_rejects_oversized_and_truncated_packets() {
        let oversized_hdr = [0x05, 0x00, 0x00, 0x09];
        let chunks = [Ok(oversized_hdr.as_slice())];
        let mut src = ChunkedReader::new(&chunks);
        let mut reader = PacketReader::new();
        match reader.read_packet(&mut src, 4) {
            Err(PacketReadError::TooLarge {
                len: 5,
                max: 4,
                seq: 9,
            }) => {}
            other => panic!("expected TooLarge, got {other:?}"),
        }

        let trunc_hdr = [0x01, 0x00];
        let chunks = [Ok(trunc_hdr.as_slice())];
        let mut src = ChunkedReader::new(&chunks);
        let mut reader = PacketReader::new();
        match reader.read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES) {
            Err(PacketReadError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected UnexpectedEof, got {other:?}"),
        }

        let trunc_body = [0x0A, 0x00, 0x00, 0x01, b'a', b'b', b'c', b'd'];
        let chunks = [Ok(trunc_body.as_slice())];
        let mut src = ChunkedReader::new(&chunks);
        let mut reader = PacketReader::new();
        match reader.read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES) {
            Err(PacketReadError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected UnexpectedEof, got {other:?}"),
        }

        let mut wire = Vec::new();
        write_packet(&mut wire, 0, b"ok").unwrap();
        wire.extend_from_slice(&[0x03, 0x00]);
        let chunks = [Ok(wire.as_slice())];
        let mut src = ChunkedReader::new(&chunks);
        let mut reader = PacketReader::new();
        assert_eq!(
            reader
                .read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES)
                .unwrap(),
            Some((0, b"ok".as_slice()))
        );
        match reader.read_packet(&mut src, DEFAULT_MAX_PACKET_BYTES) {
            Err(PacketReadError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected UnexpectedEof, got {other:?}"),
        }
    }

    #[test]
    fn write_packet_in_place_matches_write_packet_including_multichunk() {
        for &(seq, payload) in &[
            (0u8, b"".as_slice()),
            (1, b"hello world"),
            (255, b"wrap-seq"),
        ] {
            let mut expected = b"prefix".to_vec();
            let exp_seq = write_packet(&mut expected, seq, payload).unwrap();

            let mut actual = b"prefix".to_vec();
            let act_seq = write_packet_in_place(&mut actual, seq, |buf| {
                buf.extend_from_slice(payload);
            });
            assert_eq!(act_seq, exp_seq);
            assert_eq!(actual, expected);
        }

        for extra in [0usize, 5] {
            let big = vec![0x5Au8; MAX_MYSQL_PACKET_CHUNK + extra];
            let mut expected = b"hdr".to_vec();
            let exp_seq = write_packet(&mut expected, 254, &big).unwrap();

            let mut actual = b"hdr".to_vec();
            let act_seq = write_packet_in_place(&mut actual, 254, |buf| {
                buf.extend_from_slice(&big);
            });
            assert_eq!(act_seq, exp_seq);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn write_text_resultset_into_matches_wire_format() {
        let cols = [
            ColumnMeta::new("id", "t", ColumnType::BigInt, true, true),
            ColumnMeta::new("n", "t", ColumnType::Int, false, false),
            ColumnMeta::new("f", "t", ColumnType::Double, false, false),
            ColumnMeta::new("s", "t", ColumnType::Varchar(64), false, false),
        ];
        let rows = [
            vec![
                Value::BigInt(1),
                Value::Int(-42),
                Value::float(3.25),
                Value::Text("alpha".to_owned()),
            ],
            vec![
                Value::BigInt(i64::MIN),
                Value::Null,
                Value::float(f64::MAX),
                Value::Text(String::new()),
            ],
        ];

        for deprecate_eof in [false, true] {
            let mut expected = Vec::new();
            let mut seq = 1u8;
            let mut count_payload = Vec::new();
            write_lenenc_int(&mut count_payload, cols.len() as u64);
            seq = write_packet(&mut expected, seq, &count_payload).unwrap();
            for col in &cols {
                let def = encode_column_definition(col, "app");
                seq = write_packet(&mut expected, seq, &def).unwrap();
            }
            if !deprecate_eof {
                let eof = encode_eof_packet(0, SERVER_STATUS_AUTOCOMMIT);
                seq = write_packet(&mut expected, seq, &eof).unwrap();
            }
            for row in &rows {
                let mut row_buf = Vec::new();
                for val in row {
                    match val {
                        Value::Null => row_buf.push(0xFB),
                        other => write_lenenc_str(&mut row_buf, other.to_string().as_bytes()),
                    }
                }
                seq = write_packet(&mut expected, seq, &row_buf).unwrap();
            }
            if deprecate_eof {
                let term = encode_resultset_ok_terminator(SERVER_STATUS_AUTOCOMMIT, 0);
                write_packet(&mut expected, seq, &term).unwrap();
            } else {
                let eof = encode_eof_packet(0, SERVER_STATUS_AUTOCOMMIT);
                write_packet(&mut expected, seq, &eof).unwrap();
            }

            let mut actual = Vec::new();
            let _next = write_text_resultset_into(
                &mut actual,
                1,
                &cols,
                &rows,
                "app",
                deprecate_eof,
                SERVER_STATUS_AUTOCOMMIT,
                false,
                false,
            );
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn packet_reader_shrinks_after_large_packet_preserving_pipelined_bytes() {
        let large_a = vec![0xABu8; 64 * 1024];
        let small = b"\x03SELECT 1".to_vec();
        let large_b = vec![0xCDu8; 40 * 1024];

        // 1. Large packet followed by pipelined small packet: shrinks to initial buf while
        // preserving the small packet's unread bytes intact.
        let mut wire = Vec::new();
        write_packet(&mut wire, 0, &large_a).unwrap();
        write_packet(&mut wire, 1, &small).unwrap();
        let mut cursor = io::Cursor::new(wire);
        let mut pr = PacketReader::new();
        {
            let (s0, p0) = pr
                .read_packet(&mut cursor, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(s0, 0);
            assert_eq!(p0, large_a.as_slice());
        }
        assert!(pr.buf.capacity() >= 4 + large_a.len());
        {
            let (s1, p1) = pr
                .read_packet(&mut cursor, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(s1, 1);
            assert_eq!(p1, small.as_slice());
        }
        assert_eq!(pr.buf.capacity(), PACKET_READER_INITIAL_BUF);
        assert!(
            pr.read_packet(&mut cursor, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .is_none()
        );

        // 2. Two back-to-back pipelined large packets: both read cleanly, then shrink on next
        // read before going idle/EOF.
        let mut wire2 = Vec::new();
        write_packet(&mut wire2, 2, &large_a).unwrap();
        write_packet(&mut wire2, 3, &large_b).unwrap();
        let mut cursor2 = io::Cursor::new(wire2);
        let mut pr2 = PacketReader::new();
        {
            let (s2, p2) = pr2
                .read_packet(&mut cursor2, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(s2, 2);
            assert_eq!(p2, large_a.as_slice());
        }
        {
            let (s3, p3) = pr2
                .read_packet(&mut cursor2, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(s3, 3);
            assert_eq!(p3, large_b.as_slice());
        }
        assert!(
            pr2.read_packet(&mut cursor2, DEFAULT_MAX_PACKET_BYTES)
                .unwrap()
                .is_none()
        );
        assert_eq!(pr2.buf.capacity(), PACKET_READER_INITIAL_BUF);
    }

    #[test]
    fn column_definition_and_text_row_encode_new_types() {
        use crate::types::{
            DecimalVal, MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME,
            MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY, parse_date_str,
            parse_datetime_str,
        };

        let cols = [
            ColumnMeta::new("b", "t", ColumnType::TinyInt, true, false),
            ColumnMeta::new(
                "price",
                "t",
                ColumnType::Decimal {
                    precision: 10,
                    scale: 2,
                },
                true,
                false,
            ),
            ColumnMeta::new("d", "t", ColumnType::Date, false, false),
            ColumnMeta::new("dt", "t", ColumnType::DateTime, false, false),
            ColumnMeta::new("ts", "t", ColumnType::Timestamp, true, false),
            ColumnMeta::new("body", "t", ColumnType::Text, false, false),
        ];

        let expected_meta = [
            (CHARSET_BINARY, 4u32, MYSQL_TYPE_TINY, 0u8),
            (CHARSET_BINARY, 12u32, MYSQL_TYPE_NEWDECIMAL, 2u8),
            (CHARSET_BINARY, 10u32, MYSQL_TYPE_DATE, 0u8),
            (CHARSET_BINARY, 19u32, MYSQL_TYPE_DATETIME, 0u8),
            (CHARSET_BINARY, 19u32, MYSQL_TYPE_TIMESTAMP, 0u8),
            (CHARSET_UTF8MB4_BIN, 65_535 * 4, MYSQL_TYPE_BLOB, 0u8),
        ];
        for (col, (exp_cs, exp_len, exp_type, exp_dec)) in cols.iter().zip(expected_meta) {
            let def = encode_column_definition(col, "app");
            let fixed_start = def.len() - 12;
            assert_eq!(def[fixed_start - 1], 0x0C);
            let cs = u16::from_le_bytes([def[fixed_start], def[fixed_start + 1]]);
            let clen = u32::from_le_bytes([
                def[fixed_start + 2],
                def[fixed_start + 3],
                def[fixed_start + 4],
                def[fixed_start + 5],
            ]);
            let mtype = def[fixed_start + 6];
            let dec = def[fixed_start + 9];
            assert_eq!((cs, clen, mtype, dec), (exp_cs, exp_len, exp_type, exp_dec));
        }

        let row = vec![
            Value::TinyInt(-1),
            Value::Decimal(DecimalVal::new(1999, 2)),
            Value::Date(parse_date_str("2026-12-17").unwrap()),
            Value::DateTime(parse_datetime_str("2026-12-17 13:45:09").unwrap()),
            Value::DateTime(parse_datetime_str("2026-12-17 13:45:09.123456").unwrap()),
            Value::Text("hello world".to_owned()),
        ];
        let mut actual = Vec::new();
        encode_text_row_into(&mut actual, &[], &row);
        let mut expected = Vec::new();
        for s in [
            "-1",
            "19.99",
            "2026-12-17",
            "2026-12-17 13:45:09",
            "2026-12-17 13:45:09.123456",
            "hello world",
        ] {
            write_lenenc_str(&mut expected, s.as_bytes());
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn wire_text_batch_matches_standard_text_resultset_byte_for_byte() {
        use crate::catalog::ColumnDef;
        use crate::storage::format::{
            RawColSpan, encode_raw_row_text_cells, encode_row, scan_raw_row_spans,
        };
        use crate::types::{DecimalVal, parse_date_str, parse_datetime_str};

        let col = |name: &str, col_type: ColumnType, not_null: bool, primary_key: bool| ColumnDef {
            name: name.to_owned(),
            col_type,
            temporal_fsp: 0,
            not_null,
            primary_key,
            auto_increment: false,
            default_current_timestamp: false,
            default_current_timestamp_fsp: 0,
            collation: if col_type.is_text_like() {
                crate::collation::Collation::Utf8mb4Bin
            } else {
                crate::collation::Collation::Binary
            },
            zerofill: false,
            display_width: None,
            enum_values: Vec::new(),
            extra: None,
            generated: None,
        };
        let schema_cols = vec![
            col("id", ColumnType::BigInt, true, true),
            col("flag", ColumnType::TinyInt, false, false),
            col("cnt", ColumnType::Int, false, false),
            col("price", ColumnType::Double, false, false),
            col(
                "amt",
                ColumnType::Decimal {
                    precision: 10,
                    scale: 2,
                },
                false,
                false,
            ),
            col("d", ColumnType::Date, false, false),
            col("dt", ColumnType::DateTime, false, false),
            col("sku", ColumnType::Varchar(64), false, false),
        ];
        let proj = [7usize, 0, 3, 4, 1, 2, 5, 6];
        let col_metas: Vec<ColumnMeta> = proj
            .iter()
            .map(|&i| {
                let c = &schema_cols[i];
                ColumnMeta::new(&c.name, "t", c.col_type, c.not_null, c.primary_key)
            })
            .collect();

        let full_rows = vec![
            vec![
                Value::BigInt(1),
                Value::TinyInt(-1),
                Value::Int(-42),
                Value::float(105.5),
                Value::Decimal(DecimalVal::new(-1999, 2)),
                Value::Date(parse_date_str("2026-12-17").unwrap()),
                Value::DateTime(parse_datetime_str("2026-12-17 09:05:01").unwrap()),
                Value::Text("SKU-0001".to_owned()),
            ],
            vec![
                Value::BigInt(9_000_000_000_000),
                Value::Null,
                Value::Int(0),
                Value::float(-0.0),
                Value::Decimal(DecimalVal::new(0, 2)),
                Value::Null,
                Value::DateTime(parse_datetime_str("2026-12-17 09:05:01.000789").unwrap()),
                Value::Text("café".to_owned()),
            ],
        ];
        let proj_rows: Vec<Vec<Value>> = full_rows
            .iter()
            .map(|r| proj.iter().map(|&i| r[i].clone()).collect())
            .collect();

        let mut arena = Vec::new();
        let mut row_spans = Vec::new();
        let mut col_spans: [RawColSpan; 64] = [(0, 0, 0); 64];
        for r in &full_rows {
            let encoded = encode_row(r);
            scan_raw_row_spans(&encoded, &schema_cols, schema_cols.len(), &mut col_spans).unwrap();
            let start = arena.len();
            encode_raw_row_text_cells(&encoded, &schema_cols, &col_spans, &proj, &mut arena)
                .unwrap();
            row_spans.push((start, arena.len() - start));
        }
        let batch = WireTextRowBatch {
            arena,
            rows: row_spans,
        };

        for deprecate_eof in [false, true] {
            let mut std_buf = Vec::new();
            let mut fast_buf = Vec::new();
            let _next_std = write_text_resultset_into(
                &mut std_buf,
                1,
                &col_metas,
                &proj_rows,
                "app",
                deprecate_eof,
                SERVER_STATUS_AUTOCOMMIT,
                false,
                false,
            );
            let _next_fast = write_text_resultset_from_wire_batch_into(
                &mut fast_buf,
                1,
                &col_metas,
                &batch,
                "app",
                deprecate_eof,
                SERVER_STATUS_AUTOCOMMIT,
                false,
                false,
            );
            assert_eq!(fast_buf, std_buf, "deprecate_eof={deprecate_eof}");
        }
    }

    #[test]
    fn column_definition_uses_binary_charset_when_character_set_results_is_binary() {
        let col_vc = ColumnMeta::new("ddl", "t", ColumnType::Varchar(1024), true, false);
        let col_txt = ColumnMeta::new("body", "t", ColumnType::Text, false, false);
        let col_json = ColumnMeta::new("doc", "t", ColumnType::Json, false, false);
        for col in [&col_vc, &col_txt, &col_json] {
            let mut normal = Vec::new();
            encode_column_definition_into_with_charset(&mut normal, col, "app", false);
            let mut bin = Vec::new();
            encode_column_definition_into_with_charset(&mut bin, col, "app", true);
            let normal_cs =
                u16::from_le_bytes([normal[normal.len() - 12], normal[normal.len() - 11]]);
            let bin_cs = u16::from_le_bytes([bin[bin.len() - 12], bin[bin.len() - 11]]);
            assert_eq!(normal_cs, CHARSET_UTF8MB4_BIN);
            assert_eq!(bin_cs, CHARSET_BINARY);
        }
    }
}
