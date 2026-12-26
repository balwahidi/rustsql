use std::fmt;
use std::io::{self, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::ServerConfig as RustlsServerConfig;

use crate::admin::{HotBackupReport, hot_backup_shared_catalog};
use crate::auth::{AccountStore, CancelRegistry, Privilege};
use crate::binary_proto::TlsServerConfig;
use crate::catalog::{Catalog, SharedCatalog};
use crate::error::SqlError;
use crate::log::{self, LogLevel};
use crate::memory::{MemoryLimits, MemoryPool, SessionMemory};
use crate::metrics_http::MetricsHttpServer;
use crate::observability::{
    DEFAULT_LONG_QUERY_TIME_MS, DEFAULT_MAX_SLOW_LOG_BYTES, ObservabilityRegistry, SlowQueryConfig,
};
use crate::protocol::{
    ConnectionContext, DEFAULT_MAX_PACKET_BYTES, ServerTelemetry, encode_err_packet,
    serve_connection, write_packet,
};
use crate::spill::DEFAULT_MAX_SPILL_BYTES;
use crate::storage::PersistentStoreConfig;
use crate::storage::mvcc::DEFAULT_MAX_UNDO_BYTES;

/// Default hard cap on concurrent authenticated/handshaking connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// MySQL's default `connect_timeout`.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Stack reserved for each connection thread. Parsing, binding and evaluation recurse along the
/// syntax tree, up to `parser::MAX_EXPR_DEPTH` levels for a statement and as many again through
/// views, at about 4 KiB a level (6 KiB for nested parentheses). Stacks are committed only as they
/// are used, so an idle connection pays in address space, not memory.
///
/// Unoptimized builds reserve more for the same limits: they give every `match` arm's locals their
/// own slot, so one level of nested function calls takes about 170 KiB.
pub const CONNECTION_THREAD_STACK_BYTES: usize = if cfg!(debug_assertions) {
    512 * 1024 * 1024
} else {
    32 * 1024 * 1024
};

/// Translates wildcard listener addresses (`0.0.0.0:p`, `[::]:p`) to loopback for Windows-safe
/// self-connect accept wakeups during shutdown.
pub(crate) fn wakeup_connect_addr(local_addr: SocketAddr) -> SocketAddr {
    match local_addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, v4.port()))
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::V6(SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            v6.port(),
            0,
            0,
        )),
        other => other,
    }
}

/// Configuration for the MySQL protocol listener (defaults to loopback `127.0.0.1`).
#[derive(Clone)]
pub struct ServerConfig {
    pub bind_address: IpAddr,
    pub replication_bind_address: Option<IpAddr>,
    pub allow_insecure_non_loopback: bool,
    pub port: u16,
    pub user: String,
    password: String,
    pub database: String,
    pub max_connections: usize,
    pub max_packet_bytes: usize,
    /// Bound on the row history kept for open snapshots (`None` = the catalog's own).
    pub max_undo_bytes: Option<usize>,
    /// Bound on what one transaction may change (`None` = the catalog's own).
    pub max_transaction_bytes: Option<usize>,
    /// What one query, and all of them together, may hold in memory.
    pub memory_limits: MemoryLimits,
    /// What the temporary files of one query may take on disk.
    pub max_spill_bytes: u64,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    /// How long a client may take from connecting to having logged in.
    pub connect_timeout: Duration,
    pub data_dir: Option<PathBuf>,
    pub wal_archive_dir: Option<PathBuf>,
    // Stage 7 + Block N2: TLS / mTLS configuration and query execution timeout budget.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_ca: Option<PathBuf>,
    pub tls_require_client_cert: bool,
    pub tls_config: Option<Arc<RustlsServerConfig>>,
    pub max_execution_time_ms: Option<u64>,
    // Block O: observability configuration.
    /// Optional loopback metrics/health HTTP port (`None` = disabled).
    pub metrics_port: Option<u16>,
    /// Optional JSONL slow-query log path (`None` = disabled).
    pub slow_query_log: Option<PathBuf>,
    /// Slow-query threshold in milliseconds (default `DEFAULT_LONG_QUERY_TIME_MS` = 1000).
    pub long_query_time_ms: u64,
    // Block R2: optional base directory restricting SQL `BACKUP DATABASE TO '<dir>'` targets.
    pub backup_base_dir: Option<PathBuf>,
    // Block N1: `LOAD DATA LOCAL INFILE` master switch (default `false`) and server-side
    // `--secure-file-priv <DIR>` directory (`None` disables server-side `LOAD DATA INFILE`).
    pub local_infile: bool,
    pub secure_file_priv: Option<PathBuf>,
    /// Start although the file with the accounts of the database is missing. The configured
    /// administrator is then the only account.
    pub new_accounts: bool,
    // Block R3: Async WAL-streaming replication settings.
    /// Optional replication listener port (`None` = disabled, `Some(0)` = ephemeral).
    pub replication_port: Option<u16>,
    /// Maximum concurrent replicas connected to this primary.
    pub max_replicas: usize,
    /// In-memory completed WAL segment retention cap (`None` = 64 MiB when replication enabled, 0 otherwise).
    pub wal_keep_bytes: Option<u64>,
    /// Optional primary replication endpoint (`host:port`) turning this server into a standby.
    pub replica_of: Option<String>,
    /// Replication username for connecting to `--replica-of`.
    pub replica_user: Option<String>,
    /// Replication password (loaded only from env var, never CLI args).
    replica_password: Option<String>,
    /// Optional PEM CA certificate path enabling TLS verification to `--replica-of`.
    pub replica_tls_ca: Option<PathBuf>,
    /// What to log on standard error (nothing by default).
    pub log_level: LogLevel,
    /// Optional standby client certificate/key paths enabling mTLS to `--replica-of`.
    pub replica_tls_cert: Option<PathBuf>,
    pub replica_tls_key: Option<PathBuf>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_address", &self.bind_address)
            .field("replication_bind_address", &self.replication_bind_address)
            .field(
                "allow_insecure_non_loopback",
                &self.allow_insecure_non_loopback,
            )
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("database", &self.database)
            .field("max_connections", &self.max_connections)
            .field("max_packet_bytes", &self.max_packet_bytes)
            .field("max_undo_bytes", &self.max_undo_bytes)
            .field("max_transaction_bytes", &self.max_transaction_bytes)
            .field("memory_limits", &self.memory_limits)
            .field("max_spill_bytes", &self.max_spill_bytes)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("data_dir", &self.data_dir)
            .field("wal_archive_dir", &self.wal_archive_dir)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_ca", &self.tls_ca)
            .field("tls_require_client_cert", &self.tls_require_client_cert)
            .field("tls_config_loaded", &self.tls_config.is_some())
            .field("max_execution_time_ms", &self.max_execution_time_ms)
            .field("metrics_port", &self.metrics_port)
            .field("slow_query_log", &self.slow_query_log)
            .field("long_query_time_ms", &self.long_query_time_ms)
            .field("backup_base_dir", &self.backup_base_dir)
            .field("local_infile", &self.local_infile)
            .field("secure_file_priv", &self.secure_file_priv)
            .field("replication_port", &self.replication_port)
            .field("max_replicas", &self.max_replicas)
            .field("wal_keep_bytes", &self.wal_keep_bytes)
            .field("replica_of", &self.replica_of)
            .field("replica_user", &self.replica_user)
            .field(
                "replica_password",
                &self.replica_password.as_ref().map(|_| "<redacted>"),
            )
            .field("replica_tls_ca", &self.replica_tls_ca)
            .field("log_level", &self.log_level)
            .field("replica_tls_cert", &self.replica_tls_cert)
            .field("replica_tls_key", &self.replica_tls_key)
            .finish()
    }
}

impl ServerConfig {
    pub fn new(
        port: u16,
        user: impl Into<String>,
        password: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        Self {
            bind_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            replication_bind_address: None,
            allow_insecure_non_loopback: false,
            port,
            user: user.into(),
            password: password.into(),
            database: database.into(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            max_undo_bytes: None,
            max_transaction_bytes: None,
            memory_limits: MemoryLimits::of_machine(),
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            read_timeout: None,
            write_timeout: Some(Duration::from_secs(30)),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            data_dir: None,
            wal_archive_dir: None,
            tls_cert: None,
            tls_key: None,
            tls_ca: None,
            tls_require_client_cert: false,
            tls_config: None,
            max_execution_time_ms: None,
            metrics_port: None,
            slow_query_log: None,
            long_query_time_ms: DEFAULT_LONG_QUERY_TIME_MS,
            backup_base_dir: None,
            local_infile: false,
            secure_file_priv: None,
            new_accounts: false,
            replication_port: None,
            max_replicas: crate::replication::DEFAULT_MAX_REPLICAS,
            wal_keep_bytes: None,
            replica_of: None,
            replica_user: None,
            replica_password: None,
            replica_tls_ca: None,
            log_level: LogLevel::Off,
            replica_tls_cert: None,
            replica_tls_key: None,
        }
    }

    /// Block N2: overrides the MySQL listener bind IP (default `127.0.0.1`).
    pub fn with_bind_address(mut self, addr: IpAddr) -> Self {
        self.bind_address = addr;
        self
    }

    /// Block N2: overrides the replication listener bind IP (default `127.0.0.1`).
    pub fn with_replication_bind_address(mut self, addr: IpAddr) -> Self {
        self.replication_bind_address = Some(addr);
        self
    }

    /// Block N2: explicitly permits plaintext listeners on non-loopback interfaces.
    pub fn with_allow_insecure_non_loopback(mut self, allow: bool) -> Self {
        self.allow_insecure_non_loopback = allow;
        self
    }

    /// Block N2: configures a PEM CA bundle for verifying client certificates (mTLS).
    pub fn with_tls_ca(mut self, ca: impl Into<PathBuf>) -> Self {
        self.tls_ca = Some(ca.into());
        self
    }

    /// Block N2: requires every TLS client to present a CA-verified certificate.
    pub fn with_tls_require_client_cert(mut self, required: bool) -> Self {
        self.tls_require_client_cert = required;
        self
    }

    /// Block N2: configures standby mTLS client certificate and private key for `--replica-of`.
    pub fn with_replica_tls_client_cert(
        mut self,
        cert: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        self.replica_tls_cert = Some(cert.into());
        self.replica_tls_key = Some(key.into());
        self
    }

    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    pub fn with_max_packet_bytes(mut self, max_packet_bytes: usize) -> Self {
        self.max_packet_bytes = max_packet_bytes;
        self
    }

    /// Logs events of the server and its storage on standard error. The level is process-wide.
    pub fn with_log_level(mut self, level: LogLevel) -> Self {
        self.log_level = level;
        self
    }

    pub fn with_max_undo_bytes(mut self, max_undo_bytes: usize) -> Self {
        self.max_undo_bytes = Some(max_undo_bytes);
        self
    }

    pub fn with_max_transaction_bytes(mut self, max_transaction_bytes: usize) -> Self {
        self.max_transaction_bytes = Some(max_transaction_bytes);
        self
    }

    /// Limits what queries hold in memory.
    pub fn with_memory_limits(mut self, limits: MemoryLimits) -> Self {
        self.memory_limits = limits;
        self
    }

    /// Limits the temporary files of one query.
    pub fn with_max_spill_bytes(mut self, bytes: u64) -> Self {
        self.max_spill_bytes = bytes;
        self
    }

    pub fn with_read_timeout(mut self, read_timeout: Option<Duration>) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self
    }

    /// Block R1: archives completed WAL generations into `dir` before checkpoint recycling
    /// (requires `with_data_dir`).
    pub fn with_wal_archive_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.wal_archive_dir = Some(dir.into());
        self
    }

    // Stage 7:
    pub fn with_tls_files(mut self, cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        self.tls_cert = Some(cert.into());
        self.tls_key = Some(key.into());
        self
    }

    pub fn with_tls_config(mut self, tls_config: Arc<RustlsServerConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    pub fn with_max_execution_time_ms(mut self, ms: Option<u64>) -> Self {
        self.max_execution_time_ms = ms;
        self
    }

    /// Block O: enables the loopback metrics/health HTTP endpoint on `127.0.0.1:<port>`
    /// (`0` = ephemeral port, useful for tests).
    pub fn with_metrics_port(mut self, port: u16) -> Self {
        self.metrics_port = Some(port);
        self
    }

    /// Block O: enables the JSONL slow-query log at `path`.
    pub fn with_slow_query_log(mut self, path: impl Into<PathBuf>) -> Self {
        self.slow_query_log = Some(path.into());
        self
    }

    /// Block O: sets the slow-query threshold in milliseconds (`0` logs every query).
    pub fn with_long_query_time_ms(mut self, ms: u64) -> Self {
        self.long_query_time_ms = ms;
        self
    }

    /// Block R2: restricts SQL `BACKUP DATABASE TO '<dir>'` destinations under `dir`.
    pub fn with_backup_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.backup_base_dir = Some(dir.into());
        self
    }

    /// Block N1: enables or disables `LOAD DATA LOCAL INFILE` server-side (default `false`).
    pub fn with_local_infile(mut self, enabled: bool) -> Self {
        self.local_infile = enabled;
        self
    }

    /// Starts with new accounts if the file with those of the database is missing.
    pub fn with_new_accounts(mut self, enabled: bool) -> Self {
        self.new_accounts = enabled;
        self
    }

    /// Block N1: confines server-side `LOAD DATA INFILE` reads to existing non-symlink `dir`.
    pub fn with_secure_file_priv(mut self, dir: impl Into<PathBuf>) -> Self {
        self.secure_file_priv = Some(dir.into());
        self
    }

    /// Block R3: enables the loopback primary replication listener on `127.0.0.1:<port>`.
    pub fn with_replication_port(mut self, port: u16) -> Self {
        self.replication_port = Some(port);
        self
    }

    /// Block R3: sets the maximum concurrent connected replicas on the primary.
    pub fn with_max_replicas(mut self, max_replicas: usize) -> Self {
        self.max_replicas = max_replicas;
        self
    }

    /// Block R3: sets the bounded in-memory completed WAL segment retention cap.
    pub fn with_wal_keep_bytes(mut self, bytes: u64) -> Self {
        self.wal_keep_bytes = Some(bytes);
        self
    }

    /// Block R3: configures this server as an async standby replicating from `primary_addr`.
    pub fn with_replica_of(
        mut self,
        primary_addr: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.replica_of = Some(primary_addr.into());
        self.replica_user = Some(user.into());
        self.replica_password = Some(password.into());
        self
    }

    /// Block R3: configures PEM CA bundle verification for TLS replication to `--replica-of`.
    pub fn with_replica_tls_ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.replica_tls_ca = Some(path.into());
        self
    }

    /// Block R3: returns the configured replication password if set.
    pub fn replica_password(&self) -> Option<&str> {
        self.replica_password.as_deref()
    }
}

/// How long [`LoopbackServer::shutdown`] waits for connections that are about to end.
const LEAVING_GRACE: Duration = Duration::from_millis(500);

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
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

/// Creating this file in the data directory asks the server to stop.
pub const STOP_FILE_NAME: &str = "rustsql.stop";

/// How often `AUTO_INCREMENT` values of uncommitted and rolled-back rows are written down. A
/// server that is killed can hand out again only those that it handed out within this time.
const AUTO_INC_SAVE_INTERVAL: Duration = Duration::from_millis(500);

/// How long shutdown waits for connections to end before it closes their sockets, and again
/// before it goes on without them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Loopback-only (`127.0.0.1`) MySQL 8.4 classic protocol server for Stage 2.
pub struct LoopbackServer {
    local_addr: SocketAddr,
    database: String,
    catalog: SharedCatalog,
    telemetry: ServerTelemetry,
    accounts: AccountStore,
    cancel_registry: CancelRegistry,
    tls_enabled: bool,
    active_connections: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    /// Saves `AUTO_INCREMENT` marks every [`AUTO_INC_SAVE_INTERVAL`]; dropping the sender ends it.
    auto_inc_saver: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
    /// Block O: server-wide observability registry shared with every connection.
    observability: ObservabilityRegistry,
    /// Block O: optional loopback metrics/health HTTP server.
    metrics_server: Option<MetricsHttpServer>,
    /// Block R2: optional base directory confining SQL `BACKUP DATABASE TO '<dir>'`.
    backup_base_dir: Option<PathBuf>,
    /// Block N1: lock-free runtime config and `rustsql.auto.cnf` persistence.
    runtime_config: crate::runtime_config::RuntimeConfig,
    /// Block R3: replica lifecycle controller + optional primary replication listener.
    replica_controller: Arc<crate::replication::ReplicaController>,
    replication_server: Option<Arc<crate::replication::ReplicationServer>>,
}

fn validate_network_and_tls_config(config: &ServerConfig) -> io::Result<()> {
    match (&config.tls_cert, &config.tls_key) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Both --tls-cert and --tls-key must be specified together",
            ));
        }
    }
    let has_tls_files = config.tls_cert.is_some() && config.tls_key.is_some();
    let has_tls = config.tls_config.is_some() || has_tls_files;
    if config.tls_ca.is_some() && !has_tls_files {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-ca requires --tls-cert and --tls-key",
        ));
    }
    if config.tls_require_client_cert && config.tls_ca.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-require-client-cert requires --tls-ca",
        ));
    }
    match (&config.replica_tls_cert, &config.replica_tls_key) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Both --replica-tls-cert and --replica-tls-key must be specified together",
            ));
        }
    }
    if config.replica_tls_cert.is_some()
        && (config.replica_of.is_none() || config.replica_tls_ca.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--replica-tls-cert and --replica-tls-key require --replica-of and --replica-tls-ca",
        ));
    }
    if !crate::auth::normalize_ip(config.bind_address).is_loopback()
        && !has_tls
        && !config.allow_insecure_non_loopback
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback --bind-address requires TLS (--tls-cert and --tls-key) unless --allow-insecure-non-loopback is set",
        ));
    }
    if let Some(repl_ip) = config.replication_bind_address {
        if config.replication_port.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--replication-bind-address requires --replication-port",
            ));
        }
        if !crate::auth::normalize_ip(repl_ip).is_loopback()
            && !has_tls
            && !config.allow_insecure_non_loopback
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-loopback --replication-bind-address requires TLS (--tls-cert and --tls-key) unless --allow-insecure-non-loopback is set",
            ));
        }
    }
    Ok(())
}

fn load_server_tls(config: &ServerConfig) -> io::Result<Option<Arc<RustlsServerConfig>>> {
    validate_network_and_tls_config(config)?;
    if let Some(tls) = &config.tls_config {
        if config.tls_cert.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose a prebuilt TLS configuration or TLS files",
            ));
        }
        return Ok(Some(Arc::clone(tls)));
    }
    let (Some(cert), Some(key)) = (&config.tls_cert, &config.tls_key) else {
        return Ok(None);
    };
    match &config.tls_ca {
        Some(ca) => TlsServerConfig::from_pem_files_with_client_ca(
            cert,
            key,
            ca,
            config.tls_require_client_cert,
        )
        .map(Some),
        None => TlsServerConfig::from_pem_files(cert, key).map(Some),
    }
}

/// From where the administrator must be able to log in: from loopback, and if the server listens on
/// one other address, from that one, which is where connections of the same machine come from.
fn bootstrap_addresses(bind_address: IpAddr) -> Vec<IpAddr> {
    let mut addresses = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    if bind_address.is_ipv6() {
        addresses.push(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    let bind_address = crate::auth::normalize_ip(bind_address);
    if !bind_address.is_unspecified() && !bind_address.is_loopback() {
        addresses.push(bind_address);
    }
    addresses
}

impl LoopbackServer {
    /// Binds a `LoopbackServer`, opening a persistent `SharedCatalog` when `config.data_dir` is
    /// set or an empty in-memory `SharedCatalog` otherwise.
    pub fn bind(config: ServerConfig) -> io::Result<Self> {
        let tls_config = load_server_tls(&config)?;
        // Opening the store can persist a new archive binding. Reject invalid output roots first.
        let mut pre_archive = config.wal_archive_dir.clone();
        if pre_archive.is_none()
            && let Some(data) = &config.data_dir
        {
            pre_archive = crate::storage::load_persisted_wal_archive_config(data)
                .map_err(|err| io::Error::other(err.to_string()))?
                .map(|cfg| cfg.archive_dir);
        }
        let pre_backup_dir = match config.backup_base_dir.as_deref() {
            Some(base) => Some(
                crate::admin::validate_backup_base_dir(
                    base,
                    config.data_dir.as_deref(),
                    pre_archive.as_deref(),
                )
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.message))?,
            ),
            None => None,
        };
        if let Some(sfp) = config.secure_file_priv.as_deref() {
            crate::load_data::validate_secure_file_priv_dir(
                sfp,
                config.data_dir.as_deref(),
                pre_archive.as_deref(),
                pre_backup_dir.as_deref(),
            )
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.message))?;
        }
        // Block R3: refuse `--wal-archive-dir` on a standby at startup (avoid timeline mixing).
        if config.replica_of.is_some() && config.wal_archive_dir.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--wal-archive-dir cannot be used on a standby replica (--replica-of)",
            ));
        }
        if config.replica_of.is_some() && config.data_dir.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--replica-of requires --data-dir",
            ));
        }
        if config.replication_port.is_some() && config.data_dir.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--replication-port requires --data-dir",
            ));
        }
        if config.log_level != LogLevel::Off {
            log::set_level(config.log_level);
        }
        log::write(
            LogLevel::Info,
            &format!(
                "starting RustSQL {}, {}",
                env!("CARGO_PKG_VERSION"),
                config.data_dir.as_ref().map_or_else(
                    || "in memory".to_owned(),
                    |dir| format!("data directory '{}'", dir.display())
                )
            ),
        );
        let standby_mode = config.replica_of.is_some();
        let wal_keep_bytes = config.wal_keep_bytes.unwrap_or_else(|| {
            if config.replication_port.is_some() {
                // Room for the largest commit a replica may still have to fetch.
                let largest = config
                    .max_transaction_bytes
                    .unwrap_or(crate::storage::tx::DEFAULT_MAX_TRANSACTION_BYTES)
                    as u64;
                crate::storage::tx::DEFAULT_WAL_KEEP_BYTES.max(largest.saturating_mul(2))
            } else {
                0
            }
        });
        let catalog = match &config.data_dir {
            Some(dir) => SharedCatalog::from_catalog(
                Catalog::open_with_config(
                    dir,
                    PersistentStoreConfig {
                        wal_archive_dir: config.wal_archive_dir.clone(),
                        standby_mode,
                        wal_keep_bytes,
                        ..PersistentStoreConfig::default()
                    },
                )
                .map_err(|err| io::Error::other(err.to_string()))?,
            ),
            None if config.wal_archive_dir.is_some() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--wal-archive-dir requires --data-dir",
                ));
            }
            None => SharedCatalog::new(),
        };
        if let Some(metrics) = catalog.recovery_metrics() {
            log::write(
                LogLevel::Info,
                &format!(
                    "recovery: replayed {} transactions ({} pages), discarded {} uncommitted and {} bytes of torn log in {} ms",
                    metrics.replayed_txs,
                    metrics.replayed_pages,
                    metrics.discarded_uncommitted_txs,
                    metrics.truncated_tail_bytes,
                    metrics.duration_us / 1_000
                ),
            );
        }
        let removed = crate::spill::remove_abandoned_spill_dirs(&std::env::temp_dir());
        if removed > 0 {
            log::write(
                LogLevel::Info,
                &format!("removed {removed} spill directories left by processes that have ended"),
            );
        }
        // A stop file left from before is not a request. The catalog holds the directory's lock.
        if let Some(dir) = &config.data_dir {
            let _ = std::fs::remove_file(dir.join(STOP_FILE_NAME));
        }
        Self::bind_configured(config, catalog, tls_config)
    }

    /// Binds a `LoopbackServer` sharing `catalog` across all connections.
    pub fn bind_with_catalog(config: ServerConfig, catalog: SharedCatalog) -> io::Result<Self> {
        let tls_config = load_server_tls(&config)?;
        Self::bind_configured(config, catalog, tls_config)
    }

    fn bind_configured(
        mut config: ServerConfig,
        catalog: SharedCatalog,
        tls_config: Option<Arc<RustlsServerConfig>>,
    ) -> io::Result<Self> {
        // The attached store owns the auth/config files and defines import containment.
        if let Some(actual) = catalog.data_dir() {
            if let Some(requested) = &config.data_dir
                && requested.canonicalize()? != actual.canonicalize()?
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "configured data directory differs from the attached catalog",
                ));
            }
            config.data_dir = Some(actual.to_path_buf());
        }
        if config.database.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Database name must not be empty",
            ));
        }
        if config.max_connections == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_connections must be at least 1",
            ));
        }
        if config.max_packet_bytes < 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_packet_bytes must be at least 64",
            ));
        }

        let effective_wal_archive_dir = catalog
            .wal_archive_dir()
            .or_else(|| config.wal_archive_dir.clone());
        let backup_base_dir = match config.backup_base_dir.as_deref() {
            Some(dir) => Some(
                crate::admin::validate_backup_base_dir(
                    dir,
                    config.data_dir.as_deref(),
                    effective_wal_archive_dir.as_deref(),
                )
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.message))?,
            ),
            None => None,
        };

        // Block N1: validate `--secure-file-priv` and load `rustsql.auto.cnf` BEFORE touching
        // `AccountStore::open_or_init` so invalid startup configs fail cleanly without creating
        // side-effect files.
        if let Some(bytes) = config.max_undo_bytes {
            catalog.mvcc().set_max_undo_bytes(bytes);
        }
        if let Some(bytes) = config.max_transaction_bytes {
            catalog.set_max_transaction_bytes(bytes);
        }
        // Pages that running statements still see are history too. Like all queries together they
        // may also take a quarter of their limit, however little row history is allowed.
        let row_history = config.max_undo_bytes.unwrap_or(DEFAULT_MAX_UNDO_BYTES);
        let query_share = usize::try_from(config.memory_limits.total / 4).unwrap_or(usize::MAX);
        catalog.set_max_page_history_bytes(row_history.max(query_share));
        let runtime_config = crate::runtime_config::RuntimeConfig::from_server_config(
            &config,
            effective_wal_archive_dir.as_deref(),
            backup_base_dir.as_deref(),
        )?;

        let standby_mode = config.replica_of.is_some();
        {
            let cat = catalog.lock();
            let store = cat.persistent_store();
            if standby_mode != store.is_some_and(|s| s.is_standby())
                || (config.replication_port.is_some() && (standby_mode || store.is_none()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "replication requires a compatible persistent catalog, with no cascading standby",
                ));
            }
        }
        if standby_mode && effective_wal_archive_dir.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--wal-archive-dir cannot be used on a standby replica (--replica-of)",
            ));
        }
        // A seeded standby has no accounts before its first start.
        if let Some(dir) = &config.data_dir
            && !standby_mode
            && !config.new_accounts
            && catalog.has_accounts()
            && !dir.join("rustsql.auth").exists()
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "rustsql.auth is missing in '{}': it held the accounts and privileges of this database. Put it back, or restore the directory from a backup. To start with '{}' as the only account, use --new-accounts",
                    dir.display(),
                    config.user
                ),
            ));
        }
        catalog
            .ensure_startup_database(&config.database, !standby_mode)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let accounts = match &config.data_dir {
            Some(dir) => {
                let auth_path = dir.join("rustsql.auth");
                if auth_path.exists() {
                    let store = AccountStore::open_existing(&auth_path)?;
                    {
                        let cat_guard = catalog.lock();
                        store.validate_or_upgrade_legacy_table_grants(&cat_guard)?;
                    }
                    store
                } else {
                    // The rows are there, so accounts may have been too. A database that the
                    // command line made has none, so this is no reason to refuse the start.
                    if !standby_mode && catalog.lock().table_names().next().is_some() {
                        log::write(
                            LogLevel::Warn,
                            &format!(
                                "the database has tables but no rustsql.auth: only the account \
                                 '{}' of the command line exists; if there were others, stop the \
                                 server and restore the file from a backup",
                                config.user
                            ),
                        );
                    }
                    AccountStore::new_file(auth_path)?
                }
            }
            None => AccountStore::new_in_memory(&config.user, &config.password)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?,
        };
        // Without `SUPER` nobody could promote a standby or create accounts on it.
        let privileges = match standby_mode {
            true => Privilege::ALL_WITH_GRANT | Privilege::SUPER,
            false => Privilege::ALL_WITH_GRANT,
        };
        for address in bootstrap_addresses(config.bind_address) {
            let created = accounts.ensure_bootstrap_host(
                &config.user,
                &config.password,
                address,
                privileges,
            )?;
            if created && !address.is_loopback() {
                log::write(
                    LogLevel::Info,
                    &format!(
                        "created the account '{}'@'{address}' for the address that the server \
                         listens on",
                        config.user
                    ),
                );
            }
        }
        if config.data_dir.is_some() && !standby_mode {
            catalog
                .note_accounts()
                .map_err(|err| io::Error::other(err.to_string()))?;
        }

        let tls_enabled = tls_config.is_some();

        let bind_addr = SocketAddr::new(config.bind_address, config.port);
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let bound_port = local_addr.port();

        let telemetry = ServerTelemetry::new();
        let cancel_registry = CancelRegistry::new();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let next_conn_id = Arc::new(AtomicU32::new(1));

        // Block O: build the observability registry first — fails fast when the slow-query
        // log path cannot be opened/created. Always apply `config.long_query_time_ms` even
        // when the slow-query log file is disabled so `Slow_queries` / `@@long_query_time`
        // honor `--long-query-time-ms` / `with_long_query_time_ms`.
        let slow_cfg = config.slow_query_log.as_ref().map(|path| SlowQueryConfig {
            path: path.clone(),
            long_query_time_ms: runtime_config.long_query_time_us() / 1_000,
            max_file_bytes: DEFAULT_MAX_SLOW_LOG_BYTES,
        });
        let observability = ObservabilityRegistry::new(slow_cfg)?;
        observability.set_long_query_time_us(runtime_config.long_query_time_us());

        // Block O: optional loopback metrics/health HTTP server (never touches L2 on scrapes).
        let metrics_server = match config.metrics_port {
            Some(mport) => Some(MetricsHttpServer::bind(
                mport,
                catalog.clone(),
                observability.clone(),
                Arc::clone(&shutdown),
            )?),
            None => None,
        };

        // Block R3: configure primary replication listener (if requested) and replica controller.
        let replication_server = match config.replication_port {
            Some(rport) => {
                if let Some(wal) = catalog.wal_coordinator() {
                    let keep = config
                        .wal_keep_bytes
                        .unwrap_or(crate::storage::tx::DEFAULT_WAL_KEEP_BYTES);
                    wal.set_wal_keep_bytes(keep);
                    if let Some(dir) = catalog.data_dir() {
                        crate::storage::replwal::enable(dir, keep).map_err(io::Error::other)?;
                    }
                }
                let repl_bind_ip = config
                    .replication_bind_address
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                Some(Arc::new(crate::replication::ReplicationServer::bind_on(
                    repl_bind_ip,
                    rport,
                    config.max_replicas,
                    catalog.clone(),
                    accounts.clone(),
                    tls_config.clone(),
                    Arc::clone(&shutdown),
                )?))
            }
            None => None,
        };
        let replica_controller = match &config.replica_of {
            Some(primary_addr) => {
                let rep_user = config
                    .replica_user
                    .clone()
                    .unwrap_or_else(|| config.user.clone());
                let rep_pw = config
                    .replica_password
                    .clone()
                    .unwrap_or_else(|| config.password.clone());
                let mut rcfg =
                    crate::replication::ReplicaConfig::new(primary_addr.clone(), rep_user, rep_pw);
                if let Some(ref ca) = config.replica_tls_ca {
                    rcfg = rcfg.with_tls_ca(ca.clone());
                }
                if let (Some(cert), Some(key)) = (&config.replica_tls_cert, &config.replica_tls_key)
                {
                    rcfg = rcfg.with_tls_client_cert(cert.clone(), key.clone());
                }
                crate::replication::ReplicaController::standby(
                    rcfg,
                    catalog.clone(),
                    runtime_config.clone(),
                )
            }
            None => crate::replication::ReplicaController::primary(
                catalog.clone(),
                runtime_config.clone(),
            ),
        };

        let accept_catalog = catalog.clone();
        let accept_telemetry = telemetry.clone();
        let accept_accounts = accounts.clone();
        let accept_cancel = cancel_registry.clone();
        let accept_tls = tls_config;
        let require_secure_transport = config.tls_require_client_cert
            || (!crate::auth::normalize_ip(config.bind_address).is_loopback()
                && !config.allow_insecure_non_loopback);
        let accept_active = Arc::clone(&active_connections);
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_observability = observability.clone();
        let accept_backup_base_dir = backup_base_dir.clone();
        let accept_runtime_config = runtime_config.clone();
        let accept_replica_ctrl = Arc::clone(&replica_controller);
        let accept_repl_server = replication_server.clone();
        let database_for_loop = config.database.clone();
        let read_timeout = config.read_timeout;
        let write_timeout = config.write_timeout;
        let memory_limits = config.memory_limits;
        let max_spill_bytes = config.max_spill_bytes;
        let query_memory = Arc::new(MemoryPool::new(memory_limits.total));
        let connect_timeout = config.connect_timeout;

        let accept_thread = thread::Builder::new()
            .name("rustsql-accept".to_owned())
            .stack_size(CONNECTION_THREAD_STACK_BYTES)
            .spawn(move || {
                loop {
                    let (mut stream, peer) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(_) => {
                            if accept_shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                    };

                    if accept_shutdown.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }

                    // One more is let in, and refused after its login unless it is an administrator.
                    let limit = accept_runtime_config.max_connections().saturating_add(1);
                    if !try_acquire_slot(&accept_active, limit) {
                        accept_telemetry.record_rejected_limit();
                        accept_observability.record_connection_rejected();
                        let err = SqlError::too_many_connections();
                        let pkt = encode_err_packet(err.errno, &err.sqlstate, &err.message);
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        if write_packet(&mut stream, 0, &pkt).is_ok() {
                            accept_observability.record_bytes_out((pkt.len() + 4) as u64);
                        }
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        drop(stream);
                        continue;
                    }

                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(read_timeout);
                    let _ = stream.set_write_timeout(write_timeout);

                    let connection_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                    let guard = ActiveConnGuard {
                        counter: Arc::clone(&accept_active),
                    };
                    let ctx = ConnectionContext {
                        connection_id,
                        peer_ip: crate::auth::normalize_ip(peer.ip()),
                        peer_addr: peer.to_string(),
                        server_port: bound_port,
                        database: database_for_loop.clone(),
                        max_packet_bytes: accept_runtime_config.max_allowed_packet(),
                        accounts: accept_accounts.clone(),
                        catalog: accept_catalog.clone(),
                        telemetry: accept_telemetry.clone(),
                        tls_config: accept_tls.clone(),
                        require_secure_transport,
                        connect_timeout,
                        cancel_registry: accept_cancel.clone(),
                        max_execution_time_ms: {
                            let ms = accept_runtime_config.max_execution_time_ms();
                            (ms > 0).then_some(ms)
                        },
                        observability: accept_observability.clone(),
                        backup_base_dir: accept_backup_base_dir.clone(),
                        runtime_config: accept_runtime_config.clone(),
                        replica_controller: Some(Arc::clone(&accept_replica_ctrl)),
                        replication_server: accept_repl_server.clone(),
                        open_connections: Arc::clone(&accept_active),
                        max_spill_bytes,
                        memory: SessionMemory::new(
                            memory_limits.query,
                            Some(Arc::clone(&query_memory)),
                        ),
                    };

                    let spawn_res = thread::Builder::new()
                        .name(format!("rustsql-conn-{connection_id}"))
                        .stack_size(CONNECTION_THREAD_STACK_BYTES)
                        .spawn(move || {
                            let _guard = guard;
                            serve_connection(stream, ctx);
                        });
                    if spawn_res.is_err() {
                        // Guard is dropped here if spawn did not consume it, or wait:
                        // closure owns `guard`, so if `spawn` fails, closure is dropped and
                        // `ActiveConnGuard::drop` decrements `accept_active` automatically!
                    }
                }
            })?;

        let auto_inc_saver = if catalog.data_dir().is_some() {
            let (stop, stopped) = mpsc::channel::<()>();
            let counters = catalog.clone();
            let saver = thread::Builder::new()
                .name("rustsql-auto-inc".to_owned())
                .spawn(move || {
                    while stopped.recv_timeout(AUTO_INC_SAVE_INTERVAL)
                        == Err(RecvTimeoutError::Timeout)
                    {
                        if let Err(err) = counters.persist_auto_inc() {
                            log::write(
                                LogLevel::Warn,
                                &format!("AUTO_INCREMENT values were not saved: {}", err.message),
                            );
                        }
                    }
                })?;
            Some((stop, saver))
        } else {
            None
        };

        let server = Self {
            local_addr,
            database: config.database,
            catalog,
            telemetry,
            accounts,
            cancel_registry,
            tls_enabled,
            active_connections,
            shutdown,
            accept_thread: Some(accept_thread),
            auto_inc_saver,
            observability,
            metrics_server,
            backup_base_dir,
            runtime_config,
            replica_controller,
            replication_server,
        };
        if standby_mode {
            server
                .replica_controller
                .start()
                .map_err(|e| io::Error::other(e.message))?;
        }
        log::write(LogLevel::Info, &format!("listening on {local_addr}"));
        if let Some(address) = server.replication_addr() {
            log::write(LogLevel::Info, &format!("replication listens on {address}"));
        }
        Ok(server)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn catalog(&self) -> &SharedCatalog {
        &self.catalog
    }

    pub fn telemetry(&self) -> ServerTelemetry {
        self.telemetry.clone()
    }

    // Stage 7:
    pub fn accounts(&self) -> &AccountStore {
        &self.accounts
    }

    pub fn cancel_registry(&self) -> &CancelRegistry {
        &self.cancel_registry
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// Block O: the server-wide observability registry.
    pub fn observability(&self) -> &ObservabilityRegistry {
        &self.observability
    }

    /// Block O: bound metrics/health HTTP address (`None` when disabled).
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_server.as_ref().map(|m| m.local_addr())
    }

    /// Block N1: lock-free runtime server configuration.
    pub fn runtime_config(&self) -> &crate::runtime_config::RuntimeConfig {
        &self.runtime_config
    }

    /// Block R3: bound primary replication listener address (`None` when disabled).
    pub fn replication_addr(&self) -> Option<SocketAddr> {
        self.replication_server.as_ref().map(|r| r.local_addr())
    }

    /// Block R3: replication listener port (`None` when disabled).
    pub fn replication_port(&self) -> Option<u16> {
        self.replication_server.as_ref().map(|r| r.port())
    }

    /// Block R3: standby/primary replica lifecycle controller.
    pub fn replica_controller(&self) -> &Arc<crate::replication::ReplicaController> {
        &self.replica_controller
    }

    /// Block R3: connected replicas streaming from this primary.
    pub fn connected_replicas(&self) -> Vec<crate::replication::ConnectedReplicaInfo> {
        self.replication_server
            .as_ref()
            .map_or_else(Vec::new, |r| r.connected_replicas())
    }

    /// Block R2: takes a non-blocking online hot backup of this live server's database into
    /// `output_dir` (compatible with `verify_backup`, `restore_backup`, and `restore_backup_pitr`).
    pub fn hot_backup(&self, output_dir: &Path) -> Result<HotBackupReport, SqlError> {
        hot_backup_shared_catalog(
            &self.catalog,
            Some(&self.accounts),
            output_dir,
            self.backup_base_dir.as_deref(),
            None,
        )
    }

    /// Signals the listener to stop accepting new connections, joins the accept thread, and
    /// flushes/syncs the catalog cleanly.
    ///
    /// Connections whose client has left still hold the data directory until their thread is done,
    /// so this waits a moment for them. It does not end connections that are in use.
    pub fn shutdown(&mut self) {
        let first = !self.shutdown.load(Ordering::Acquire);
        self.stop_listening();
        let started = Instant::now();
        while first && self.active_connections() > 0 && started.elapsed() < LEAVING_GRACE {
            thread::sleep(Duration::from_millis(1));
        }
        self.save_auto_inc();
        let _ = self.catalog.flush();
    }

    fn save_auto_inc(&self) {
        if let Err(err) = self.catalog.persist_auto_inc() {
            log::write(
                LogLevel::Warn,
                &format!("AUTO_INCREMENT values were not saved: {}", err.message),
            );
        }
    }

    /// Writes a line to the server's log.
    pub fn log(&self, level: LogLevel, message: &str) {
        log::write(level, message);
    }

    /// Waits for `SHUTDOWN` or the stop file and says which asked.
    /// Meanwhile logs changes of the replication state.
    pub fn wait_for_shutdown_request(&self) -> String {
        self.wait_for_shutdown_request_or(|| None)
    }

    /// [`Self::wait_for_shutdown_request`] that also ends when `other` names a reason to.
    pub fn wait_for_shutdown_request_or(&self, other: impl Fn() -> Option<String>) -> String {
        let stop_file = self.catalog.data_dir().map(|dir| dir.join(STOP_FILE_NAME));
        let mut replication = String::new();
        loop {
            if let Some(now) = self.replication_summary()
                && now != replication
            {
                log::write(LogLevel::Info, &now);
                replication = now;
            }
            if let Some(requested_by) = self.cancel_registry.shutdown_requested().or_else(&other) {
                return requested_by;
            }
            if let Some(file) = stop_file.as_ref().filter(|file| file.exists()) {
                let _ = std::fs::remove_file(file);
                return format!("{STOP_FILE_NAME} in the data directory");
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Who replicates from this server, or what this replica follows. `None` without replication.
    fn replication_summary(&self) -> Option<String> {
        if self.replication_server.is_some() {
            let mut replicas: Vec<String> = self
                .connected_replicas()
                .into_iter()
                .map(|r| format!("{} at {}", r.replica_id, r.peer_addr))
                .collect();
            replicas.sort();
            return Some(format!(
                "replication: {} connected replicas [{}]",
                replicas.len(),
                replicas.join(", ")
            ));
        }
        let status = self.replica_controller.status();
        if status.role == crate::replication::ReplicaRole::Primary {
            return None;
        }
        let mut summary = format!(
            "replication: {} of {}, {}",
            status.role.as_str(),
            status.primary_addr,
            if status.connected {
                "connected"
            } else {
                "not connected"
            }
        );
        if let Some(error) = status.last_error {
            summary.push_str(": ");
            summary.push_str(&error);
        }
        Some(summary)
    }

    /// Stops accepting, interrupts running statements and closes every connection, which rolls
    /// back its open transaction, then checkpoints.
    pub fn shutdown_gracefully(&mut self) -> Result<(), SqlError> {
        self.stop_listening();
        let open = self.active_connections();
        if open > 0 {
            log::write(LogLevel::Info, &format!("ending {open} connections"));
        }
        let started = Instant::now();
        // Running statements end first, while idle transactions keep their row locks: one that
        // waits for such a lock must not be given it by the shutdown, and then commit.
        while self.cancel_registry.interrupt_running() > 0 && started.elapsed() < SHUTDOWN_GRACE {
            thread::sleep(Duration::from_millis(10));
        }
        while self.active_connections() > 0 && started.elapsed() < 2 * SHUTDOWN_GRACE {
            // Repeated, for a connection that was still signing in.
            self.cancel_registry.interrupt_all();
            if started.elapsed() >= SHUTDOWN_GRACE {
                self.cancel_registry.close_all();
            }
            thread::sleep(Duration::from_millis(10));
        }
        if self.active_connections() > 0 {
            log::write(
                LogLevel::Warn,
                &format!(
                    "{} connections did not end; their open transactions are not committed",
                    self.active_connections()
                ),
            );
        }
        self.save_auto_inc();
        self.catalog.flush()
    }

    fn stop_listening(&mut self) {
        // Flip the shutdown flag FIRST so any concurrent `/readyz` or `/metrics` scrape
        // observes `shutting_down: true`, then shut down the metrics HTTP server and wake
        // the blocking MySQL `TcpListener::accept()` call cleanly.
        let first = !self.shutdown.swap(true, Ordering::AcqRel);
        self.replica_controller.stop();
        if let Some(mut m) = self.metrics_server.take() {
            m.shutdown();
        }
        if let Some(ref r) = self.replication_server {
            r.shutdown();
        }
        if first {
            let _ = TcpStream::connect_timeout(
                &wakeup_connect_addr(self.local_addr),
                Duration::from_millis(250),
            );
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some((stop, saver)) = self.auto_inc_saver.take() {
            drop(stop);
            let _ = saver.join();
        }
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
