use std::fmt;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::catalog::SharedCatalog;
use crate::error::SqlError;
use crate::protocol::{
    AuthCredentials, ConnectionContext, DEFAULT_MAX_PACKET_BYTES, ServerTelemetry,
    encode_err_packet, serve_connection, write_packet,
};

/// Default hard cap on concurrent authenticated/handshaking connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Worker thread stack size (256 KiB in release, 1 MiB in debug) to keep idle-connection RSS
/// minimal while providing ample headroom for recursive SQL parsing, planning, and storage calls.
#[cfg(debug_assertions)]
pub const CONNECTION_THREAD_STACK_BYTES: usize = 1024 * 1024;
#[cfg(not(debug_assertions))]
pub const CONNECTION_THREAD_STACK_BYTES: usize = 256 * 1024;

/// Configuration for the Stage 2 loopback-only MySQL protocol listener.
#[derive(Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub user: String,
    password: String,
    pub database: String,
    pub max_connections: usize,
    pub max_packet_bytes: usize,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub data_dir: Option<PathBuf>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("host", &"127.0.0.1")
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("database", &self.database)
            .field("max_connections", &self.max_connections)
            .field("max_packet_bytes", &self.max_packet_bytes)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("data_dir", &self.data_dir)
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
            port,
            user: user.into(),
            password: password.into(),
            database: database.into(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            read_timeout: None,
            write_timeout: Some(Duration::from_secs(30)),
            data_dir: None,
        }
    }

    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    pub fn with_max_packet_bytes(mut self, max_packet_bytes: usize) -> Self {
        self.max_packet_bytes = max_packet_bytes;
        self
    }

    pub fn with_read_timeout(mut self, read_timeout: Option<Duration>) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self
    }
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            if cur < limit { Some(cur + 1) } else { None }
        })
        .is_ok()
}

/// Loopback-only (`127.0.0.1`) MySQL 8.4 classic protocol server for Stage 2.
pub struct LoopbackServer {
    local_addr: SocketAddr,
    database: String,
    catalog: SharedCatalog,
    telemetry: ServerTelemetry,
    active_connections: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    /// Binds a `LoopbackServer`, opening a persistent `SharedCatalog` when `config.data_dir` is
    /// set or an empty in-memory `SharedCatalog` otherwise.
    pub fn bind(config: ServerConfig) -> io::Result<Self> {
        let catalog = match &config.data_dir {
            Some(dir) => {
                SharedCatalog::open(dir).map_err(|err| io::Error::other(err.to_string()))?
            }
            None => SharedCatalog::new(),
        };
        Self::bind_with_catalog(config, catalog)
    }

    /// Binds a `LoopbackServer` sharing `catalog` across all connections.
    pub fn bind_with_catalog(config: ServerConfig, catalog: SharedCatalog) -> io::Result<Self> {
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

        let credentials = Arc::new(
            AuthCredentials::new(&config.user, &config.password)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?,
        );

        let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, config.port);
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let bound_port = local_addr.port();

        let telemetry = ServerTelemetry::new();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let next_conn_id = Arc::new(AtomicU32::new(1));

        let accept_catalog = catalog.clone();
        let accept_telemetry = telemetry.clone();
        let accept_active = Arc::clone(&active_connections);
        let accept_shutdown = Arc::clone(&shutdown);
        let database_for_loop = config.database.clone();
        let max_connections = config.max_connections;
        let max_packet_bytes = config.max_packet_bytes;
        let read_timeout = config.read_timeout;
        let write_timeout = config.write_timeout;

        let accept_thread = thread::Builder::new()
            .name("rustsql-accept".to_owned())
            .stack_size(CONNECTION_THREAD_STACK_BYTES)
            .spawn(move || {
                loop {
                    let (mut stream, _peer) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(_) => {
                            if accept_shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                    };

                    if accept_shutdown.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }

                    if !try_acquire_slot(&accept_active, max_connections) {
                        accept_telemetry.record_rejected_limit();
                        let err = SqlError::too_many_connections();
                        let pkt = encode_err_packet(err.errno, err.sqlstate, &err.message);
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = write_packet(&mut stream, 0, &pkt);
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
                        server_port: bound_port,
                        database: database_for_loop.clone(),
                        max_packet_bytes,
                        credentials: Arc::clone(&credentials),
                        catalog: accept_catalog.clone(),
                        telemetry: accept_telemetry.clone(),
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

        Ok(Self {
            local_addr,
            database: config.database,
            catalog,
            telemetry,
            active_connections,
            shutdown,
            accept_thread: Some(accept_thread),
        })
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

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// Signals the listener to stop accepting new connections, joins the accept thread, and
    /// flushes/syncs the catalog cleanly.
    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            // Wake the blocking `TcpListener::accept()` call cleanly.
            let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250));
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = self.catalog.flush();
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
