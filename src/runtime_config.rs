//! Block N1: lock-free runtime server configuration (`RuntimeConfig`) and CRC32-protected
//! `rustsql.auto.cnf` persistence for `SET GLOBAL`, `SET PERSIST`, `SET PERSIST_ONLY`, and
//! `RESET PERSIST`.
//!
//! Lock hierarchy: `persisted: Mutex<PersistedStore>` is a pure leaf lock that NEVER acquires any
//! `L0..L4` catalog/storage/lock mutex and NEVER calls into `ObservabilityRegistry` locks.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::binary_proto::{DEFAULT_MAX_PREPARED_STMTS, MAX_PREPARED_STMT_COUNT};
use crate::error::SqlError;
use crate::json::{JsonKey, JsonValue, parse_json_no_duplicates, write_json_escaped_str};
use crate::load_data::{DEFAULT_MAX_LOAD_DATA_BYTES, validate_secure_file_priv_dir};
use crate::observability::{DEFAULT_LONG_QUERY_TIME_US, ObservabilityRegistry};
use crate::server::ServerConfig;
use crate::storage::lock_mgr::DEFAULT_LOCK_WAIT_TIMEOUT_MS;
use crate::storage::wal::{replace_file_before_dir_sync, sync_dir_best_effort};
use crate::types::current_utc_datetime_us_precise;

/// Filename of the persisted system-variable store inside `--data-dir`.
pub const AUTO_CNF_FILE: &str = "rustsql.auto.cnf";

/// Envelope format version for `rustsql.auto.cnf`.
pub const AUTO_CNF_FORMAT_VERSION: u32 = 1;

/// Maximum allowed size of `rustsql.auto.cnf` loaded at startup (1 MiB).
pub const MAX_AUTO_CNF_BYTES: u64 = 1024 * 1024;

/// Maximum `max_connections` accepted by SQL `SET GLOBAL`/`PERSIST`.
pub const MAX_MAX_CONNECTIONS: usize = 100_000;

/// Minimum `max_allowed_packet` accepted by SQL `SET GLOBAL`/`PERSIST` (and `rustsql.auto.cnf`).
/// Note: `ServerConfig` continues to accept `>= 64` for existing wire framing tests.
pub const MIN_DYNAMIC_MAX_ALLOWED_PACKET: usize = 1024;

/// Maximum `max_allowed_packet` accepted by SQL `SET GLOBAL`/`PERSIST` (1 GiB).
pub const MAX_MAX_ALLOWED_PACKET: usize = 1_073_741_824;

/// Maximum `innodb_lock_wait_timeout` in seconds.
pub const MAX_INNODB_LOCK_WAIT_TIMEOUT_SECS: u64 = 1_073_741_824;

/// Maximum `long_query_time` in microseconds (365 days).
pub const MAX_LONG_QUERY_TIME_US: u64 = 31_536_000 * 1_000_000;

/// Default `cte_max_recursion_depth` matching `session::DEFAULT_CTE_MAX_RECURSION_DEPTH`.
pub const DEFAULT_CTE_MAX_RECURSION_DEPTH: u32 = 1_000;

/// Validated typed value for a dynamic global/persistable system variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicGlobalValue {
    LongQueryTimeUs(u64),
    MaxConnections(usize),
    MaxExecutionTimeMs(u64),
    InnodbLockWaitTimeoutSecs(u64),
    CteMaxRecursionDepth(u32),
    LocalInfile(bool),
    MaxAllowedPacket(usize),
    MaxPreparedStmtCount(usize),
    ReadOnly(bool),
    SuperReadOnly(bool),
}

impl DynamicGlobalValue {
    /// Canonical lowercase variable name.
    pub const fn var_name(self) -> &'static str {
        match self {
            Self::LongQueryTimeUs(_) => "long_query_time",
            Self::MaxConnections(_) => "max_connections",
            Self::MaxExecutionTimeMs(_) => "max_execution_time",
            Self::InnodbLockWaitTimeoutSecs(_) => "innodb_lock_wait_timeout",
            Self::CteMaxRecursionDepth(_) => "cte_max_recursion_depth",
            Self::LocalInfile(_) => "local_infile",
            Self::MaxAllowedPacket(_) => "max_allowed_packet",
            Self::MaxPreparedStmtCount(_) => "max_prepared_stmt_count",
            Self::ReadOnly(_) => "read_only",
            Self::SuperReadOnly(_) => "super_read_only",
        }
    }

    /// Canonical string representation stored in `rustsql.auto.cnf` and shown in
    /// `performance_schema.persisted_variables`.
    pub fn to_display_string(self) -> String {
        match self {
            Self::LongQueryTimeUs(us) => format!("{}.{:06}", us / 1_000_000, us % 1_000_000),
            Self::MaxConnections(n) => n.to_string(),
            Self::MaxExecutionTimeMs(ms) => ms.to_string(),
            Self::InnodbLockWaitTimeoutSecs(s) => s.to_string(),
            Self::CteMaxRecursionDepth(d) => d.to_string(),
            Self::LocalInfile(b) => if b { "ON" } else { "OFF" }.to_owned(),
            Self::MaxAllowedPacket(n) | Self::MaxPreparedStmtCount(n) => n.to_string(),
            Self::ReadOnly(b) | Self::SuperReadOnly(b) => if b { "ON" } else { "OFF" }.to_owned(),
        }
    }

    /// Parses and strictly validates a persisted string value from `rustsql.auto.cnf`.
    pub fn parse_persisted(var_name: &str, raw: &str) -> Result<Self, String> {
        match var_name {
            "long_query_time" => {
                let us = parse_decimal_seconds_us(raw)
                    .map_err(|_| format!("invalid persisted long_query_time value '{raw}'"))?;
                Ok(Self::LongQueryTimeUs(us))
            }
            "max_connections" => {
                let n = usize::try_from(
                    parse_strict_canonical_u64(raw)
                        .map_err(|_| format!("invalid persisted max_connections value '{raw}'"))?,
                )
                .map_err(|_| format!("invalid persisted max_connections value '{raw}'"))?;
                if n == 0 || n > MAX_MAX_CONNECTIONS {
                    return Err(format!(
                        "persisted max_connections value '{raw}' out of range (1..={MAX_MAX_CONNECTIONS})"
                    ));
                }
                Ok(Self::MaxConnections(n))
            }
            "max_execution_time" => {
                let ms = parse_strict_canonical_u64(raw)
                    .map_err(|_| format!("invalid persisted max_execution_time value '{raw}'"))?;
                Ok(Self::MaxExecutionTimeMs(ms))
            }
            "innodb_lock_wait_timeout" => {
                let s = parse_strict_canonical_u64(raw).map_err(|_| {
                    format!("invalid persisted innodb_lock_wait_timeout value '{raw}'")
                })?;
                if s == 0 || s > MAX_INNODB_LOCK_WAIT_TIMEOUT_SECS {
                    return Err(format!(
                        "persisted innodb_lock_wait_timeout value '{raw}' out of range (1..={MAX_INNODB_LOCK_WAIT_TIMEOUT_SECS})"
                    ));
                }
                Ok(Self::InnodbLockWaitTimeoutSecs(s))
            }
            "cte_max_recursion_depth" => {
                let d = u32::try_from(parse_strict_canonical_u64(raw).map_err(|_| {
                    format!("invalid persisted cte_max_recursion_depth value '{raw}'")
                })?)
                .map_err(|_| format!("invalid persisted cte_max_recursion_depth value '{raw}'"))?;
                Ok(Self::CteMaxRecursionDepth(d))
            }
            "local_infile" => match raw {
                "ON" => Ok(Self::LocalInfile(true)),
                "OFF" => Ok(Self::LocalInfile(false)),
                _ => Err(format!(
                    "invalid persisted local_infile value '{raw}' (expected 'ON' or 'OFF')"
                )),
            },
            "max_allowed_packet" => {
                let n =
                    usize::try_from(parse_strict_canonical_u64(raw).map_err(|_| {
                        format!("invalid persisted max_allowed_packet value '{raw}'")
                    })?)
                    .map_err(|_| format!("invalid persisted max_allowed_packet value '{raw}'"))?;
                if !(MIN_DYNAMIC_MAX_ALLOWED_PACKET..=MAX_MAX_ALLOWED_PACKET).contains(&n) {
                    return Err(format!(
                        "persisted max_allowed_packet value '{raw}' out of range ({MIN_DYNAMIC_MAX_ALLOWED_PACKET}..={MAX_MAX_ALLOWED_PACKET})"
                    ));
                }
                Ok(Self::MaxAllowedPacket(n))
            }
            "max_prepared_stmt_count" => parse_strict_canonical_u64(raw)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n <= MAX_PREPARED_STMT_COUNT)
                .map(Self::MaxPreparedStmtCount)
                .ok_or_else(|| format!("invalid persisted max_prepared_stmt_count value '{raw}'")),
            "read_only" => match raw {
                "ON" => Ok(Self::ReadOnly(true)),
                "OFF" => Ok(Self::ReadOnly(false)),
                _ => Err(format!(
                    "invalid persisted read_only value '{raw}' (expected 'ON' or 'OFF')"
                )),
            },
            "super_read_only" => match raw {
                "ON" => Ok(Self::SuperReadOnly(true)),
                "OFF" => Ok(Self::SuperReadOnly(false)),
                _ => Err(format!(
                    "invalid persisted super_read_only value '{raw}' (expected 'ON' or 'OFF')"
                )),
            },
            other => Err(format!(
                "variable '{other}' in {AUTO_CNF_FILE} is unknown or not persistable"
            )),
        }
    }
}

/// Metadata entry stored per variable in `rustsql.auto.cnf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedVarEntry {
    pub value: String,
    pub set_time_us: i64,
    pub set_user: String,
}

#[derive(Debug, Default)]
struct PersistedStore {
    vars: BTreeMap<String, PersistedVarEntry>,
}

/// Point-in-time snapshot of all dynamic server-scope variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfigSnapshot {
    pub long_query_time_us: u64,
    pub max_connections: usize,
    pub max_execution_time_ms: u64,
    pub innodb_lock_wait_timeout_secs: u64,
    pub cte_max_recursion_depth: u32,
    pub local_infile: bool,
    pub max_allowed_packet: usize,
    pub max_prepared_stmt_count: usize,
    pub read_only: bool,
    pub super_read_only: bool,
}

#[derive(Debug)]
struct RuntimeConfigInner {
    long_query_time_us: AtomicU64,
    max_connections: AtomicUsize,
    max_execution_time_ms: AtomicU64,
    innodb_lock_wait_timeout_secs: AtomicU64,
    cte_max_recursion_depth: AtomicU32,
    local_infile: AtomicBool,
    max_allowed_packet: AtomicUsize,
    max_prepared_stmt_count: AtomicUsize,
    read_only: AtomicBool,
    super_read_only: AtomicBool,
    /// Block R3: true while server is an active unpromoted standby (forbids clearing `read_only`
    /// or `super_read_only` until `PROMOTE REPLICA` completes).
    standby_locked: AtomicBool,
    max_load_data_bytes: usize,
    secure_file_priv: Option<PathBuf>,
    auto_cnf_dir: Option<PathBuf>,
    persisted: Mutex<PersistedStore>,
}

/// Thread-safe, lock-free server configuration shared across accept loop and all connections.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    inner: Arc<RuntimeConfigInner>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl RuntimeConfig {
    /// Creates an in-memory `RuntimeConfig` with MySQL/RustSQL defaults (persistence disabled).
    pub fn new_in_memory() -> Self {
        Self {
            inner: Arc::new(RuntimeConfigInner {
                long_query_time_us: AtomicU64::new(DEFAULT_LONG_QUERY_TIME_US),
                max_connections: AtomicUsize::new(crate::server::DEFAULT_MAX_CONNECTIONS),
                max_execution_time_ms: AtomicU64::new(0),
                innodb_lock_wait_timeout_secs: AtomicU64::new(DEFAULT_LOCK_WAIT_TIMEOUT_MS / 1000),
                cte_max_recursion_depth: AtomicU32::new(DEFAULT_CTE_MAX_RECURSION_DEPTH),
                local_infile: AtomicBool::new(false),
                max_allowed_packet: AtomicUsize::new(crate::protocol::DEFAULT_MAX_PACKET_BYTES),
                max_prepared_stmt_count: AtomicUsize::new(DEFAULT_MAX_PREPARED_STMTS),
                read_only: AtomicBool::new(false),
                super_read_only: AtomicBool::new(false),
                standby_locked: AtomicBool::new(false),
                max_load_data_bytes: DEFAULT_MAX_LOAD_DATA_BYTES,
                secure_file_priv: None,
                auto_cnf_dir: None,
                persisted: Mutex::new(PersistedStore::default()),
            }),
        }
    }

    /// Builds a `RuntimeConfig` from `ServerConfig`, validating `--secure-file-priv` and loading
    /// `<data_dir>/rustsql.auto.cnf` if present.
    ///
    /// Startup precedence: `defaults -> ServerConfig/CLI -> rustsql.auto.cnf`.
    /// Fails closed if `rustsql.auto.cnf` is a symlink, non-regular file, oversized, malformed,
    /// has a wrong format version or CRC32 mismatch, or contains unknown/read-only/out-of-range
    /// variables.
    pub fn from_server_config(
        config: &ServerConfig,
        effective_wal_archive_dir: Option<&Path>,
        validated_backup_base_dir: Option<&Path>,
    ) -> io::Result<Self> {
        let secure_file_priv = match config.secure_file_priv.as_deref() {
            Some(dir) => Some(
                validate_secure_file_priv_dir(
                    dir,
                    config.data_dir.as_deref(),
                    effective_wal_archive_dir,
                    validated_backup_base_dir,
                )
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.message))?,
            ),
            None => None,
        };

        let inner = RuntimeConfigInner {
            long_query_time_us: AtomicU64::new(config.long_query_time_ms.saturating_mul(1_000)),
            max_connections: AtomicUsize::new(config.max_connections),
            max_execution_time_ms: AtomicU64::new(config.max_execution_time_ms.unwrap_or(0)),
            innodb_lock_wait_timeout_secs: AtomicU64::new(DEFAULT_LOCK_WAIT_TIMEOUT_MS / 1000),
            cte_max_recursion_depth: AtomicU32::new(DEFAULT_CTE_MAX_RECURSION_DEPTH),
            local_infile: AtomicBool::new(config.local_infile),
            max_allowed_packet: AtomicUsize::new(config.max_packet_bytes),
            max_prepared_stmt_count: AtomicUsize::new(DEFAULT_MAX_PREPARED_STMTS),
            read_only: AtomicBool::new(config.replica_of.is_some()),
            super_read_only: AtomicBool::new(config.replica_of.is_some()),
            standby_locked: AtomicBool::new(config.replica_of.is_some()),
            max_load_data_bytes: DEFAULT_MAX_LOAD_DATA_BYTES,
            secure_file_priv,
            auto_cnf_dir: config.data_dir.clone(),
            persisted: Mutex::new(PersistedStore::default()),
        };
        let cfg = Self {
            inner: Arc::new(inner),
        };

        if let Some(dir) = &config.data_dir {
            let loaded = load_auto_cnf(dir)?;
            for (name, entry) in &loaded {
                let parsed = DynamicGlobalValue::parse_persisted(name, &entry.value)
                    .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
                cfg.apply_atomic(parsed);
            }
            if !loaded.is_empty() {
                cfg.lock_persisted().vars = loaded;
            }
        }
        // Active standbys MUST always start locked read-only regardless of `rustsql.auto.cnf`.
        if config.replica_of.is_some() {
            cfg.enforce_standby_read_only();
        }
        Ok(cfg)
    }

    #[inline]
    fn lock_persisted(&self) -> std::sync::MutexGuard<'_, PersistedStore> {
        self.inner
            .persisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn snapshot(&self) -> RuntimeConfigSnapshot {
        RuntimeConfigSnapshot {
            long_query_time_us: self.inner.long_query_time_us.load(Ordering::Acquire),
            max_connections: self.inner.max_connections.load(Ordering::Acquire),
            max_execution_time_ms: self.inner.max_execution_time_ms.load(Ordering::Acquire),
            innodb_lock_wait_timeout_secs: self
                .inner
                .innodb_lock_wait_timeout_secs
                .load(Ordering::Acquire),
            cte_max_recursion_depth: self.inner.cte_max_recursion_depth.load(Ordering::Acquire),
            local_infile: self.inner.local_infile.load(Ordering::Acquire),
            max_allowed_packet: self.inner.max_allowed_packet.load(Ordering::Acquire),
            max_prepared_stmt_count: self.max_prepared_stmt_count(),
            read_only: self.inner.read_only.load(Ordering::Acquire),
            super_read_only: self.inner.super_read_only.load(Ordering::Acquire),
        }
    }

    #[inline]
    pub fn max_prepared_stmt_count(&self) -> usize {
        self.inner.max_prepared_stmt_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn read_only(&self) -> bool {
        self.inner.read_only.load(Ordering::Acquire)
    }

    #[inline]
    pub fn super_read_only(&self) -> bool {
        self.inner.super_read_only.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_standby_locked(&self) -> bool {
        self.inner.standby_locked.load(Ordering::Acquire)
    }

    /// Locks this instance as an unpromoted standby (`super_read_only = ON`, `read_only = ON`).
    pub fn enforce_standby_read_only(&self) {
        let _guard = self.lock_persisted();
        self.inner.standby_locked.store(true, Ordering::Release);
        self.inner.read_only.store(true, Ordering::Release);
        self.inner.super_read_only.store(true, Ordering::Release);
    }

    /// Unlocks a promoted standby, clears both `super_read_only` and `read_only`, and removes any
    /// persisted `read_only`/`super_read_only` entries from `rustsql.auto.cnf` so the promoted
    /// server stays writable across restarts.
    pub fn clear_for_promotion(&self) -> Result<(), SqlError> {
        let mut store = self.lock_persisted();
        if let Some(dir) = self.inner.auto_cnf_dir.as_deref() {
            remove_persisted_read_only(dir, &mut store.vars)?;
        }
        self.inner.standby_locked.store(false, Ordering::Release);
        self.inner.super_read_only.store(false, Ordering::Release);
        self.inner.read_only.store(false, Ordering::Release);
        Ok(())
    }

    fn check_standby_lock(&self, values: &[DynamicGlobalValue]) -> Result<(), SqlError> {
        if self.inner.standby_locked.load(Ordering::Acquire) {
            for &val in values {
                if matches!(
                    val,
                    DynamicGlobalValue::ReadOnly(false) | DynamicGlobalValue::SuperReadOnly(false)
                ) {
                    return Err(SqlError::new(
                        crate::error::ErrorCategory::Unsupported,
                        1290,
                        "HY000",
                        "Cannot disable read_only or super_read_only on an unpromoted standby; run PROMOTE REPLICA instead",
                        None,
                    ));
                }
            }
        }
        Ok(())
    }

    #[inline]
    pub fn long_query_time_us(&self) -> u64 {
        self.inner.long_query_time_us.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_connections(&self) -> usize {
        self.inner.max_connections.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_execution_time_ms(&self) -> u64 {
        self.inner.max_execution_time_ms.load(Ordering::Acquire)
    }

    #[inline]
    pub fn innodb_lock_wait_timeout_secs(&self) -> u64 {
        self.inner
            .innodb_lock_wait_timeout_secs
            .load(Ordering::Acquire)
    }

    #[inline]
    pub fn cte_max_recursion_depth(&self) -> u32 {
        self.inner.cte_max_recursion_depth.load(Ordering::Acquire)
    }

    #[inline]
    pub fn local_infile(&self) -> bool {
        self.inner.local_infile.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_allowed_packet(&self) -> usize {
        self.inner.max_allowed_packet.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_load_data_bytes(&self) -> usize {
        self.inner.max_load_data_bytes
    }

    #[inline]
    pub fn secure_file_priv(&self) -> Option<&Path> {
        self.inner.secure_file_priv.as_deref()
    }

    #[inline]
    pub fn persistence_enabled(&self) -> bool {
        self.inner.auto_cnf_dir.is_some()
    }

    /// Returns a sorted copy of currently persisted `(variable_name, variable_value)` pairs.
    pub fn snapshot_persisted_variables(&self) -> Vec<(String, String)> {
        let store = self.lock_persisted();
        store
            .vars
            .iter()
            .map(|(k, v)| (k.clone(), v.value.clone()))
            .collect()
    }

    /// Applies one dynamic global value to the lock-free atomics.
    pub fn apply_atomic(&self, val: DynamicGlobalValue) {
        match val {
            DynamicGlobalValue::LongQueryTimeUs(us) => {
                self.inner.long_query_time_us.store(us, Ordering::Release);
            }
            DynamicGlobalValue::MaxConnections(n) => {
                self.inner.max_connections.store(n, Ordering::Release);
            }
            DynamicGlobalValue::MaxExecutionTimeMs(ms) => {
                self.inner
                    .max_execution_time_ms
                    .store(ms, Ordering::Release);
            }
            DynamicGlobalValue::InnodbLockWaitTimeoutSecs(s) => {
                self.inner
                    .innodb_lock_wait_timeout_secs
                    .store(s, Ordering::Release);
            }
            DynamicGlobalValue::CteMaxRecursionDepth(d) => {
                self.inner
                    .cte_max_recursion_depth
                    .store(d, Ordering::Release);
            }
            DynamicGlobalValue::LocalInfile(b) => {
                self.inner.local_infile.store(b, Ordering::Release);
            }
            DynamicGlobalValue::MaxAllowedPacket(n) => {
                self.inner.max_allowed_packet.store(n, Ordering::Release);
            }
            DynamicGlobalValue::MaxPreparedStmtCount(n) => {
                self.inner
                    .max_prepared_stmt_count
                    .store(n, Ordering::Release);
            }
            DynamicGlobalValue::ReadOnly(b) => {
                self.inner.read_only.store(b, Ordering::Release);
                if !b {
                    // Coupling: turning `read_only = OFF` clears `super_read_only = OFF`.
                    self.inner.super_read_only.store(false, Ordering::Release);
                }
            }
            DynamicGlobalValue::SuperReadOnly(b) => {
                if b {
                    // Coupling: turning `super_read_only = ON` forces `read_only = ON`.
                    self.inner.read_only.store(true, Ordering::Release);
                }
                self.inner.super_read_only.store(b, Ordering::Release);
            }
        }
    }

    /// Atomically applies a batch of live global updates (and syncs `long_query_time` with `obs`).
    pub fn apply_global_batch(
        &self,
        values: &[DynamicGlobalValue],
        obs: Option<&ObservabilityRegistry>,
    ) {
        let _guard = self.lock_persisted();
        self.publish_globals(values, obs);
    }

    /// Fallible variant enforcing the standby read-only lock before mutating atomics.
    pub fn try_apply_global_batch(
        &self,
        values: &[DynamicGlobalValue],
        obs: Option<&ObservabilityRegistry>,
    ) -> Result<(), SqlError> {
        let _guard = self.lock_persisted();
        self.check_standby_lock(values)?;
        self.publish_globals(values, obs);
        Ok(())
    }

    fn publish_globals(&self, values: &[DynamicGlobalValue], obs: Option<&ObservabilityRegistry>) {
        for &val in values {
            self.apply_atomic(val);
            if let (DynamicGlobalValue::LongQueryTimeUs(us), Some(reg)) = (val, obs) {
                reg.set_long_query_time_us(us);
            }
        }
    }

    /// Atomically persists a batch of variables into `<data_dir>/rustsql.auto.cnf`.
    /// Fails closed on in-memory servers (`data_dir == None`) or if the target file is a symlink.
    pub fn persist_batch(
        &self,
        values: &[DynamicGlobalValue],
        set_user: &str,
    ) -> Result<(), SqlError> {
        self.persist_and_apply(values, &[], None, set_user)
    }

    /// Serialize publication with PERSIST, GLOBAL and RESET writers. Readers
    /// still use the individual atomics without taking the persistence lock.
    pub(crate) fn persist_and_apply(
        &self,
        values: &[DynamicGlobalValue],
        globals: &[DynamicGlobalValue],
        obs: Option<&ObservabilityRegistry>,
        set_user: &str,
    ) -> Result<(), SqlError> {
        if values.is_empty() {
            return Ok(());
        }
        let Some(dir) = self.inner.auto_cnf_dir.as_deref() else {
            return Err(SqlError::new(
                crate::error::ErrorCategory::Unsupported,
                1235,
                "HY000",
                "SET PERSIST requires a persistent --data-dir",
                None,
            ));
        };
        let now_us = current_utc_datetime_us_precise();
        let mut store = self.lock_persisted();
        self.check_standby_lock(values)?;
        self.check_standby_lock(globals)?;
        let mut next = store.vars.clone();
        for &val in values {
            let value = val.to_display_string();
            DynamicGlobalValue::parse_persisted(val.var_name(), &value)
                .map_err(SqlError::storage)?;
            next.insert(
                val.var_name().to_owned(),
                PersistedVarEntry {
                    value,
                    set_time_us: now_us,
                    set_user: set_user.to_owned(),
                },
            );
            // Mirror read_only / super_read_only coupling into rustsql.auto.cnf so restart state
            // matches runtime semantics (and read_only=OFF cannot be overridden by a stale
            // super_read_only=ON entry loaded later in ASCII order).
            match val {
                DynamicGlobalValue::ReadOnly(false) => {
                    next.remove("super_read_only");
                }
                DynamicGlobalValue::SuperReadOnly(true) => {
                    next.insert(
                        "read_only".to_owned(),
                        PersistedVarEntry {
                            value: "ON".to_owned(),
                            set_time_us: now_us,
                            set_user: set_user.to_owned(),
                        },
                    );
                }
                _ => {}
            }
        }
        write_auto_cnf(dir, &store.vars, &next, sync_dir_best_effort)?;
        store.vars = next;
        self.publish_globals(globals, obs);
        Ok(())
    }

    /// Removes one variable (or all variables when `var_name` is `None`) from
    /// `<data_dir>/rustsql.auto.cnf`. Returns `false` if `if_exists` is set and the variable was
    /// not persisted.
    pub fn reset_persist(
        &self,
        var_name: Option<&str>,
        if_exists: bool,
        span: Option<crate::error::Span>,
    ) -> Result<bool, SqlError> {
        let Some(dir) = self.inner.auto_cnf_dir.as_deref() else {
            return Err(SqlError::new(
                crate::error::ErrorCategory::Unsupported,
                1235,
                "HY000",
                "RESET PERSIST requires a persistent --data-dir",
                span,
            ));
        };
        let mut store = self.lock_persisted();
        let standby_locked = self.inner.standby_locked.load(Ordering::Acquire);
        match var_name {
            Some(raw_name) => {
                let lower = raw_name.to_ascii_lowercase();
                if standby_locked && matches!(lower.as_str(), "read_only" | "super_read_only") {
                    return Err(SqlError::new(
                        crate::error::ErrorCategory::Unsupported,
                        1290,
                        "HY000",
                        "Cannot reset persisted read_only or super_read_only on an unpromoted standby; run PROMOTE REPLICA instead",
                        span,
                    ));
                }
                if !store.vars.contains_key(&lower) {
                    if if_exists {
                        return Ok(false);
                    }
                    return Err(SqlError::variable_does_not_exist(raw_name, span));
                }
                let mut next = store.vars.clone();
                next.remove(&lower);
                write_auto_cnf(dir, &store.vars, &next, sync_dir_best_effort)?;
                store.vars = next;
                Ok(true)
            }
            None => {
                if standby_locked
                    && (store.vars.contains_key("read_only")
                        || store.vars.contains_key("super_read_only"))
                {
                    return Err(SqlError::new(
                        crate::error::ErrorCategory::Unsupported,
                        1290,
                        "HY000",
                        "Cannot reset persisted read_only or super_read_only on an unpromoted standby; run PROMOTE REPLICA instead",
                        span,
                    ));
                }
                let next = BTreeMap::new();
                write_auto_cnf(dir, &store.vars, &next, sync_dir_best_effort)?;
                store.vars = next;
                Ok(true)
            }
        }
    }
}

fn ensure_not_symlink_or_non_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink or reparse point '{}'", path.display()),
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("'{}' is not a regular file", path.display()),
                ));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(any(unix, windows)))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

pub(crate) fn open_regular_readonly_nofollow(path: &Path) -> io::Result<File> {
    let sym_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&sym_meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing symlink or reparse point '{}'", path.display()),
        ));
    }
    if !sym_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_nonblock_flags());
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

#[cfg(unix)]
pub(crate) const fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
        )
    ))]
    const FLAGS: i32 = 0o400_000 | 0o4_000;

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    const FLAGS: i32 = 0o100_000 | 0o4_000;

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        ))
    ))]
    compile_error!("Verify O_NOFOLLOW | O_NONBLOCK constants for this Linux/Android target_arch");

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    // BSD/macOS: O_NOFOLLOW = 0x0100, O_NONBLOCK = 0x0004.
    const FLAGS: i32 = 0x0100 | 0x0004;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    compile_error!("Verify O_NOFOLLOW | O_NONBLOCK constants for this Unix target");

    FLAGS
}

fn format_variables_json(vars: &BTreeMap<String, PersistedVarEntry>) -> String {
    let mut out = String::from("{");
    for (idx, (name, entry)) in vars.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_escaped_str(&mut out, name);
        out.push_str(":{\"set_time_us\":");
        out.push_str(&entry.set_time_us.to_string());
        out.push_str(",\"set_user\":");
        write_json_escaped_str(&mut out, &entry.set_user);
        out.push_str(",\"value\":");
        write_json_escaped_str(&mut out, &entry.value);
        out.push('}');
    }
    out.push('}');
    out
}

fn serialize_auto_cnf(vars: &BTreeMap<String, PersistedVarEntry>) -> Vec<u8> {
    let vars_json = format_variables_json(vars);
    let crc = crc32fast::hash(vars_json.as_bytes());
    let mut out = String::with_capacity(vars_json.len() + 64);
    out.push_str("{\"format_version\":");
    out.push_str(&AUTO_CNF_FORMAT_VERSION.to_string());
    out.push_str(",\"crc32\":");
    out.push_str(&crc.to_string());
    out.push_str(",\"variables\":");
    out.push_str(&vars_json);
    out.push_str("}\n");
    out.into_bytes()
}

fn write_auto_cnf(
    dir: &Path,
    previous: &BTreeMap<String, PersistedVarEntry>,
    vars: &BTreeMap<String, PersistedVarEntry>,
    sync: impl FnOnce(&Path) -> Result<(), crate::StorageError>,
) -> Result<(), SqlError> {
    let path = dir.join(AUTO_CNF_FILE);
    let existing = ensure_not_symlink_or_non_file(&path)
        .map_err(|e| SqlError::storage(format!("refusing to write '{AUTO_CNF_FILE}': {e}")))?;
    let bytes = serialize_auto_cnf(vars);
    if bytes.len() as u64 > MAX_AUTO_CNF_BYTES {
        return Err(SqlError::storage(format!(
            "persisted config exceeds maximum size of {MAX_AUTO_CNF_BYTES} bytes"
        )));
    }
    replace_file_before_dir_sync(dir, AUTO_CNF_FILE, &bytes)?;
    if let Err(err) = sync(dir) {
        // Rename succeeded, but publication was not durable. Undo it while
        // the writer lock still protects the previous persisted snapshot.
        let rollback = if existing.is_some() {
            replace_file_before_dir_sync(dir, AUTO_CNF_FILE, &serialize_auto_cnf(previous))
        } else {
            fs::remove_file(path).map_err(crate::StorageError::from)
        };
        rollback
            .and_then(|()| sync_dir_best_effort(dir))
            .map_err(|retry| {
                SqlError::storage(format!(
                    "config sync failed ({err}), rollback durability uncertain ({retry})"
                ))
            })?;
        return Err(err.into());
    }
    Ok(())
}

/// Validated settings from before the fork. The caller holds the data-directory lock
/// and publishes this change only after syncing the new timeline.
pub(crate) struct OfflinePromotionSettings(BTreeMap<String, PersistedVarEntry>);

impl OfflinePromotionSettings {
    pub(crate) fn load(dir: &Path) -> Result<Self, SqlError> {
        load_auto_cnf(dir)
            .map(Self)
            .map_err(|err| SqlError::storage(err.to_string()))
    }

    pub(crate) fn publish(mut self, dir: &Path) -> Result<(), SqlError> {
        remove_persisted_read_only(dir, &mut self.0)
    }
}

fn remove_persisted_read_only(
    dir: &Path,
    vars: &mut BTreeMap<String, PersistedVarEntry>,
) -> Result<(), SqlError> {
    if vars.contains_key("read_only") || vars.contains_key("super_read_only") {
        let mut next = vars.clone();
        next.remove("read_only");
        next.remove("super_read_only");
        write_auto_cnf(dir, vars, &next, sync_dir_best_effort)?;
        *vars = next;
    }
    Ok(())
}

fn load_auto_cnf(dir: &Path) -> io::Result<BTreeMap<String, PersistedVarEntry>> {
    let path = dir.join(AUTO_CNF_FILE);
    let Some(meta) = ensure_not_symlink_or_non_file(&path)? else {
        return Ok(BTreeMap::new());
    };
    if meta.len() > MAX_AUTO_CNF_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{AUTO_CNF_FILE} exceeds maximum size of {MAX_AUTO_CNF_BYTES} bytes"),
        ));
    }
    let file = open_regular_readonly_nofollow(&path)?;
    let opened_meta = file.metadata()?;
    if opened_meta.len() > MAX_AUTO_CNF_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{AUTO_CNF_FILE} exceeds maximum size of {MAX_AUTO_CNF_BYTES} bytes"),
        ));
    }
    let mut raw_bytes = Vec::new();
    file.take(MAX_AUTO_CNF_BYTES + 1)
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() as u64 > MAX_AUTO_CNF_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{AUTO_CNF_FILE} exceeds maximum size of {MAX_AUTO_CNF_BYTES} bytes"),
        ));
    }
    let raw_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{AUTO_CNF_FILE} is not valid UTF-8"),
        )
    })?;
    parse_and_verify_auto_cnf(raw_str)
}

fn json_key(k: &str) -> JsonKey {
    JsonKey(k.to_owned())
}

fn parse_and_verify_auto_cnf(raw: &str) -> io::Result<BTreeMap<String, PersistedVarEntry>> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let root = parse_json_no_duplicates(raw)
        .map_err(|msg| invalid(format!("invalid {AUTO_CNF_FILE} JSON: {msg}")))?;
    let JsonValue::Object(top) = root else {
        return Err(invalid(format!(
            "{AUTO_CNF_FILE} root must be a JSON object"
        )));
    };
    if top.len() != 3 {
        return Err(invalid(format!(
            "{AUTO_CNF_FILE} must contain exactly format_version, crc32, and variables"
        )));
    }
    let version = match top.get(&json_key("format_version")) {
        Some(JsonValue::Int(v)) if *v >= 0 => u32::try_from(*v).ok(),
        Some(JsonValue::UInt(v)) => u32::try_from(*v).ok(),
        _ => None,
    }
    .ok_or_else(|| invalid(format!("{AUTO_CNF_FILE} missing valid format_version")))?;
    if version != AUTO_CNF_FORMAT_VERSION {
        return Err(invalid(format!(
            "unsupported {AUTO_CNF_FILE} format_version {version} (expected {AUTO_CNF_FORMAT_VERSION})"
        )));
    }

    let expected_crc = match top.get(&json_key("crc32")) {
        Some(JsonValue::Int(v)) if *v >= 0 => u32::try_from(*v).ok(),
        Some(JsonValue::UInt(v)) => u32::try_from(*v).ok(),
        _ => None,
    }
    .ok_or_else(|| invalid(format!("{AUTO_CNF_FILE} missing valid crc32")))?;

    let Some(JsonValue::Object(var_obj)) = top.get(&json_key("variables")) else {
        return Err(invalid(format!(
            "{AUTO_CNF_FILE} missing valid 'variables' object"
        )));
    };

    let mut vars = BTreeMap::new();
    for (k, v) in var_obj {
        let name = k.0.as_str();
        if name != name.to_ascii_lowercase() {
            return Err(invalid(format!(
                "{AUTO_CNF_FILE} variable name '{name}' must be lowercase"
            )));
        }
        let JsonValue::Object(entry_obj) = v else {
            return Err(invalid(format!(
                "{AUTO_CNF_FILE} entry for '{name}' must be a JSON object"
            )));
        };
        if entry_obj.len() != 3 {
            return Err(invalid(format!(
                "{AUTO_CNF_FILE} entry for '{name}' must contain exactly value, set_time_us, and set_user"
            )));
        }
        let value = match entry_obj.get(&json_key("value")) {
            Some(JsonValue::String(s)) => s.clone(),
            _ => {
                return Err(invalid(format!(
                    "{AUTO_CNF_FILE} entry for '{name}' missing string 'value'"
                )));
            }
        };
        let set_time_us = match entry_obj.get(&json_key("set_time_us")) {
            Some(JsonValue::Int(t)) => *t,
            Some(JsonValue::UInt(t)) => i64::try_from(*t).map_err(|_| {
                invalid(format!("{AUTO_CNF_FILE} invalid set_time_us for '{name}'"))
            })?,
            _ => {
                return Err(invalid(format!(
                    "{AUTO_CNF_FILE} entry for '{name}' missing integer 'set_time_us'"
                )));
            }
        };
        let set_user = match entry_obj.get(&json_key("set_user")) {
            Some(JsonValue::String(u)) => u.clone(),
            _ => {
                return Err(invalid(format!(
                    "{AUTO_CNF_FILE} entry for '{name}' missing string 'set_user'"
                )));
            }
        };
        vars.insert(
            name.to_owned(),
            PersistedVarEntry {
                value,
                set_time_us,
                set_user,
            },
        );
    }

    let canonical_vars = format_variables_json(&vars);
    let actual_crc = crc32fast::hash(canonical_vars.as_bytes());
    if actual_crc != expected_crc {
        return Err(invalid(format!(
            "{AUTO_CNF_FILE} CRC32 checksum mismatch (expected {expected_crc}, got {actual_crc})"
        )));
    }
    Ok(vars)
}

fn parse_strict_canonical_u64(raw: &str) -> Result<u64, ()> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(());
    }
    raw.parse::<u64>().map_err(|_| ())
}

fn parse_decimal_seconds_us(raw: &str) -> Result<u64, ()> {
    if raw.is_empty() || raw.starts_with('-') || raw.starts_with('+') {
        return Err(());
    }
    let (whole_s, frac_s) = match raw.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (raw, None),
    };
    if whole_s.is_empty()
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || (whole_s.len() > 1 && whole_s.starts_with('0'))
    {
        return Err(());
    }
    let whole: u64 = whole_s.parse().map_err(|_| ())?;
    let mut frac_us: u64 = 0;
    if let Some(f) = frac_s {
        if f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let mut mul = 100_000u64;
        for b in f.bytes() {
            frac_us += u64::from(b - b'0') * mul;
            mul /= 10;
        }
    }
    let total = whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac_us))
        .ok_or(())?;
    if total > MAX_LONG_QUERY_TIME_US {
        return Err(());
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_promotion_stages_settings_without_removing_the_write_fence() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql-promotion-settings-{}-{}",
            std::process::id(),
            current_utc_datetime_us_precise()
        ));
        fs::create_dir(&dir).unwrap();
        let vars = BTreeMap::from([
            (
                "super_read_only".to_owned(),
                PersistedVarEntry {
                    value: "ON".to_owned(),
                    set_time_us: 1,
                    set_user: "admin".to_owned(),
                },
            ),
            (
                "max_connections".to_owned(),
                PersistedVarEntry {
                    value: "15".to_owned(),
                    set_time_us: 1,
                    set_user: "admin".to_owned(),
                },
            ),
        ]);
        write_auto_cnf(&dir, &BTreeMap::new(), &vars, sync_dir_best_effort).unwrap();
        {
            // Model interruption between configuration validation and a durable fork.
            let _pending = OfflinePromotionSettings::load(&dir).unwrap();
        }
        assert_eq!(load_auto_cnf(&dir).unwrap(), vars);
        OfflinePromotionSettings::load(&dir)
            .unwrap()
            .publish(&dir)
            .unwrap();
        let remaining = load_auto_cnf(&dir).unwrap();
        assert!(!remaining.contains_key("super_read_only"));
        assert_eq!(remaining["max_connections"], vars["max_connections"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auto_cnf_round_trip_and_tamper_rejection() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "local_infile".to_owned(),
            PersistedVarEntry {
                value: "ON".to_owned(),
                set_time_us: 1_700_000_000_000_000,
                set_user: "admin@127.0.0.1".to_owned(),
            },
        );
        vars.insert(
            "long_query_time".to_owned(),
            PersistedVarEntry {
                value: "2.500000".to_owned(),
                set_time_us: 1_700_000_000_000_001,
                set_user: "admin@127.0.0.1".to_owned(),
            },
        );
        let bytes = serialize_auto_cnf(&vars);
        let raw = std::str::from_utf8(&bytes).unwrap();
        let decoded = parse_and_verify_auto_cnf(raw).expect("valid envelope");
        assert_eq!(decoded, vars);

        // Tamper value without updating CRC32 -> fail closed.
        let tampered = raw.replace("\"ON\"", "\"OFF\"");
        let err = parse_and_verify_auto_cnf(&tampered).unwrap_err();
        assert!(err.to_string().contains("CRC32"), "{err}");

        // Wrong format_version -> fail closed.
        let wrong_ver = raw.replace("\"format_version\":1", "\"format_version\":2");
        let err = parse_and_verify_auto_cnf(&wrong_ver).unwrap_err();
        assert!(err.to_string().contains("format_version"), "{err}");

        // Parse persisted rejects read-only, non-canonical integers, and out-of-range variables.
        assert!(DynamicGlobalValue::parse_persisted("secure_file_priv", "/tmp").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_connections", "0").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_connections", "+10").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_connections", "010").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_connections", "100001").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_execution_time", "0").is_ok());
        assert!(DynamicGlobalValue::parse_persisted("max_execution_time", "00").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_execution_time", "+5").is_err());
        assert!(DynamicGlobalValue::parse_persisted("innodb_lock_wait_timeout", "05").is_err());
        assert!(DynamicGlobalValue::parse_persisted("cte_max_recursion_depth", "+1").is_err());
        assert!(DynamicGlobalValue::parse_persisted("long_query_time", "01.500000").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_allowed_packet", "256").is_err());
        assert!(DynamicGlobalValue::parse_persisted("max_allowed_packet", "+4096").is_err());

        // Duplicate JSON keys rejected at top level, inside variables, and inside entry objects.
        let dup_top = raw.replace(
            "\"format_version\":1,",
            "\"format_version\":2,\"format_version\":1,",
        );
        assert!(parse_and_verify_auto_cnf(&dup_top).is_err());
        let dup_var = raw.replace(
            "\"local_infile\":{",
            "\"local_infile\":{\"set_time_us\":0,\"set_user\":\"x\",\"value\":\"OFF\"},\"local_infile\":{",
        );
        assert!(parse_and_verify_auto_cnf(&dup_var).is_err());
        let dup_entry = raw.replace("\"value\":\"ON\"", "\"value\":\"OFF\",\"value\":\"ON\"");
        assert!(parse_and_verify_auto_cnf(&dup_entry).is_err());
    }
}

#[cfg(test)]
#[test]
fn failed_directory_sync_restores_previous_config() {
    let dir = std::env::temp_dir().join(format!(
        "rustsql-config-sync-{}-{}",
        std::process::id(),
        current_utc_datetime_us_precise()
    ));
    fs::create_dir(&dir).unwrap();
    let old = BTreeMap::new();
    let new = BTreeMap::from([(
        "max_connections".to_owned(),
        PersistedVarEntry {
            value: "15".to_owned(),
            set_time_us: 1,
            set_user: "test".to_owned(),
        },
    )]);
    let fail = |_: &Path| {
        Err(crate::StorageError::Io(io::Error::other(
            "injected directory sync error",
        )))
    };
    assert!(write_auto_cnf(&dir, &old, &new, fail).is_err());
    assert!(!dir.join(AUTO_CNF_FILE).exists());
    write_auto_cnf(&dir, &old, &new, sync_dir_best_effort).unwrap();
    assert!(write_auto_cnf(&dir, &new, &old, fail).is_err());
    assert_eq!(load_auto_cnf(&dir).unwrap()["max_connections"].value, "15");
    fs::remove_dir_all(dir).unwrap();
}
