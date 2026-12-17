#![forbid(unsafe_code)]

pub mod ast;
pub mod catalog;
pub mod error;
pub mod exec;
pub mod lexer;
pub mod parser;
pub mod protocol;
pub mod server;
pub mod session;
pub mod storage;
pub mod types;

pub use catalog::{
    Catalog, ColumnDef, ConcurrencyMetrics, IndexDef, SharedCatalog, Table, TableSchema,
};
pub use error::{ErrorCategory, Span, SqlError};
pub use lexer::split_statements;
pub use parser::parse_statement;
pub use protocol::{
    ConnectionTelemetry, SERVER_CAPABILITIES, SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS,
    ServerTelemetry, TelemetrySnapshot, capability_names, compute_caching_sha2_scramble,
};
pub use server::{DEFAULT_MAX_CONNECTIONS, LoopbackServer, ServerConfig};
pub use session::{
    CatalogGuard, SERVER_VERSION, SERVER_VERSION_COMMENT, Session, SessionConfig, WarningEntry,
};
pub use storage::btree::BTreeStats;
pub use storage::format::StorageError;
pub use storage::lock_mgr::{
    DEFAULT_LOCK_WAIT_TIMEOUT_MS, DEFAULT_MAX_LOCKS_PER_TX, LockKey, LockManagerMetrics,
    RowLockManager,
};
pub use storage::mvcc::{DEFAULT_MAX_UNDO_BYTES, IsolationLevel, MvccMetrics, MvccVersionStore};
pub use storage::tx::WalMetrics;
pub use storage::wal::{FaultDiskBackend, FaultPageStore, FaultWalStore, RecoveryReport};
pub use storage::{
    CatalogEntry, PersistentStore, PersistentStoreConfig, StoreStats, TableLayoutMode,
};
pub use types::{
    ColumnMeta, ColumnType, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
    MYSQL_TYPE_VAR_STRING, QueryOutput, TriBool, Value,
};
