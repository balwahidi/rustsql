#![forbid(unsafe_code)]

pub mod admin;
pub mod ast;
// Stage 7:
pub mod auth;
mod auto_values;
pub mod binary_proto;
pub mod catalog;
mod charset;
pub mod collation;
pub mod decimal;
mod dump_text;
pub mod error;
pub mod exec;
pub mod explain;
mod fast_hash;
pub mod fulltext;
pub mod hash_join;
pub mod json;
pub mod lexer;
pub mod load_data;
mod log;
pub mod memory;
pub mod metrics_http;
pub mod observability;
pub mod parser;
pub mod perf_schema;
pub mod protocol;
pub mod regex;
pub mod replication;
mod row_stream;
pub mod runtime_config;
pub mod server;
pub mod session;
mod sorted_runs;
pub mod spill;
mod statement_digest;
pub mod stats;
mod stmt_env;
pub mod storage;
pub mod temporal;
pub mod types;
pub mod user_vars;

pub use admin::{
    ArchiveDisableReport, BACKUP_FORMAT_VERSION, BACKUP_MANIFEST_FILE, BackupManifest,
    BrokenForeignKey, DiagnosticSeverity, DoctorFinding, DoctorReport, DuplicateIndexFinding,
    ForeignKeyViolation, HotBackupReport, ImportPrecheck, ImportReport, IntegrityReport, LockRisk,
    MigrationPreview, PitrRestoreOptions, PitrRestoreReport, RestoreReport, StatusReport,
    TableDigest, TableStatusSummary, UnsupportedClause, archive_live_wal_snapshot, backup_data_dir,
    backup_data_dir_with_report, backup_data_dir_with_wal_archive, check_import_sql,
    compute_table_digests, disable_wal_archiving, doctor_report, doctor_report_with_backup,
    export_logical_sql, export_logical_sql_from_dir, export_logical_sql_with_warnings,
    hot_backup_shared_catalog, import_logical_sql, integrity_check, open_locked_readonly_catalog,
    open_readonly_catalog, parse_pitr_timestamp_utc, preview_alter, preview_alter_data_dir,
    prune_wal_archive_dir, redact_secrets, restore_backup, restore_backup_pitr,
    seed_replica_from_backup, status_report, verify_backup, verify_foreign_keys,
    verify_wal_archive_dir, verify_wal_archive_for, write_private_file,
};
pub use auth::{
    AUTH_FILE_VERSION, AUTH_FILE_VERSION_V1, AUTH_FILE_VERSION_V2, AUTH_FILE_VERSION_V3, Account,
    AccountStore, AuthenticatedUser, CancelGuard, CancelRegistry, ClientCertInfo,
    DEFAULT_ACCOUNT_HOST, LegacyTableGrantConflict, Privilege, ProcessInfo, ReplicationAuthError,
    RequireTls, compute_password_stage2, host_match_precedence, normalize_ip,
    parse_x509_cert_dn_info, validate_host_pattern, verify_stage2_scramble,
};
pub use binary_proto::{
    COM_RESET_CONNECTION, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET,
    DEFAULT_MAX_PREPARED_STMTS, PreparedStatement, PreparedStmtStore, TlsServerConfig,
};
pub use catalog::{
    Catalog, CheckConstraintDef, ColumnDef, ConcurrencyMetrics, ForeignKeyDef, IndexDef,
    OnDeleteAction, SharedCatalog, Table, TableSchema, ViewDef,
};
pub use collation::{
    ALL_COLLATIONS, Coercibility, Collation, DerivedCollation, resolve_binary_collation,
};
pub use dump_text::sql_text_from_bytes;
pub use error::{ErrorCategory, Span, SqlError};
pub use lexer::{QuoteRules, split_statements, take_next_statement, take_next_statement_for_exec};
pub use log::LogLevel;
pub use metrics_http::MetricsHttpServer;
pub use observability::{
    DEFAULT_LONG_QUERY_TIME_MS, DEFAULT_LONG_QUERY_TIME_US, DEFAULT_MAX_SLOW_LOG_BYTES,
    DigestSnapshot, LatencyHistogramSnapshot, ObservabilityRegistry, QueryEvent,
    RegistryCounterSnapshot, SimpleCommand, SlowQueryConfig, StatementKind, classify_sql_statement,
    normalize_sql_digest, normalize_sql_digest_with_mode,
};
pub use parser::parse_statement;
pub use protocol::{
    ConnectionTelemetry, SERVER_CAPABILITIES, SERVER_MORE_RESULTS_EXISTS, SERVER_STATUS_AUTOCOMMIT,
    SERVER_STATUS_IN_TRANS, ServerTelemetry, TelemetrySnapshot, capability_names,
    compute_caching_sha2_scramble,
};
pub use replication::{
    ConnectedReplicaInfo, DEFAULT_MAX_REPLICAS, PromoteReport, REPL_MAGIC, REPL_PROTO_VERSION,
    ReplErrorCode, ReplicaConfig, ReplicaController, ReplicaRole, ReplicaStatusSnapshot,
    ReplicationMetrics, ReplicationMetricsSnapshot, ReplicationServer,
    load_tls_client_config_from_ca_pem, load_tls_client_config_with_ca_and_client_auth,
    promote_replica_offline,
};
pub use server::{DEFAULT_MAX_CONNECTIONS, LoopbackServer, ServerConfig};
pub use session::{
    CatalogGuard, SERVER_VERSION, SERVER_VERSION_COMMENT, Session, SessionConfig, WarningEntry,
};
pub use storage::btree::BTreeStats;
pub use storage::format::StorageError;
pub use storage::lock_mgr::{
    AcquireResult, DEFAULT_LOCK_WAIT_TIMEOUT_MS, DEFAULT_MAX_LOCKS_PER_TX, LockKey,
    LockManagerMetrics, LockMode, RowLockManager, TableLockKey, TableLockManager, TableLockMode,
    TryLockResult,
};
pub use storage::mvcc::{DEFAULT_MAX_UNDO_BYTES, IsolationLevel, MvccMetrics, MvccVersionStore};
pub use storage::pager::PagerMetrics;
pub use storage::tx::{
    BackupEndFence, DEFAULT_WAL_KEEP_BYTES, MAX_REPL_CHUNK_BYTES, RetainedWalSegment, WalChunkRead,
    WalMetrics,
};
pub use storage::wal::{
    ArchivePruneReport, ArchivedSegmentMeta, ArchivingWalStore, FaultDiskBackend, FaultPageStore,
    FaultWalStore, PitrRecoveryReport, PitrTarget, RecoveryReport, WalArchiveConfig,
    WalArchiveReport, WalSegmentSummary, archive_wal_bytes, inspect_wal_bytes,
    list_archived_segments, prune_wal_archive, recover_to_target, verify_wal_archive,
};
pub use storage::{
    CatalogEntry, PersistedWalArchiveConfig, PersistentStore, PersistentStoreConfig, PitrReplayer,
    StoreStats, TableLayoutMode, WAL_ARCHIVE_CONFIG_FILE, WAL_LIVE_SNAPSHOT_SUFFIX,
    archive_live_wal_snapshot_bytes, create_dir_all_durable, encode_checkpoint_with_timeline_frame,
    encode_commit_timed_with_timeline_frame, format_timeline_id_hex, generate_distinct_timeline_id,
    generate_timeline_id, load_persisted_wal_archive_config, parse_timeline_id_hex,
    recover_with_expected_timeline, remove_persisted_wal_archive_config,
    save_persisted_wal_archive_config, sync_dir_best_effort, wal_live_snapshot_file_name,
    write_file_atomic_replace,
};
pub use storage::{RESTORE_IN_PROGRESS_MARKER, RecoveryMetrics};
pub use types::{
    ColumnMeta, ColumnType, DecimalVal, MYSQL_TYPE_BIT, MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE,
    MYSQL_TYPE_DATETIME, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_ENUM, MYSQL_TYPE_FLOAT, MYSQL_TYPE_INT24,
    MYSQL_TYPE_JSON, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_SET,
    MYSQL_TYPE_SHORT, MYSQL_TYPE_TIME, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY,
    MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_YEAR, QueryOutput, TriBool, Value,
};
