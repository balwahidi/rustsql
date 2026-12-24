mod backup_sort;
mod delimiter;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::ast::{
    AlterTableAction, ExprKind, ForeignKeyAst, QualifiedTable, SetAssignmentTarget,
    SetAssignmentValue, SetScope, SetStmt, Statement,
};
use crate::auth::AccountStore;
use crate::catalog::{
    Catalog, CheckConstraintDef, ColumnDef, DEFAULT_DATABASE, ForeignKeyDef, IndexDef,
    IndexKeyPart, SharedCatalog, TABLE_KEY_SEP, TableSchema, encode_storage_table_key,
    format_sql_literal, format_storage_key_for_stats, split_storage_table_key,
};
use crate::error::SqlError;
use crate::exec::EvalCtx;
use crate::lexer::take_next_statement;
use crate::parser::parse_statement;
use crate::session::sysvars::apply_session_sql_mode;
use crate::session::{Reshape, check_dependencies, column_extra, implicit_default, reshape};
use crate::session::{
    Session, SessionConfig, allocate_auto_fk_name, allocate_auto_index_name,
    evaluate_column_default, fk_column_types_compatible, fk_targets_table_in_schemas,
};
use crate::storage::format::{
    PAGE_SIZE, StorageError, Superblock, encode_index_prefix, encode_row,
};
use crate::storage::pager::{
    DB_FILE_NAME, DEFAULT_MAX_CACHED_PAGES, FilePageStore, LOCK_FILE_NAME, PageStore,
    RESTORE_IN_PROGRESS_MARKER, RESTORE_MARKER_COMPLETE, RESTORE_MARKER_IN_PROGRESS,
    check_restore_marker,
};
use crate::storage::wal::{
    ArchivePruneReport, ArchivedSegmentMeta, FileWalStore, PitrRecoveryReport, PitrTarget,
    RecoveryReport, WAL_FILE_NAME, WAL_HEADER_SIZE, WalArchiveReport, WalHeader, WalStore,
    check_log_present, inspect_wal_bytes, list_archived_segments, mark_wal_archive,
    prune_wal_archive, read_wal_archive_marker, verify_wal_archive,
};
use crate::storage::{
    PersistentStore, PersistentStoreConfig, PitrReplayer, TableLayoutMode, WAL_ARCHIVE_CONFIG_FILE,
    archive_live_wal_snapshot_bytes, build_secondary_index_key_for_def, create_dir_all_durable,
    format_timeline_id_hex, generate_distinct_timeline_id, load_persisted_wal_archive_config,
    parse_timeline_id_hex, recover_with_expected_timeline, remove_persisted_wal_archive_config,
    select_layout_mode, sync_dir_best_effort, write_file_atomic_replace,
};
use crate::types::{
    ColumnType, QueryOutput, Value, current_utc_datetime_us_precise, format_datetime,
    normalize_f64, parse_datetime_str, truncate_datetime_us_to_fsp,
};

/// Manifest filename written inside every RustSQL snapshot backup directory.
pub const BACKUP_MANIFEST_FILE: &str = "backup-manifest.json";

/// Legacy pre-Block-A backup manifest format version (2-byte column flags, single-column PK).
pub const BACKUP_FORMAT_VERSION_V1: u32 = 1;

/// Legacy Block A–B3 backup manifest format version (Block A+ flags + composite PK digest).
pub const BACKUP_FORMAT_VERSION_V2: u32 = 2;

/// Backup manifest format with collision-free multi-DB table digest keys.
pub const BACKUP_FORMAT_VERSION_V3: u32 = 3;
/// Current backup manifest format: row digests leave out `VIRTUAL` columns, which are computed when
/// a row is read and can have other values in a later version.
pub const BACKUP_FORMAT_VERSION: u32 = 4;

/// Maximum SQL statement byte budget used during logical dump import. A dump writes binary values
/// in hex, so the statement for a value the server took is up to twice as long as the value.
const IMPORT_MAX_SQL_BYTES: usize = 2 * crate::runtime_config::MAX_MAX_ALLOWED_PACKET + (1 << 20);

static VERIFY_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Public Report & Diagnostic Types
// ============================================================================

/// Deterministic logical SHA-256 digest of a single table's schema and ordered rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDigest {
    pub schema_sha256: String,
    pub rows_sha256: String,
    pub row_count: u64,
}

/// Lock impact classification reported by `preview_alter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockRisk {
    MetadataOnly,
    ExclusiveTableRewrite,
}

impl fmt::Display for LockRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataOnly => f.write_str("MetadataOnly"),
            Self::ExclusiveTableRewrite => f.write_str("ExclusiveTableRewrite"),
        }
    }
}

/// Pre-execution migration impact & safety report produced by `preview_alter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPreview {
    pub table: String,
    pub operation: String,
    pub requires_table_rewrite: bool,
    pub affected_rows: u64,
    pub estimated_rewrite_bytes: u64,
    pub lock_risk: LockRisk,
    pub warnings: Vec<String>,
    pub precheck_errors: Vec<String>,
    pub safe_to_execute: bool,
}

impl fmt::Display for MigrationPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "table: {}", self.table)?;
        writeln!(f, "operation: {}", self.operation)?;
        writeln!(f, "requires_table_rewrite: {}", self.requires_table_rewrite)?;
        writeln!(f, "affected_rows: {}", self.affected_rows)?;
        writeln!(
            f,
            "estimated_rewrite_bytes: {}",
            self.estimated_rewrite_bytes
        )?;
        writeln!(f, "lock_risk: {}", self.lock_risk)?;
        writeln!(f, "safe_to_execute: {}", self.safe_to_execute)?;
        for w in &self.warnings {
            writeln!(f, "warning: {w}")?;
        }
        for e in &self.precheck_errors {
            writeln!(f, "error: {e}")?;
        }
        Ok(())
    }
}

/// Manifest serialized to `backup-manifest.json` inside a snapshot backup directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    pub format_version: u32,
    pub file_sha256: BTreeMap<String, String>,
    pub table_digests: BTreeMap<String, TableDigest>,
    pub total_rows: u64,
    pub verified: bool,
    /// Optional PITR anchor: `Superblock.checkpoint_lsn` at backup time (`None` in legacy manifests).
    pub backup_lsn: Option<u64>,
    /// Optional PITR anchor: `WalHeader.wal_generation` of the backed-up WAL (`None` in legacy manifests).
    pub wal_generation: Option<u64>,
    /// Optional PITR anchor: UTC microsecond timestamp when the snapshot completed (`None` in legacy manifests).
    pub backup_ts_us: Option<i64>,
    /// Optional PITR anchor: 32-hex-char 128-bit database timeline ID (`None` in legacy manifests or unbound DBs).
    pub timeline_id: Option<String>,
}

/// Options controlling Point-in-Time Recovery (`restore_backup_pitr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitrRestoreOptions {
    pub target: PitrTarget,
    /// Optional live uncheckpointed `rustsql.wal` file appended after archived segments.
    pub live_wal_path: Option<PathBuf>,
    /// When `true`, fail closed if the target LSN/tx/time was not reached in the supplied WAL.
    pub require_target_reached: bool,
}

impl PitrRestoreOptions {
    pub fn latest() -> Self {
        Self {
            target: PitrTarget::Latest,
            live_wal_path: None,
            require_target_reached: false,
        }
    }

    pub fn to_lsn(lsn: u64, inclusive: bool) -> Self {
        Self {
            target: PitrTarget::TargetLsn { lsn, inclusive },
            live_wal_path: None,
            require_target_reached: true,
        }
    }

    pub fn to_time_us(ts_us: i64, inclusive: bool) -> Self {
        Self {
            target: PitrTarget::TargetTimeUs { ts_us, inclusive },
            live_wal_path: None,
            require_target_reached: true,
        }
    }

    pub fn to_tx_id(tx_id: u64, inclusive: bool) -> Self {
        Self {
            target: PitrTarget::TargetTxId { tx_id, inclusive },
            live_wal_path: None,
            require_target_reached: true,
        }
    }

    pub fn with_live_wal(mut self, path: impl Into<PathBuf>) -> Self {
        self.live_wal_path = Some(path.into());
        self
    }

    pub fn with_require_target_reached(mut self, required: bool) -> Self {
        self.require_target_reached = required;
        self
    }
}

/// Verification and replay summary returned by `restore_backup_pitr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitrRestoreReport {
    pub backup_dir: PathBuf,
    pub archive_dir: PathBuf,
    pub target_dir: PathBuf,
    pub base_files_verified: usize,
    pub recovery: PitrRecoveryReport,
    /// Fresh 32-hex-char 128-bit timeline ID stamped onto the restored database.
    pub new_timeline_id: String,
    pub tables_verified: usize,
    pub total_rows: u64,
    pub table_digests: BTreeMap<String, TableDigest>,
    pub integrity_ok: bool,
    pub fk_integrity_ok: bool,
    /// Empty if `fk_integrity_ok`.
    pub broken_foreign_keys: Vec<BrokenForeignKey>,
    pub verified: bool,
}

impl fmt::Display for PitrRestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "backup_dir: {}", self.backup_dir.display())?;
        writeln!(f, "archive_dir: {}", self.archive_dir.display())?;
        writeln!(f, "target_dir: {}", self.target_dir.display())?;
        writeln!(f, "base_files_verified: {}", self.base_files_verified)?;
        writeln!(f, "segments_scanned: {}", self.recovery.segments_scanned)?;
        writeln!(f, "segments_replayed: {}", self.recovery.segments_replayed)?;
        writeln!(f, "replayed_txs: {}", self.recovery.replayed_txs)?;
        writeln!(f, "replayed_pages: {}", self.recovery.replayed_pages)?;
        writeln!(
            f,
            "skipped_txs_after_target: {}",
            self.recovery.skipped_txs_after_target
        )?;
        writeln!(f, "stopped_at_lsn: {}", self.recovery.stopped_at_lsn)?;
        if let Some(ts) = self.recovery.stopped_at_ts_us {
            writeln!(
                f,
                "stopped_at_time_utc: {}Z",
                format_datetime(ts).replacen(' ', "T", 1)
            )?;
        }
        writeln!(f, "target_reached: {}", self.recovery.target_reached)?;
        writeln!(
            f,
            "next_wal_generation: {}",
            self.recovery.next_wal_generation
        )?;
        writeln!(f, "new_timeline_id: {}", self.new_timeline_id)?;
        writeln!(f, "tables_verified: {}", self.tables_verified)?;
        writeln!(f, "total_rows: {}", self.total_rows)?;
        writeln!(f, "integrity_ok: {}", self.integrity_ok)?;
        writeln!(f, "fk_integrity_ok: {}", self.fk_integrity_ok)?;
        writeln!(f, "verified: {}", self.verified)?;
        write_broken_foreign_keys(f, &self.broken_foreign_keys)
    }
}

/// Summary returned by `disable_wal_archiving`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveDisableReport {
    pub data_dir: PathBuf,
    pub previous_archive_dir: Option<PathBuf>,
    pub forced: bool,
    pub disabled: bool,
}

impl fmt::Display for ArchiveDisableReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "data_dir: {}", self.data_dir.display())?;
        if let Some(ref prev) = self.previous_archive_dir {
            writeln!(f, "previous_archive_dir: {}", prev.display())?;
        }
        writeln!(f, "forced: {}", self.forced)?;
        writeln!(f, "disabled: {}", self.disabled)?;
        if self.disabled {
            writeln!(
                f,
                "note: WAL archiving is disabled; take a new base backup before starting a new PITR archive chain."
            )
        } else {
            writeln!(
                f,
                "note: WAL archiving was not enabled for this data directory."
            )
        }
    }
}

/// Verification summary returned by `restore_backup` and `verify_backup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub backup_dir: PathBuf,
    pub target_dir: PathBuf,
    pub files_verified: usize,
    pub tables_verified: usize,
    pub total_rows: u64,
    pub table_digests: BTreeMap<String, TableDigest>,
    pub integrity_ok: bool,
    pub fk_integrity_ok: bool,
    /// Empty if `fk_integrity_ok`.
    pub broken_foreign_keys: Vec<BrokenForeignKey>,
    pub verified: bool,
}

impl fmt::Display for RestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "backup_dir: {}", self.backup_dir.display())?;
        writeln!(f, "target_dir: {}", self.target_dir.display())?;
        writeln!(f, "files_verified: {}", self.files_verified)?;
        writeln!(f, "tables_verified: {}", self.tables_verified)?;
        writeln!(f, "total_rows: {}", self.total_rows)?;
        writeln!(f, "integrity_ok: {}", self.integrity_ok)?;
        writeln!(f, "fk_integrity_ok: {}", self.fk_integrity_ok)?;
        writeln!(f, "verified: {}", self.verified)?;
        write_broken_foreign_keys(f, &self.broken_foreign_keys)
    }
}

/// One unsupported MySQL dump construct detected before logical SQL import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedClause {
    pub line: usize,
    pub clause: String,
    pub detail: String,
}

/// Result of pre-scanning a SQL dump file BEFORE executing any statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPrecheck {
    pub total_statements: usize,
    pub unsupported_clauses: Vec<UnsupportedClause>,
    pub syntax_errors: Vec<String>,
    pub ok: bool,
}

impl fmt::Display for ImportPrecheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "ok: {}", self.ok)?;
        writeln!(f, "total_statements: {}", self.total_statements)?;
        for c in &self.unsupported_clauses {
            writeln!(
                f,
                "unsupported (line {}): {} - {}",
                c.line, c.clause, c.detail
            )?;
        }
        for e in &self.syntax_errors {
            writeln!(f, "syntax_error: {e}")?;
        }
        Ok(())
    }
}

/// Execution summary returned by `import_logical_sql`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub statements_executed: usize,
    pub tables_created: usize,
    pub indexes_created: usize,
    pub rows_inserted: u64,
}

impl fmt::Display for ImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "statements_executed: {}", self.statements_executed)?;
        writeln!(f, "tables_created: {}", self.tables_created)?;
        writeln!(f, "indexes_created: {}", self.indexes_created)?;
        writeln!(f, "rows_inserted: {}", self.rows_inserted)
    }
}

/// Single referential integrity violation detected across a foreign key constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyViolation {
    pub child_table: String,
    pub fk_name: String,
    pub child_column: String,
    pub parent_table: String,
    pub parent_column: String,
    pub orphan_value: String,
}

/// A foreign key that the rows of a backup break. `SET foreign_key_checks = 0` allows such rows, so
/// they are no damage: backups and restores report them and go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenForeignKey {
    pub child_table: String,
    pub fk_name: String,
    pub child_columns: String,
    pub parent_table: String,
    pub parent_columns: String,
    /// Rows without their parent row; 0 if the key as a whole has a [`Self::problem`].
    pub rows: u64,
    /// Why the rows cannot be checked.
    pub problem: Option<&'static str>,
}

impl fmt::Display for BrokenForeignKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "foreign key '{}' of {}: ",
            self.fk_name, self.child_table
        )?;
        match self.problem {
            Some(problem) => write!(f, "{problem}")?,
            None => write!(f, "{} row(s) without a parent row", self.rows)?,
        }
        write!(
            f,
            " ({}) -> {} ({})",
            self.child_columns, self.parent_table, self.parent_columns
        )
    }
}

fn write_broken_foreign_keys(
    f: &mut fmt::Formatter<'_>,
    broken: &[BrokenForeignKey],
) -> fmt::Result {
    for key in broken {
        writeln!(f, "warning: {key}")?;
    }
    Ok(())
}

/// Full storage + referential integrity report produced by `integrity_check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    pub ok: bool,
    pub total_pages: u32,
    pub catalog_pages: u32,
    pub free_pages: u32,
    pub table_count: usize,
    pub index_count: usize,
    pub foreign_key_count: usize,
    pub total_rows: u64,
    pub wal_frames_replayed: u64,
    pub fk_violations: Vec<ForeignKeyViolation>,
}

impl fmt::Display for IntegrityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "ok: {}", self.ok)?;
        writeln!(f, "total_pages: {}", self.total_pages)?;
        writeln!(f, "catalog_pages: {}", self.catalog_pages)?;
        writeln!(f, "free_pages: {}", self.free_pages)?;
        writeln!(f, "tables: {}", self.table_count)?;
        writeln!(f, "indexes: {}", self.index_count)?;
        writeln!(f, "foreign_keys: {}", self.foreign_key_count)?;
        writeln!(f, "total_rows: {}", self.total_rows)?;
        writeln!(f, "wal_frames_replayed: {}", self.wal_frames_replayed)?;
        writeln!(f, "fk_violations: {}", self.fk_violations.len())
    }
}

/// Per-table summary entry inside `StatusReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableStatusSummary {
    pub name: String,
    pub row_count: u64,
    pub index_count: usize,
    pub fk_count: usize,
    pub layout_mode: String,
}

/// Read-only operational snapshot of a data directory produced by `status_report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    pub data_dir: String,
    pub initialized: bool,
    pub healthy: bool,
    pub lock_file_present: bool,
    pub db_file_bytes: u64,
    pub wal_file_bytes: u64,
    pub wal_pending_bytes: u64,
    pub total_pages: u32,
    pub catalog_pages: u32,
    pub free_pages: u32,
    pub checkpoint_lsn: u64,
    pub table_count: usize,
    pub index_count: usize,
    pub foreign_key_count: usize,
    pub total_rows: u64,
    pub tables: Vec<TableStatusSummary>,
    pub error: Option<String>,
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "data_dir: {}", self.data_dir)?;
        writeln!(f, "initialized: {}", self.initialized)?;
        writeln!(f, "healthy: {}", self.healthy)?;
        writeln!(f, "db_file_bytes: {}", self.db_file_bytes)?;
        writeln!(f, "wal_file_bytes: {}", self.wal_file_bytes)?;
        writeln!(f, "wal_pending_bytes: {}", self.wal_pending_bytes)?;
        writeln!(f, "total_pages: {}", self.total_pages)?;
        writeln!(f, "catalog_pages: {}", self.catalog_pages)?;
        writeln!(f, "free_pages: {}", self.free_pages)?;
        writeln!(f, "checkpoint_lsn: {}", self.checkpoint_lsn)?;
        writeln!(f, "tables: {}", self.table_count)?;
        writeln!(f, "indexes: {}", self.index_count)?;
        writeln!(f, "foreign_keys: {}", self.foreign_key_count)?;
        writeln!(f, "total_rows: {}", self.total_rows)?;
        for t in &self.tables {
            writeln!(
                f,
                "table.{}: rows={} indexes={} fks={} layout={}",
                t.name, t.row_count, t.index_count, t.fk_count, t.layout_mode
            )?;
        }
        if let Some(ref err) = self.error {
            writeln!(f, "error: {}", redact_secrets(err))?;
        }
        Ok(())
    }
}

/// Severity level for a read-only `doctor_report` finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Critical,
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("INFO"),
            Self::Warning => f.write_str("WARNING"),
            Self::Critical => f.write_str("CRITICAL"),
        }
    }
}

/// Individual finding reported by `doctor_report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorFinding {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    pub recommendation: String,
}

/// Structured duplicate or redundant index finding detected by `doctor_report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateIndexFinding {
    pub table: String,
    pub index_name: String,
    pub shadowed_by: String,
    pub reason: String,
}

/// Full read-only diagnostic report produced by `doctor_report` / `doctor_report_with_backup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub status: StatusReport,
    pub findings: Vec<DoctorFinding>,
    pub duplicate_indexes: Vec<DuplicateIndexFinding>,
    pub unverified_backups: Vec<String>,
    pub healthy: bool,
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "healthy: {}", self.healthy)?;
        writeln!(f, "tables: {}", self.status.table_count)?;
        writeln!(f, "indexes: {}", self.status.index_count)?;
        writeln!(f, "foreign_keys: {}", self.status.foreign_key_count)?;
        writeln!(f, "duplicate_indexes: {}", self.duplicate_indexes.len())?;
        writeln!(f, "unverified_backups: {}", self.unverified_backups.len())?;
        writeln!(f, "findings: {}", self.findings.len())?;
        for finding in &self.findings {
            writeln!(
                f,
                "[{}] {}: {} (recommendation: {})",
                finding.severity,
                finding.code,
                redact_secrets(&finding.message),
                redact_secrets(&finding.recommendation)
            )?;
        }
        Ok(())
    }
}

// ============================================================================
// Secret Redaction Helper
// ============================================================================

/// Redacts credential-like `key=value` tokens (`RUSTSQL_PASSWORD=...`, `password=...`,
/// `secret=...`, `token=...`) from diagnostic messages without altering normal text.
pub fn redact_secrets(input: &str) -> String {
    const SECRET_KEYS: &[&str] = &[
        "rustsql_password",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        // Find the earliest secret key followed by `=` or `:`.
        let lower = rest.to_ascii_lowercase();
        let mut best: Option<(usize, usize)> = None;
        for &key in SECRET_KEYS {
            if let Some(pos) = lower.find(key) {
                let after = pos + key.len();
                let sep_ok = rest
                    .as_bytes()
                    .get(after)
                    .is_some_and(|&b| b == b'=' || b == b':');
                let boundary_ok = pos == 0
                    || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && rest.as_bytes()[pos - 1] != b'_';
                if sep_ok && boundary_ok && best.is_none_or(|(bp, _)| pos < bp) {
                    best = Some((pos, after + 1));
                }
            }
        }
        let Some((_, val_start)) = best else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..val_start]);
        out.push_str("[REDACTED]");
        // Skip the secret value up to whitespace, quote boundary, comma, or semicolon.
        let tail = &rest[val_start..];
        let mut skip = 0usize;
        if tail.starts_with('\'') || tail.starts_with('"') {
            let quote = tail.as_bytes()[0];
            skip = 1;
            while skip < tail.len() && tail.as_bytes()[skip] != quote {
                skip += 1;
            }
            if skip < tail.len() {
                skip += 1;
            }
        } else {
            while skip < tail.len() {
                let b = tail.as_bytes()[skip];
                if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b')' | b']' | b'}') {
                    break;
                }
                skip += 1;
            }
        }
        rest = &tail[skip..];
    }
    out
}

// ============================================================================
// Read-Only Disk-Backed Overlay PageStore / WalStore & Snapshot Loaders
// ============================================================================

/// RAII guard holding a shared OS lock on `<data_dir>/rustsql.lock`, explicitly unlocking before
/// closing the handle so concurrent writers cannot race with read-only snapshots.
struct SharedDirLock(File);

impl Drop for SharedDirLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Bounded-memory read-only `PageStore` backed by a read-only `File` handle on `rustsql.db` with
/// an in-memory overlay solely for WAL-replayed dirty pages. Never modifies `rustsql.db` on disk.
struct ReadOnlyFileOverlayPageStore {
    db_file: File,
    base_raw_len: u64,
    logical_raw_len: u64,
    overlay_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>>,
    _lock_file: Option<SharedDirLock>,
}

impl ReadOnlyFileOverlayPageStore {
    fn new(db_file: File, base_raw_len: u64, lock_file: Option<SharedDirLock>) -> Self {
        Self {
            db_file,
            base_raw_len,
            logical_raw_len: base_raw_len,
            overlay_pages: HashMap::new(),
            _lock_file: lock_file,
        }
    }
}

impl PageStore for ReadOnlyFileOverlayPageStore {
    fn page_count(&self) -> Result<u32, StorageError> {
        let len = self.logical_raw_len;
        if len == 0 {
            return Ok(0);
        }
        let page_size = PAGE_SIZE as u64;
        if !len.is_multiple_of(page_size) {
            return Err(StorageError::TruncatedFile {
                actual_bytes: len,
                expected_min_bytes: ((len / page_size) + 1) * page_size,
            });
        }
        u32::try_from(len / page_size).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: "database file page count exceeds u32::MAX".to_owned(),
        })
    }

    fn raw_len(&self) -> Result<u64, StorageError> {
        Ok(self.logical_raw_len)
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        if let Some(page) = self.overlay_pages.get(&page_id) {
            buf.copy_from_slice(page.as_ref());
            return Ok(());
        }
        let start = u64::from(page_id) * PAGE_SIZE as u64;
        let end = start + PAGE_SIZE as u64;
        if end > self.logical_raw_len {
            return Err(StorageError::TruncatedFile {
                actual_bytes: self.logical_raw_len,
                expected_min_bytes: end,
            });
        }
        if end > self.base_raw_len {
            return Err(StorageError::TruncatedFile {
                actual_bytes: self.base_raw_len,
                expected_min_bytes: end,
            });
        }
        self.db_file.seek(SeekFrom::Start(start))?;
        self.db_file.read_exact(buf)?;
        Ok(())
    }

    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        // Strictly in-memory overlay (used when replaying committed WAL frames on a read-only open).
        let mut copy = Box::new([0u8; PAGE_SIZE]);
        copy.copy_from_slice(buf);
        self.overlay_pages.insert(page_id, copy);
        let end = (u64::from(page_id) + 1) * PAGE_SIZE as u64;
        self.logical_raw_len = self.logical_raw_len.max(end);
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        Ok(())
    }

    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
        self.logical_raw_len = u64::from(page_count) * PAGE_SIZE as u64;
        self.base_raw_len = self.base_raw_len.min(self.logical_raw_len);
        self.overlay_pages.retain(|&pid, _| pid < page_count);
        Ok(())
    }
}

/// Read-only `WalStore` backed by an open read-only `File` handle with a virtual in-memory
/// fallback for recovery-time truncation or header reset (never writes to `rustsql.wal` on disk).
struct ReadOnlyFileWalStore {
    wal_file: Option<File>,
    file_len: u64,
    virtual_bytes: Option<Vec<u8>>,
}

impl ReadOnlyFileWalStore {
    fn open_if_exists(wal_path: &Path) -> Result<Self, SqlError> {
        match File::open(wal_path) {
            Ok(file) => {
                let file_len = file
                    .metadata()
                    .map_err(|e| {
                        SqlError::storage(format!("failed to stat '{}': {e}", wal_path.display()))
                    })?
                    .len();
                Ok(Self {
                    wal_file: Some(file),
                    file_len,
                    virtual_bytes: None,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                wal_file: None,
                file_len: 0,
                virtual_bytes: None,
            }),
            Err(e) => Err(SqlError::storage(format!(
                "failed to open '{}': {e}",
                wal_path.display()
            ))),
        }
    }

    fn materialize_virtual(&mut self) -> Result<&mut Vec<u8>, StorageError> {
        if self.virtual_bytes.is_none() {
            let len = usize::try_from(self.file_len).map_err(|_| {
                StorageError::Io(std::io::Error::other("WAL file length exceeds usize::MAX"))
            })?;
            let mut buf = vec![0u8; len];
            if len > 0
                && let Some(ref mut f) = self.wal_file
            {
                f.seek(SeekFrom::Start(0))?;
                f.read_exact(&mut buf)?;
            }
            self.virtual_bytes = Some(buf);
        }
        Ok(self
            .virtual_bytes
            .as_mut()
            .expect("virtual_bytes initialized"))
    }
}

impl WalStore for ReadOnlyFileWalStore {
    fn len(&self) -> Result<u64, StorageError> {
        match &self.virtual_bytes {
            Some(buf) => Ok(buf.len() as u64),
            None => Ok(self.file_len),
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if let Some(ref vbytes) = self.virtual_bytes {
            let start = usize::try_from(offset).map_err(|_| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WAL read offset overflow",
                ))
            })?;
            let end = start.checked_add(buf.len()).ok_or_else(|| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WAL read offset overflow",
                ))
            })?;
            let slice = vbytes.get(start..end).ok_or_else(|| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WAL read past EOF",
                ))
            })?;
            buf.copy_from_slice(slice);
            return Ok(());
        }

        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "WAL read offset overflow",
            ))
        })?;
        if end > self.file_len {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "WAL read past EOF",
            )));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let f = self.wal_file.as_mut().ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "WAL file absent",
            ))
        })?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)?;
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        let vbytes = self.materialize_virtual()?;
        vbytes.extend_from_slice(bytes);
        Ok(vbytes.len() as u64)
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        Ok(())
    }

    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        if let Some(ref mut vbytes) = self.virtual_bytes {
            let trunc = usize::try_from(new_len).unwrap_or(usize::MAX);
            vbytes.truncate(trunc);
        } else {
            self.file_len = self.file_len.min(new_len);
        }
        Ok(())
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.virtual_bytes = Some(header.to_vec());
        Ok(())
    }
}

fn acquire_shared_dir_lock(dir: &Path) -> Result<Option<SharedDirLock>, SqlError> {
    let lock_path = dir.join(LOCK_FILE_NAME);
    let lock_file = match OpenOptions::new().read(true).open(&lock_path) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
            {
                Ok(f) => Some(f),
                Err(create_err)
                    if matches!(
                        create_err.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                    ) =>
                {
                    // Directory is read-only and no `rustsql.lock` existed: retry read-only once
                    // in case a concurrent writer just created it, otherwise proceed unlocked
                    // because a read-only mount cannot host an active writer.
                    match OpenOptions::new().read(true).open(&lock_path) {
                        Ok(f) => Some(f),
                        Err(retry_err) if retry_err.kind() == std::io::ErrorKind::NotFound => None,
                        Err(retry_err) => {
                            return Err(SqlError::from(StorageError::Io(retry_err)));
                        }
                    }
                }
                Err(create_err) => return Err(SqlError::from(StorageError::Io(create_err))),
            }
        }
        Err(e) => return Err(SqlError::from(StorageError::Io(e))),
    };

    if let Some(f) = lock_file {
        match f.try_lock_shared() {
            Ok(()) => Ok(Some(SharedDirLock(f))),
            Err(TryLockError::WouldBlock) => Err(SqlError::from(StorageError::DirectoryLocked(
                dir.to_path_buf(),
            ))),
            Err(TryLockError::Error(err)) => Err(SqlError::from(StorageError::Io(err))),
        }
    } else {
        Ok(None)
    }
}

fn open_readonly_catalog_internal(
    dir: &Path,
    max_cached_pages: usize,
    lock_file: Option<SharedDirLock>,
) -> Result<(Catalog, RecoveryReport), SqlError> {
    check_restore_marker(dir, false).map_err(SqlError::from)?;
    let db_path = dir.join(DB_FILE_NAME);
    if !db_path.exists() {
        return Err(SqlError::storage(format!(
            "database file '{}' not found",
            db_path.display()
        )));
    }
    let db_file = File::open(&db_path)
        .map_err(|e| SqlError::storage(format!("failed to open '{}': {e}", db_path.display())))?;
    let base_raw_len = db_file
        .metadata()
        .map_err(|e| SqlError::storage(format!("failed to stat '{}': {e}", db_path.display())))?
        .len();
    if base_raw_len == 0 {
        return Err(SqlError::storage(format!(
            "database file '{}' is empty (0 bytes)",
            db_path.display()
        )));
    }

    check_log_present(dir).map_err(SqlError::from)?;
    let wal_store = ReadOnlyFileWalStore::open_if_exists(&dir.join(WAL_FILE_NAME))?;
    let page_store = ReadOnlyFileOverlayPageStore::new(db_file, base_raw_len, lock_file);
    let (store, report) = PersistentStore::open_with_stores(
        Box::new(page_store),
        Box::new(wal_store),
        PersistentStoreConfig {
            max_cached_pages,
            ..PersistentStoreConfig::default()
        },
    )
    .map_err(SqlError::from)?;
    Ok((Catalog::from_persistent_store(store), report))
}

/// Opens a persistent data directory strictly read-only under a shared OS lock on `rustsql.lock`,
/// using bounded memory (disk-backed read-only `File` handles + in-memory overlay for WAL-replayed
/// pages) without modifying `rustsql.db` or `rustsql.wal`.
///
/// Fails closed with `StorageError::DirectoryLocked` if an active writer/server holds the exclusive
/// directory lock, preserving point-in-time snapshot isolation for `dump`, `check`, `status`,
/// `doctor`, and `migrate-preview` without full-database memory loading.
pub fn open_readonly_catalog(
    data_dir: impl AsRef<Path>,
) -> Result<(Catalog, RecoveryReport), SqlError> {
    open_locked_readonly_catalog(data_dir, DEFAULT_MAX_CACHED_PAGES)
}

/// Opens a persistent data directory strictly read-only under a shared OS lock on `rustsql.lock`,
/// using bounded memory (disk-backed read-only `File` handles + in-memory overlay for WAL-replayed
/// pages) without modifying `rustsql.db` or `rustsql.wal`.
///
/// Fails closed with `StorageError::DirectoryLocked` if an active writer/server holds the exclusive
/// directory lock, preventing checkpoint torn-snapshot races while allowing concurrent read-only
/// readers.
pub fn open_locked_readonly_catalog(
    data_dir: impl AsRef<Path>,
    max_cached_pages: usize,
) -> Result<(Catalog, RecoveryReport), SqlError> {
    let dir = data_dir.as_ref();
    let db_path = dir.join(DB_FILE_NAME);
    if !db_path.exists() {
        return Err(SqlError::storage(format!(
            "database file '{}' not found",
            db_path.display()
        )));
    }
    let lock_file = acquire_shared_dir_lock(dir)?;
    open_readonly_catalog_internal(dir, max_cached_pages, lock_file)
}

// ============================================================================
// Deterministic Table/Row SHA-256 Digests & Referential Integrity Check
// ============================================================================

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

fn sha256_file_hex(path: &Path) -> Result<String, SqlError> {
    sha256_file_hex_cancellable(path, BackupCancel::default())
}

fn sha256_file_hex_cancellable(path: &Path, cancel: BackupCancel<'_>) -> Result<String, SqlError> {
    check_backup_cancelled(cancel)?;
    let mut file = File::open(path)
        .map_err(|e| SqlError::storage(format!("failed to open '{}': {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_backup_cancelled(cancel)?;
        let n = file
            .read(&mut buf)
            .map_err(|e| SqlError::storage(format!("failed to read '{}': {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hash_value(hasher: &mut Sha256, val: &Value) {
    match val {
        Value::Null => hasher.update([0u8]),
        Value::Int(v) => {
            hasher.update([1u8]);
            hasher.update(v.to_le_bytes());
        }
        Value::BigInt(v) => {
            hasher.update([2u8]);
            hasher.update(v.to_le_bytes());
        }
        Value::Float(v) => {
            hasher.update([3u8]);
            hasher.update(normalize_f64(*v).to_bits().to_le_bytes());
        }
        Value::Text(s) => {
            hasher.update([4u8]);
            let sb = s.as_bytes();
            hasher.update((sb.len() as u32).to_le_bytes());
            hasher.update(sb);
        }
        Value::TinyInt(v) => {
            hasher.update([5u8]);
            hasher.update([*v as u8]);
        }
        Value::Decimal(d) => {
            hasher.update([6u8, d.scale()]);
            hasher.update(d.unscaled().to_le_bytes());
        }
        Value::Date(days) => {
            hasher.update([7u8]);
            hasher.update(days.to_le_bytes());
        }
        Value::DateTime(us) => {
            hasher.update([8u8]);
            hasher.update(us.to_le_bytes());
        }
        Value::Json(s) => {
            hasher.update([9u8]);
            let sb = s.as_bytes();
            hasher.update((sb.len() as u32).to_le_bytes());
            hasher.update(sb);
        }
        Value::Bytes(b) => {
            hasher.update([10u8]);
            hasher.update((b.len() as u32).to_le_bytes());
            hasher.update(b);
        }
        Value::SmallInt(v) => {
            hasher.update([11u8]);
            hasher.update(v.to_le_bytes());
        }
        Value::UInt(v) => {
            hasher.update([12u8]);
            hasher.update(v.to_le_bytes());
        }
        Value::Float32(v) => {
            hasher.update([13u8]);
            hasher.update(crate::types::normalize_f32(*v).to_bits().to_le_bytes());
        }
        Value::Time(us) => {
            hasher.update([14u8]);
            hasher.update(us.to_le_bytes());
        }
        Value::Year(y) => {
            hasher.update([15u8]);
            hasher.update(y.to_le_bytes());
        }
        Value::Bit { value, width } => {
            hasher.update([16u8, *width]);
            hasher.update(value.to_le_bytes());
        }
        Value::Enum { idx, .. } => {
            hasher.update([17u8]);
            hasher.update(idx.to_le_bytes());
        }
        Value::Set { bits, .. } => {
            hasher.update([18u8]);
            hasher.update(bits.to_le_bytes());
        }
    }
}

fn hash_logical_schema_v1(schema: &TableSchema) -> String {
    let mut h = Sha256::new();
    h.update(b"RSQL_SCHEMA_V1");
    let tname = schema.name.as_bytes();
    h.update((tname.len() as u32).to_le_bytes());
    h.update(tname);

    h.update((schema.columns.len() as u32).to_le_bytes());
    for (idx, col) in schema.columns.iter().enumerate() {
        let cname = col.name.as_bytes();
        h.update((cname.len() as u32).to_le_bytes());
        h.update(cname);
        match col.col_type {
            ColumnType::Int => h.update([1u8, 0, 0, 0, 0]),
            ColumnType::BigInt => h.update([2u8, 0, 0, 0, 0]),
            ColumnType::Double => h.update([3u8, 0, 0, 0, 0]),
            ColumnType::Varchar(n) => {
                h.update([4u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::TinyInt => h.update([5u8, 0, 0, 0, 0]),
            ColumnType::Decimal { precision, scale } => h.update([6u8, precision, scale, 0, 0]),
            ColumnType::Date => h.update([7u8, 0, 0, 0, 0]),
            ColumnType::DateTime => h.update([8u8, 0, 0, 0, 0]),
            ColumnType::Timestamp => h.update([9u8, 0, 0, 0, 0]),
            ColumnType::Text => h.update([10u8, 0, 0, 0, 0]),
            ColumnType::Json => h.update([11u8, 0, 0, 0, 0]),
            ColumnType::Blob => h.update([12u8, 0, 0, 0, 0]),
            ColumnType::VarBinary(n) => {
                h.update([13u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::Binary(n) => {
                h.update([14u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::TinyIntUnsigned => h.update([15u8, 0, 0, 0, 0]),
            ColumnType::SmallInt => h.update([16u8, 0, 0, 0, 0]),
            ColumnType::SmallIntUnsigned => h.update([17u8, 0, 0, 0, 0]),
            ColumnType::MediumInt => h.update([18u8, 0, 0, 0, 0]),
            ColumnType::MediumIntUnsigned => h.update([19u8, 0, 0, 0, 0]),
            ColumnType::IntUnsigned => h.update([20u8, 0, 0, 0, 0]),
            ColumnType::BigIntUnsigned => h.update([21u8, 0, 0, 0, 0]),
            ColumnType::Float => h.update([22u8, 0, 0, 0, 0]),
            ColumnType::Char(n) => {
                h.update([23u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::Time => h.update([24u8, 0, 0, 0, 0]),
            ColumnType::Year => h.update([25u8, 0, 0, 0, 0]),
            ColumnType::Bit(w) => h.update([26u8, w, 0, 0, 0]),
            ColumnType::Enum => h.update([27u8, 0, 0, 0, 0]),
            ColumnType::Set => h.update([28u8, 0, 0, 0, 0]),
        }
        h.update([u8::from(col.not_null), u8::from(col.primary_key)]);
        if let Some(extra) = &col.extra {
            h.update([u8::from(extra.on_update_now)]);
            for text in [extra.default_expr.as_deref().unwrap_or(""), &extra.comment] {
                h.update((text.len() as u32).to_le_bytes());
                h.update(text.as_bytes());
            }
            if extra.invisible {
                h.update(b"INVISIBLE");
            }
        }
        match schema.column_default(idx) {
            None => h.update([0u8]),
            Some(v) => {
                h.update([1u8]);
                hash_value(&mut h, v);
            }
        }
        if let Some(ref g) = col.generated {
            h.update(b"GEN");
            h.update([g.storage as u8]);
            h.update((g.expr_sql.len() as u32).to_le_bytes());
            h.update(g.expr_sql.as_bytes());
        }
        let c = col.comment();
        if !c.is_empty() {
            h.update(b"CMT");
            h.update((c.len() as u32).to_le_bytes());
            h.update(c.as_bytes());
        }
    }

    match schema.pk_index {
        None => h.update([0u8]),
        Some(pk) => {
            h.update([1u8]);
            h.update((pk as u32).to_le_bytes());
        }
    }

    hash_schema_indexes_and_fks(&mut h, schema);
    hex_lower(&h.finalize())
}

fn hash_logical_schema(schema: &TableSchema) -> String {
    let mut h = Sha256::new();
    h.update(b"RSQL_SCHEMA_V2");
    let tname = schema.name.as_bytes();
    h.update((tname.len() as u32).to_le_bytes());
    h.update(tname);

    h.update((schema.columns.len() as u32).to_le_bytes());
    for (idx, col) in schema.columns.iter().enumerate() {
        let cname = col.name.as_bytes();
        h.update((cname.len() as u32).to_le_bytes());
        h.update(cname);
        match col.col_type {
            ColumnType::Int => h.update([1u8, 0, 0, 0, 0]),
            ColumnType::BigInt => h.update([2u8, 0, 0, 0, 0]),
            ColumnType::Double => h.update([3u8, 0, 0, 0, 0]),
            ColumnType::Varchar(n) => {
                h.update([4u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::TinyInt => h.update([5u8, 0, 0, 0, 0]),
            ColumnType::Decimal { precision, scale } => h.update([6u8, precision, scale, 0, 0]),
            ColumnType::Date => h.update([7u8, 0, 0, 0, 0]),
            ColumnType::DateTime => h.update([8u8, col.temporal_fsp.min(6), 0, 0, 0]),
            ColumnType::Timestamp => h.update([9u8, col.temporal_fsp.min(6), 0, 0, 0]),
            ColumnType::Text => h.update([10u8, 0, 0, 0, 0]),
            ColumnType::Json => h.update([11u8, 0, 0, 0, 0]),
            ColumnType::Blob => h.update([12u8, 0, 0, 0, 0]),
            ColumnType::VarBinary(n) => {
                h.update([13u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::Binary(n) => {
                h.update([14u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::TinyIntUnsigned => h.update([15u8, 0, 0, 0, 0]),
            ColumnType::SmallInt => h.update([16u8, 0, 0, 0, 0]),
            ColumnType::SmallIntUnsigned => h.update([17u8, 0, 0, 0, 0]),
            ColumnType::MediumInt => h.update([18u8, 0, 0, 0, 0]),
            ColumnType::MediumIntUnsigned => h.update([19u8, 0, 0, 0, 0]),
            ColumnType::IntUnsigned => h.update([20u8, 0, 0, 0, 0]),
            ColumnType::BigIntUnsigned => h.update([21u8, 0, 0, 0, 0]),
            ColumnType::Float => h.update([22u8, 0, 0, 0, 0]),
            ColumnType::Char(n) => {
                h.update([23u8]);
                h.update(n.to_le_bytes());
            }
            ColumnType::Time => h.update([24u8, col.temporal_fsp.min(6), 0, 0, 0]),
            ColumnType::Year => h.update([25u8, 0, 0, 0, 0]),
            ColumnType::Bit(w) => h.update([26u8, w, 0, 0, 0]),
            ColumnType::Enum => h.update([27u8, 0, 0, 0, 0]),
            ColumnType::Set => h.update([28u8, 0, 0, 0, 0]),
        }
        if col.col_type.is_text_like() && col.collation != crate::collation::Collation::Utf8mb4Bin {
            h.update(b"COLL");
            h.update(col.collation.wire_id().to_le_bytes());
        }
        if col.zerofill {
            h.update(b"ZF");
            h.update([col.display_width.unwrap_or(0)]);
        }
        if !col.enum_values.is_empty() {
            h.update(b"ENUM");
            h.update((col.enum_values.len() as u32).to_le_bytes());
            for m in &col.enum_values {
                h.update((m.len() as u32).to_le_bytes());
                h.update(m.as_bytes());
            }
        }
        h.update([
            u8::from(col.not_null),
            u8::from(col.primary_key),
            u8::from(col.auto_increment),
            u8::from(col.default_current_timestamp),
        ]);
        if col.default_current_timestamp && col.default_current_timestamp_fsp > 0 {
            h.update([col.default_current_timestamp_fsp]);
        }
        if let Some(extra) = &col.extra {
            h.update([u8::from(extra.on_update_now)]);
            for text in [extra.default_expr.as_deref().unwrap_or(""), &extra.comment] {
                h.update((text.len() as u32).to_le_bytes());
                h.update(text.as_bytes());
            }
            if extra.invisible {
                h.update(b"INVISIBLE");
            }
        }
        match schema.column_default(idx) {
            None => h.update([0u8]),
            Some(v) => {
                h.update([1u8]);
                hash_value(&mut h, v);
            }
        }
        if let Some(ref g) = col.generated {
            h.update(b"GEN");
            h.update([g.storage as u8]);
            h.update((g.expr_sql.len() as u32).to_le_bytes());
            h.update(g.expr_sql.as_bytes());
        }
        let c = col.comment();
        if !c.is_empty() {
            h.update(b"CMT");
            h.update((c.len() as u32).to_le_bytes());
            h.update(c.as_bytes());
        }
    }

    let pk_cols = schema.pk_cols();
    if pk_cols.is_empty() {
        h.update([0u8]);
    } else if pk_cols.len() == 1 {
        h.update([1u8]);
        h.update((pk_cols[0] as u32).to_le_bytes());
    } else {
        h.update([2u8]);
        h.update((pk_cols.len() as u32).to_le_bytes());
        for &pk in pk_cols {
            h.update((pk as u32).to_le_bytes());
        }
    }

    if schema.default_collation != crate::collation::Collation::Utf8mb4Bin {
        h.update(b"TCOLL");
        h.update(schema.default_collation.wire_id().to_le_bytes());
    }
    hash_schema_indexes_and_fks(&mut h, schema);
    hex_lower(&h.finalize())
}

fn hash_schema_indexes_and_fks(h: &mut Sha256, schema: &TableSchema) {
    let mut idxs: Vec<&IndexDef> = schema.indexes.iter().collect();
    idxs.sort_by(|a, b| a.name.cmp(&b.name));
    h.update((idxs.len() as u32).to_le_bytes());
    for idx in idxs {
        let iname = idx.name.as_bytes();
        h.update((iname.len() as u32).to_le_bytes());
        h.update(iname);
        h.update([u8::from(idx.unique)]);
        if idx.is_plain_col_index() {
            h.update((idx.columns.len() as u32).to_le_bytes());
            for &c in &idx.columns {
                let cn = schema.columns[c].name.as_bytes();
                h.update((cn.len() as u32).to_le_bytes());
                h.update(cn);
            }
        } else {
            h.update([0xFFu8, idx.kind as u8]);
            h.update((idx.key_parts.len() as u32).to_le_bytes());
            for part in &idx.key_parts {
                match part {
                    IndexKeyPart::Column {
                        col_idx,
                        prefix_len,
                    } => {
                        h.update([0u8]);
                        let cn = schema.columns[*col_idx].name.as_bytes();
                        h.update((cn.len() as u32).to_le_bytes());
                        h.update(cn);
                        h.update(prefix_len.unwrap_or(0).to_le_bytes());
                    }
                    IndexKeyPart::Expr { expr_sql, .. } => {
                        h.update([1u8]);
                        let eb = expr_sql.as_bytes();
                        h.update((eb.len() as u32).to_le_bytes());
                        h.update(eb);
                    }
                }
            }
        }
    }

    let mut fks: Vec<&ForeignKeyDef> = schema.foreign_keys.iter().collect();
    fks.sort_by(|a, b| a.name.cmp(&b.name));
    h.update((fks.len() as u32).to_le_bytes());
    for fk in fks {
        let fname = fk.name.as_bytes();
        h.update((fname.len() as u32).to_le_bytes());
        h.update(fname);
        if let Some(&first_col) = fk.columns.first() {
            let cn = schema.columns[first_col].name.as_bytes();
            h.update((cn.len() as u32).to_le_bytes());
            h.update(cn);
        }
        let rt = match &fk.ref_db {
            Some(db) => format!("{db}.{}", fk.ref_table),
            None => fk.ref_table.clone(),
        };
        let rt_bytes = rt.as_bytes();
        h.update((rt_bytes.len() as u32).to_le_bytes());
        h.update(rt_bytes);
        if let Some(first_rc) = fk.ref_columns.first() {
            let rc = first_rc.as_bytes();
            h.update((rc.len() as u32).to_le_bytes());
            h.update(rc);
        }
        h.update([fk.on_delete as u8]);
        // Preserve byte-for-byte V1/V2 manifest hash for single-column RESTRICT-update FKs;
        // include extra columns / non-default ON UPDATE when present.
        if fk.columns.len() > 1 || fk.on_update != crate::catalog::OnDeleteAction::Restrict {
            h.update([fk.on_update as u8]);
            h.update((fk.columns.len() as u32).to_le_bytes());
            for (&c, rc) in fk.columns.iter().zip(fk.ref_columns.iter()).skip(1) {
                let cn = schema.columns[c].name.as_bytes();
                h.update((cn.len() as u32).to_le_bytes());
                h.update(cn);
                let rcb = rc.as_bytes();
                h.update((rcb.len() as u32).to_le_bytes());
                h.update(rcb);
            }
        }
    }
    if !schema.check_constraints.is_empty() {
        h.update(b"RSQL_CHECKS_V1");
        let mut chks: Vec<&crate::catalog::CheckConstraintDef> =
            schema.check_constraints.iter().collect();
        chks.sort_by(|a, b| a.name.cmp(&b.name));
        h.update((chks.len() as u32).to_le_bytes());
        for chk in chks {
            let nb = chk.name.as_bytes();
            h.update((nb.len() as u32).to_le_bytes());
            h.update(nb);
            let eb = chk.expr_sql.as_bytes();
            h.update((eb.len() as u32).to_le_bytes());
            h.update(eb);
        }
    }
}

fn scan_catalog_table_rows(
    catalog: &mut Catalog,
    table_name: &str,
) -> Result<Vec<Vec<Value>>, SqlError> {
    if let Some(store) = catalog.persistent_store_mut() {
        let keyed = store.scan_rows(table_name).map_err(SqlError::from)?;
        Ok(keyed.into_iter().map(|(_, r)| r).collect())
    } else {
        let table = catalog.get_table(table_name)?;
        Ok(table.scan_all_keyed().into_iter().map(|(_, r)| r).collect())
    }
}

/// Computes deterministic per-table logical schema and ordered row SHA-256 digests.
pub fn compute_table_digests(
    catalog: &mut Catalog,
) -> Result<BTreeMap<String, TableDigest>, SqlError> {
    compute_table_digests_for_version(catalog, BACKUP_FORMAT_VERSION)
}

fn compute_table_digests_for_version(
    catalog: &mut Catalog,
    format_version: u32,
) -> Result<BTreeMap<String, TableDigest>, SqlError> {
    let table_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
    let mut digests = BTreeMap::new();

    for name in table_names {
        let schema = catalog.get_schema(&name)?.clone();
        let schema_sha256 = if format_version == BACKUP_FORMAT_VERSION_V1 {
            hash_logical_schema_v1(&schema)
        } else {
            hash_logical_schema(&schema)
        };
        let mut rows = scan_catalog_table_rows(catalog, &name)?;
        if format_version > BACKUP_FORMAT_VERSION_V3 && schema.has_virtual_column() {
            for row in &mut rows {
                for (value, column) in row.iter_mut().zip(&schema.columns) {
                    if column.is_virtual() {
                        *value = Value::Null;
                    }
                }
            }
        }
        rows.sort();

        let mut rh = Sha256::new();
        rh.update(b"RSQL_ROWS_V1");
        rh.update((rows.len() as u64).to_le_bytes());
        for row in &rows {
            rh.update((row.len() as u32).to_le_bytes());
            for val in row {
                hash_value(&mut rh, val);
            }
        }
        let rows_sha256 = hex_lower(&rh.finalize());

        digests.insert(
            table_digest_key(&name, format_version),
            TableDigest {
                schema_sha256,
                rows_sha256,
                row_count: rows.len() as u64,
            },
        );
    }

    Ok(digests)
}

/// The digests of the tables, if they are the ones of the backup.
fn check_table_digests(
    catalog: &mut Catalog,
    manifest: &BackupManifest,
    what: &str,
) -> Result<BTreeMap<String, TableDigest>, SqlError> {
    let mut actual = compute_table_digests_for_version(catalog, manifest.format_version)?;
    if manifest.format_version <= BACKUP_FORMAT_VERSION_V3 {
        // These include the values that the older version computed for `VIRTUAL` columns. The rows
        // themselves are also covered by the checksum of the database file.
        let names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
        for name in names {
            if !catalog.get_schema(&name)?.has_virtual_column() {
                continue;
            }
            let key = table_digest_key(&name, manifest.format_version);
            if let (Some(actual), Some(expected)) =
                (actual.get_mut(&key), manifest.table_digests.get(&key))
            {
                actual.rows_sha256.clone_from(&expected.rows_sha256);
            }
        }
    }
    if actual != manifest.table_digests {
        return Err(SqlError::storage(format!(
            "{what} table schema/row digests do not match backup manifest"
        )));
    }
    Ok(actual)
}

fn table_digest_key(name: &str, format_version: u32) -> String {
    if format_version <= BACKUP_FORMAT_VERSION_V2 {
        match name.split_once(TABLE_KEY_SEP) {
            Some((db, tbl)) => format!("{db}.{tbl}"),
            None => name.to_owned(),
        }
    } else {
        format_storage_key_for_stats(name)
    }
}

/// Verifies every declared foreign key across all tables in `catalog`.
pub fn verify_foreign_keys(catalog: &mut Catalog) -> Result<Vec<ForeignKeyViolation>, SqlError> {
    let mut violations = Vec::new();
    verify_fk_inner(catalog, None, &mut |found| match found {
        FkFinding::Rows(violation, _) | FkFinding::Problem(violation, _) => {
            violations.push(violation);
            Ok(())
        }
        FkFinding::Incompatible(_, error) => Err(error),
    })?;
    Ok(violations)
}

/// The foreign keys that the rows of `catalog` break, one entry for each however many rows it is.
fn broken_foreign_keys(
    catalog: &mut Catalog,
    hot: Option<(&Path, BackupCancel<'_>)>,
) -> Result<Vec<BrokenForeignKey>, SqlError> {
    let mut broken: Vec<BrokenForeignKey> = Vec::new();
    verify_fk_inner(catalog, hot, &mut |found| {
        let (at, rows, problem) = match found {
            FkFinding::Rows(at, rows) => (at, rows, None),
            FkFinding::Problem(at, problem) => (at, 0, Some(problem)),
            FkFinding::Incompatible(at, _) => (at, 0, Some("the columns have incompatible types")),
        };
        // The rows of one key come one after the other.
        if let Some(last) = broken.last_mut()
            && last.child_table == at.child_table
            && last.fk_name == at.fk_name
        {
            last.rows += rows;
            return Ok(());
        }
        broken.push(BrokenForeignKey {
            child_table: at.child_table,
            fk_name: at.fk_name,
            child_columns: at.child_column,
            parent_table: at.parent_table,
            parent_columns: at.parent_column,
            rows,
            problem,
        });
        Ok(())
    })?;
    Ok(broken)
}

/// What the check of a foreign key found.
enum FkFinding {
    /// So many rows without a parent row.
    Rows(ForeignKeyViolation, u64),
    /// Nothing to compare the rows with.
    Problem(ForeignKeyViolation, &'static str),
    /// Columns that cannot be compared.
    Incompatible(ForeignKeyViolation, SqlError),
}

fn verify_fk_inner(
    catalog: &mut Catalog,
    hot: Option<(&Path, BackupCancel<'_>)>,
    report: &mut dyn FnMut(FkFinding) -> Result<(), SqlError>,
) -> Result<(), SqlError> {
    let eff_default = catalog.effective_default_db().to_owned();
    let table_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
    let mut schemas: BTreeMap<String, TableSchema> = BTreeMap::new();
    for name in &table_names {
        schemas.insert(name.clone(), catalog.get_schema(name)?.clone());
    }

    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum FkColKeyMode {
        Int,
        Decimal,
        Float,
        Text(crate::collation::Collation),
        Other,
    }
    let fk_col_key_mode = |pcol: &crate::catalog::ColumnDef,
                           ccol: &crate::catalog::ColumnDef|
     -> FkColKeyMode {
        let is_int_like =
            |t: ColumnType| t.is_integer() || matches!(t, ColumnType::Year | ColumnType::Bit(_));
        if is_int_like(pcol.col_type) && is_int_like(ccol.col_type) {
            FkColKeyMode::Int
        } else if (is_int_like(pcol.col_type)
            || matches!(pcol.col_type, ColumnType::Decimal { .. }))
            && (is_int_like(ccol.col_type) || matches!(ccol.col_type, ColumnType::Decimal { .. }))
        {
            FkColKeyMode::Decimal
        } else if matches!(pcol.col_type, ColumnType::Float | ColumnType::Double)
            && matches!(ccol.col_type, ColumnType::Float | ColumnType::Double)
        {
            FkColKeyMode::Float
        } else if pcol.col_type.is_text_like() && ccol.col_type.is_text_like() {
            FkColKeyMode::Text(pcol.collation)
        } else {
            FkColKeyMode::Other
        }
    };
    let fk_tuple_key = |vals: &[Value], modes: &[FkColKeyMode]| -> Vec<Vec<u8>> {
        vals.iter()
            .zip(modes.iter())
            .map(|(v, mode)| match mode {
                FkColKeyMode::Int => {
                    if let Some(i) = v.as_i128() {
                        let mut b = Vec::with_capacity(17);
                        b.push(1u8);
                        b.extend_from_slice(&i.to_le_bytes());
                        b
                    } else {
                        let mut h = Sha256::new();
                        hash_value(&mut h, v);
                        h.finalize().to_vec()
                    }
                }
                FkColKeyMode::Decimal => {
                    if let Some(d) = v.as_decimal() {
                        let (m, s) = crate::hash_join::canonicalize_decimal(d);
                        let mut b = Vec::with_capacity(18);
                        b.push(2u8);
                        b.extend_from_slice(&m.to_le_bytes());
                        b.push(s);
                        b
                    } else {
                        let mut h = Sha256::new();
                        hash_value(&mut h, v);
                        h.finalize().to_vec()
                    }
                }
                FkColKeyMode::Float => {
                    if let Some(f) = v.as_f64() {
                        let mut b = Vec::with_capacity(9);
                        b.push(3u8);
                        b.extend_from_slice(
                            &crate::types::normalize_f64(f).to_bits().to_le_bytes(),
                        );
                        b
                    } else {
                        let mut h = Sha256::new();
                        hash_value(&mut h, v);
                        h.finalize().to_vec()
                    }
                }
                FkColKeyMode::Text(coll) => match v {
                    Value::Text(s) => {
                        let sk = coll.sort_key(s);
                        let mut b = Vec::with_capacity(1 + sk.len());
                        b.push(4u8);
                        b.extend_from_slice(&sk);
                        b
                    }
                    Value::Enum { label, .. } | Value::Set { label, .. } => {
                        let sk = coll.sort_key(label);
                        let mut b = Vec::with_capacity(1 + sk.len());
                        b.push(4u8);
                        b.extend_from_slice(&sk);
                        b
                    }
                    other => {
                        let mut h = Sha256::new();
                        hash_value(&mut h, other);
                        h.finalize().to_vec()
                    }
                },
                FkColKeyMode::Other => {
                    let mut h = Sha256::new();
                    hash_value(&mut h, v);
                    h.finalize().to_vec()
                }
            })
            .collect()
    };
    type FkTupleKey = Vec<Vec<u8>>;
    let mut parent_tuple_cache: HashMap<
        (String, Vec<String>, Vec<FkColKeyMode>),
        BTreeSet<FkTupleKey>,
    > = HashMap::new();

    for (child_key, child_schema) in &schemas {
        if child_schema.foreign_keys.is_empty() {
            continue;
        }
        let (child_db, _) = split_storage_table_key(child_key, &eff_default);
        let child_display = format_storage_key_for_stats(child_key);
        let child_rows = if hot.is_none() {
            scan_catalog_table_rows(catalog, child_key)?
        } else {
            Vec::new()
        };
        for fk in &child_schema.foreign_keys {
            let child_col_name = fk
                .columns
                .iter()
                .map(|&c| child_schema.columns[c].name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let parent_col_disp = fk.ref_columns.join(", ");
            let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
            let parent_found = schemas
                .iter()
                .find(|(k, s)| {
                    let (k_db, _) = split_storage_table_key(k, &eff_default);
                    k_db.eq_ignore_ascii_case(parent_db) && s.name == fk.ref_table
                })
                .or_else(|| {
                    schemas.iter().find(|(k, s)| {
                        let (k_db, _) = split_storage_table_key(k, &eff_default);
                        k_db.eq_ignore_ascii_case(parent_db)
                            && s.name.eq_ignore_ascii_case(&fk.ref_table)
                    })
                });
            let Some((parent_key, parent_schema)) = parent_found else {
                let violation = ForeignKeyViolation {
                    child_table: child_display.clone(),
                    fk_name: fk.name.clone(),
                    child_column: child_col_name,
                    parent_table: match &fk.ref_db {
                        Some(db) => format!("{db}.{}", fk.ref_table),
                        None => fk.ref_table.clone(),
                    },
                    parent_column: parent_col_disp,
                    orphan_value: "<missing parent table>".to_owned(),
                };
                report(FkFinding::Problem(violation, "the parent table is missing"))?;
                continue;
            };
            let parent_display = format_storage_key_for_stats(parent_key);
            let violation = |parent_column: String, orphan_value: String| ForeignKeyViolation {
                child_table: child_display.clone(),
                fk_name: fk.name.clone(),
                child_column: child_col_name.clone(),
                parent_table: parent_display.clone(),
                parent_column,
                orphan_value,
            };

            let mut pcol_indices = Vec::with_capacity(fk.ref_columns.len());
            let mut pcol_names = Vec::with_capacity(fk.ref_columns.len());
            let mut missing_col = None;
            let mut incompatible = None;
            for (pos, rc) in fk.ref_columns.iter().enumerate() {
                if let Some((pidx, pcol)) = parent_schema.find_column(rc) {
                    // A forward reference can bypass DDL collation checks during import.
                    if let Some(&idx) = fk.columns.get(pos) {
                        let child = &child_schema.columns[idx];
                        if child.col_type.is_text_like()
                            && pcol.col_type.is_text_like()
                            && child.collation != pcol.collation
                        {
                            incompatible = Some(SqlError::foreign_key_incompatible_types(
                                &child.name,
                                &parent_display,
                                &pcol.name,
                                None,
                            ));
                            break;
                        }
                    }
                    pcol_indices.push(pidx);
                    pcol_names.push(pcol.name.clone());
                } else {
                    missing_col = Some(rc.clone());
                    break;
                }
            }
            if let Some(error) = incompatible {
                let at = violation(parent_col_disp, "<incompatible types>".to_owned());
                report(FkFinding::Incompatible(at, error))?;
                continue;
            }
            if let Some((dir, cancel)) = hot
                && missing_col.is_none()
            {
                // Forward references created while FK checks were off can bypass DDL
                // validation. Index keys omit type tags (e.g. INT 0 and DATE epoch).
                if fk.columns.len() != pcol_indices.len()
                    || fk.columns.iter().zip(&pcol_indices).any(|(&c, &p)| {
                        !crate::session::fk_column_types_compatible(
                            child_schema.columns[c].col_type,
                            parent_schema.columns[p].col_type,
                        )
                    })
                {
                    let error = SqlError::storage(format!(
                        "{child_display}.{} has incompatible column types",
                        fk.name
                    ));
                    let at = violation(parent_col_disp, "<incompatible types>".to_owned());
                    report(FkFinding::Incompatible(at, error))?;
                    continue;
                }
                let store = catalog
                    .persistent_store_mut()
                    .ok_or_else(|| SqlError::storage("expected persistent backup"))?;
                let orphans = backup_sort::count_orphans(
                    store,
                    dir,
                    cancel,
                    (parent_key, &pcol_indices),
                    (child_key, &fk.columns),
                )?;
                if orphans > 0 {
                    // Sorted keys, whose values do not say more than the number.
                    report(FkFinding::Rows(
                        violation(parent_col_disp, String::new()),
                        orphans,
                    ))?;
                }
                continue;
            }
            if let Some(mc) = missing_col {
                let at = violation(mc, "<missing parent column>".to_owned());
                report(FkFinding::Problem(at, "a parent column is missing"))?;
                continue;
            }

            let parent_col_defs: Vec<&crate::catalog::ColumnDef> = pcol_indices
                .iter()
                .map(|&i| &parent_schema.columns[i])
                .collect();
            let child_col_defs: Vec<&crate::catalog::ColumnDef> = fk
                .columns
                .iter()
                .map(|&i| &child_schema.columns[i])
                .collect();
            let modes: Vec<FkColKeyMode> = parent_col_defs
                .iter()
                .zip(child_col_defs.iter())
                .map(|(pc, cc)| fk_col_key_mode(pc, cc))
                .collect();
            let cache_key = (parent_key.clone(), pcol_names.clone(), modes.clone());
            if !parent_tuple_cache.contains_key(&cache_key) {
                let parent_rows = scan_catalog_table_rows(catalog, parent_key)?;
                let mut tuples = BTreeSet::new();
                for r in parent_rows {
                    let tuple: Vec<Value> = pcol_indices.iter().map(|&i| r[i].clone()).collect();
                    if !tuple.iter().any(|v| matches!(v, Value::Null)) {
                        tuples.insert(fk_tuple_key(&tuple, &modes));
                    }
                }
                parent_tuple_cache.insert(cache_key.clone(), tuples);
            }
            let parent_tuples = parent_tuple_cache.get(&cache_key).expect("cached");

            let pcol_joined = pcol_names.join(", ");
            for row in &child_rows {
                let tuple: Vec<Value> = fk.columns.iter().map(|&c| row[c].clone()).collect();
                // SQL MATCH SIMPLE: NULL in any FK column skips FK verification.
                if tuple.iter().any(|v| matches!(v, Value::Null)) {
                    continue;
                }
                if !parent_tuples.contains(&fk_tuple_key(&tuple, &modes)) {
                    let orphan_val = tuple
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    report(FkFinding::Rows(
                        violation(pcol_joined.clone(), orphan_val),
                        1,
                    ))?;
                }
            }
        }
    }

    Ok(())
}

// ============================================================================
// Migration Preview (`preview_alter` & `preview_alter_data_dir`)
// ============================================================================

/// Analyzes an `ALTER TABLE` statement against `catalog` WITHOUT mutating anything, reporting
/// rewrite impact, affected rows, estimated rewrite bytes, lock risk, and pre-check risks.
pub fn preview_alter(catalog: &mut Catalog, sql: &str) -> Result<MigrationPreview, SqlError> {
    let config = SessionConfig::default();
    let stmt = parse_statement(sql, &config)?;
    let Statement::AlterTable(alter) = stmt else {
        return Err(SqlError::unsupported(
            "migrate-preview requires an ALTER TABLE statement",
            None,
        ));
    };

    let eff_default = catalog.effective_default_db().to_owned();
    let target_db = match alter.table.schema_name() {
        Some(s) => catalog.resolve_database(s).ok_or_else(|| {
            SqlError::unknown_table(&format!("{s}.{}", alter.table.table_name()), None)
        })?,
        None => eff_default.clone(),
    };
    let table_key = encode_storage_table_key(&target_db, alter.table.table_name(), &eff_default);
    let table_name = alter.table.table_name().to_owned();
    let mut sim_db = target_db;
    let mut sim_table = table_name.clone();
    let mut sim_table_key = table_key;
    let mut sim_schema = catalog.get_schema(&sim_table_key)?.clone();
    let all_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
    let mut sim_all_tables: Vec<(String, TableSchema)> = Vec::with_capacity(all_names.len());
    for n in &all_names {
        sim_all_tables.push((n.clone(), catalog.get_schema(n)?.clone()));
    }
    let mut sim_rows = scan_catalog_table_rows(catalog, &sim_table_key)?;
    let now_utc_us = current_utc_datetime_us_precise();

    let mut operations = Vec::with_capacity(alter.actions.len());
    let mut agg_requires_rewrite = false;
    let mut agg_affected_rows = 0u64;
    let mut agg_est_bytes = 0u64;
    let mut agg_lock_risk = LockRisk::MetadataOnly;
    let mut agg_warnings = Vec::new();
    let mut agg_precheck_errors = Vec::new();
    let mut agg_safe = true;
    if let Err(error) = check_dependencies(&sim_schema, &alter.actions) {
        agg_precheck_errors.push(error.message);
        agg_safe = false;
    }

    for action in &alter.actions {
        let mut warnings = Vec::new();
        let mut precheck_errors = Vec::new();
        let row_count = sim_rows.len() as u64;
        let layout_mode = select_layout_mode(&sim_schema);
        let eval_ctx = EvalCtx {
            config: &config,
            autocommit: true,
            cancel_flag: None,
            deadline: None,
            last_insert_id: 0,
            now_utc_us,
            active_views: &[],
            string_wire_params: &[],
            user_vars: None,
            file_byte_vars: None,
            dml_target_db: Some(sim_db.as_str()),
            live_database: None,
            database_collation: catalog.database_collation(&sim_db),
            spill_arena: None,
            text_rows: None,
            trigger_rows: None,
        };

        let step: Result<MigrationPreview, SqlError> = match action {
            AlterTableAction::MoveColumn { .. }
            | AlterTableAction::AlterColumnDefault { .. }
            | AlterTableAction::CheckDefaults
            | AlterTableAction::SetColumnVisibility { .. }
            | AlterTableAction::AddPrimaryKey { .. }
            | AlterTableAction::RenameIndex { .. } => {
                let operation = match action {
                    AlterTableAction::MoveColumn { name, .. } => {
                        format!("MOVE COLUMN {}", name.name)
                    }
                    AlterTableAction::AlterColumnDefault { name, .. } => {
                        format!("ALTER COLUMN DEFAULT {}", name.name)
                    }
                    AlterTableAction::SetColumnVisibility { name, .. } => {
                        format!("ALTER COLUMN VISIBILITY {}", name.name)
                    }
                    AlterTableAction::RenameIndex { old, .. } => {
                        format!("RENAME INDEX {}", old.name)
                    }
                    _ => "ADD PRIMARY KEY".to_owned(),
                };
                let mut requires_table_rewrite = false;
                if precheck_errors.is_empty() {
                    match reshape(&sim_schema, action, || Ok(sim_rows.clone()), eval_ctx) {
                        Ok(Reshape::Nothing) => {}
                        Ok(Reshape::Schema(schema)) => sim_schema = schema,
                        Ok(Reshape::Rows(schema, rows)) => {
                            sim_schema = schema;
                            sim_rows = rows;
                            requires_table_rewrite = row_count > 0;
                        }
                        Err(error) => precheck_errors.push(error.message.clone()),
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                let est_bytes: u64 = sim_rows.iter().map(|r| encode_row(r).len() as u64).sum();
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: if requires_table_rewrite { row_count } else { 0 },
                    estimated_rewrite_bytes: if requires_table_rewrite { est_bytes } else { 0 },
                    lock_risk: if requires_table_rewrite {
                        LockRisk::ExclusiveTableRewrite
                    } else {
                        LockRisk::MetadataOnly
                    },
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::AddColumn(col_ast) => {
                let col_name = col_ast.name.name.as_ref();
                let operation = format!("ADD COLUMN {col_name}");
                if sim_schema.find_column(col_name).is_some() {
                    precheck_errors.push(format!("Duplicate column name '{col_name}'"));
                }
                if col_ast.primary_key {
                    if sim_schema.has_pk() {
                        precheck_errors.push("Multiple primary key defined".to_owned());
                    } else {
                        precheck_errors
                            .push("ALTER TABLE ADD COLUMN PRIMARY KEY is not supported".to_owned());
                    }
                }
                let col_def = ColumnDef {
                    name: col_name.to_owned(),
                    col_type: col_ast.col_type,
                    temporal_fsp: col_ast.temporal_fsp,
                    not_null: col_ast.not_null,
                    primary_key: false,
                    auto_increment: col_ast.auto_increment,
                    default_current_timestamp: col_ast.default_current_timestamp,
                    default_current_timestamp_fsp: col_ast.default_current_timestamp_fsp,
                    collation: col_ast
                        .collation
                        .unwrap_or(if col_ast.col_type.is_text_like() {
                            sim_schema.default_collation
                        } else {
                            crate::collation::Collation::Binary
                        }),
                    zerofill: col_ast.zerofill,
                    display_width: col_ast.display_width,
                    enum_values: col_ast.enum_values.clone(),
                    extra: column_extra(col_ast, eval_ctx).unwrap_or_default(),
                    generated: col_ast.generated.as_ref().map(|g| {
                        crate::catalog::GeneratedColDef {
                            expr_sql: g.expr_sql.clone().into_owned(),
                            storage: g.storage,
                        }
                    }),
                };
                if col_ast.auto_increment {
                    if !col_ast.col_type.is_integer() {
                        precheck_errors.push(format!(
                            "AUTO_INCREMENT column '{col_name}' must be an integer type"
                        ));
                    }
                    if sim_schema.columns.iter().any(|c| c.auto_increment) {
                        precheck_errors.push(
                            "Incorrect table definition; there can be only one auto column"
                                .to_owned(),
                        );
                    }
                    if col_ast.default_value.is_some() || col_ast.default_current_timestamp {
                        precheck_errors.push(format!(
                            "Invalid default value for AUTO_INCREMENT column '{col_name}'"
                        ));
                    }
                    if !col_ast.primary_key && !col_ast.unique {
                        precheck_errors.push(
                        "Incorrect table definition; there can be only one auto column and it must be defined as a key"
                            .to_owned(),
                    );
                    }
                }
                if col_ast.default_current_timestamp {
                    if !matches!(
                        col_ast.col_type,
                        ColumnType::DateTime | ColumnType::Timestamp
                    ) {
                        precheck_errors.push(format!(
                            "Invalid default value for '{col_name}': DEFAULT CURRENT_TIMESTAMP requires DATETIME or TIMESTAMP"
                        ));
                    } else if col_ast.default_current_timestamp_fsp != col_ast.temporal_fsp {
                        precheck_errors.push(format!("Invalid default value for '{col_name}'"));
                    }
                }
                let mut default_val: Option<Value> = None;
                if let Some(ref expr) = col_ast.default_value {
                    match evaluate_column_default(expr, &col_def, eval_ctx) {
                        Ok(v) => default_val = Some(v),
                        Err(err) => precheck_errors.push(err.message),
                    }
                }
                let is_computed = col_def.is_generated() || col_def.default_expr().is_some();
                let has_default = default_val.is_some() || col_def.default_current_timestamp;
                // Other types get MySQL's implicit default; a zero date cannot be stored.
                let needs_zero_date = matches!(
                    col_def.col_type,
                    ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                );
                if row_count > 0
                    && col_def.not_null
                    && !has_default
                    && needs_zero_date
                    && !is_computed
                {
                    precheck_errors.push(format!(
                    "Cannot add NOT NULL column '{col_name}' without DEFAULT to non-empty table '{sim_table}' ({row_count} existing rows)"
                ));
                }
                let backfill = if let Some(ref v) = default_val {
                    v.clone()
                } else if col_def.default_current_timestamp {
                    Value::DateTime(truncate_datetime_us_to_fsp(
                        now_utc_us,
                        col_def.default_current_timestamp_fsp,
                    ))
                } else if col_def.auto_increment {
                    match col_def.col_type {
                        ColumnType::TinyInt => Value::TinyInt(1),
                        ColumnType::Int => Value::Int(1),
                        ColumnType::BigInt => Value::BigInt(1),
                        _ => Value::Null,
                    }
                } else if col_def.not_null && row_count > 0 {
                    implicit_default(&col_def).unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                if col_ast.unique
                    && !col_def.auto_increment
                    && row_count > 1
                    && !matches!(backfill, Value::Null)
                {
                    precheck_errors.push(format!(
                    "Duplicate value '{}' for UNIQUE column '{col_name}' across {row_count} existing rows",
                    backfill
                ));
                }
                let mut generated_rows = None;
                if is_computed && precheck_errors.is_empty() {
                    let mut prospective = sim_schema.clone();
                    let position = prospective.columns.len();
                    prospective.columns.push(col_def.clone());
                    let rebuilt = (|| -> Result<Vec<Vec<Value>>, SqlError> {
                        if let Some(default) = &col_ast.default_expr {
                            crate::exec::check_added_default(default)?;
                        }
                        crate::exec::check_default_exprs(&prospective, eval_ctx)?;
                        crate::session::validate_generated_col_ast(col_ast)?;
                        crate::session::validate_all_generated_columns(
                            &prospective,
                            Some(col_ast.name.span),
                        )?;
                        let mut rows = sim_rows.clone();
                        for (at, row) in rows.iter_mut().enumerate() {
                            row.push(Value::Null);
                            crate::exec::fill_added_column(&prospective, row, at + 1, eval_ctx)?;
                        }
                        if col_ast.unique {
                            let index =
                                IndexDef::plain(col_name.to_owned(), vec![position], true, 0);
                            crate::session::validate_unique_backfill_rows(
                                &prospective,
                                &index,
                                &rows,
                            )?;
                        }
                        Ok(rows)
                    })();
                    match rebuilt {
                        Ok(rows) => generated_rows = Some(rows),
                        Err(err) => precheck_errors.push(err.message),
                    }
                }
                let inline_fk_ast = col_ast.references.as_ref().map(|inline_ref| ForeignKeyAst {
                    name: None,
                    columns: vec![col_ast.name.clone()],
                    ref_table: inline_ref.ref_table.clone(),
                    ref_columns: vec![inline_ref.ref_column.clone()],
                    on_delete: inline_ref.on_delete,
                    on_update: inline_ref.on_update,
                    span: inline_ref.span,
                });
                if let Some(ref fk_ast) = inline_fk_ast {
                    let check_values: Vec<&Value> = if let Some(rows) = &generated_rows {
                        rows.iter()
                            .map(|row| &row[sim_schema.columns.len()])
                            .collect()
                    } else if row_count > 0 && !is_computed {
                        vec![&backfill]
                    } else {
                        Vec::new()
                    };
                    preview_check_fk(
                        catalog,
                        &sim_all_tables,
                        &sim_db,
                        &eff_default,
                        &sim_table_key,
                        &sim_rows,
                        &sim_schema,
                        Some(&col_def),
                        fk_ast,
                        &check_values,
                        &mut precheck_errors,
                    )?;
                }

                let est_bytes = if let Some(rows) = &generated_rows {
                    rows.iter().map(|row| encode_row(row).len() as u64).sum()
                } else {
                    sim_rows
                        .iter()
                        .map(|row| {
                            let mut expanded = row.clone();
                            expanded.push(backfill.clone());
                            encode_row(&expanded).len() as u64
                        })
                        .sum()
                };
                if precheck_errors.is_empty() {
                    let new_col_idx = sim_schema.columns.len();
                    sim_schema.columns.push(col_def.clone());
                    if sim_schema.column_defaults.len() < new_col_idx {
                        sim_schema.column_defaults.resize(new_col_idx, None);
                    }
                    sim_schema.column_defaults.push(default_val);
                    if col_ast.unique {
                        let u_name = allocate_auto_index_name(&col_def.name, &sim_schema.indexes);
                        sim_schema.indexes.push(IndexDef::plain(
                            u_name,
                            vec![new_col_idx],
                            true,
                            0,
                        ));
                    }
                    if let Some(ref fk_ast) = inline_fk_ast
                        && let Some(fk_def) = build_sim_fk_def(
                            &sim_all_tables,
                            &sim_db,
                            &eff_default,
                            &sim_schema,
                            fk_ast,
                        )
                    {
                        sim_schema.foreign_keys.push(fk_def);
                    }
                    for chk in &col_ast.checks {
                        let cname = chk
                            .name
                            .as_ref()
                            .map(|i| i.name.as_ref().to_owned())
                            .unwrap_or_else(|| {
                                format!(
                                    "{}_chk_{}",
                                    sim_schema.name,
                                    sim_schema.check_constraints.len() + 1
                                )
                            });
                        sim_schema.check_constraints.push(CheckConstraintDef {
                            name: cname,
                            expr_sql: chk.expr_sql.as_ref().to_owned(),
                        });
                    }
                    if let Some(rows) = generated_rows {
                        sim_rows = rows;
                    } else if col_def.auto_increment {
                        for (idx, row) in sim_rows.iter_mut().enumerate() {
                            let seq = (idx as i64) + 1;
                            let v = match col_def.col_type {
                                ColumnType::TinyInt => {
                                    Value::TinyInt(seq.min(i64::from(i8::MAX)) as i8)
                                }
                                ColumnType::Int => Value::Int(seq.min(i64::from(i32::MAX)) as i32),
                                ColumnType::BigInt => Value::BigInt(seq),
                                _ => Value::Null,
                            };
                            row.push(v);
                        }
                    } else {
                        for row in &mut sim_rows {
                            row.push(backfill.clone());
                        }
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                let requires_table_rewrite = row_count > 0;
                let lock_risk = if requires_table_rewrite {
                    LockRisk::ExclusiveTableRewrite
                } else {
                    LockRisk::MetadataOnly
                };
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DropColumn(col_ident) => {
                let col_name = col_ident.name.as_ref();
                let operation = format!("DROP COLUMN {col_name}");
                let mut est_bytes = 0u64;
                let dropped_idx = if let Some((col_idx, col_def)) = sim_schema.find_column(col_name)
                {
                    if sim_schema.columns.len() <= 1 {
                        precheck_errors.push(
                            "Cannot delete the last remaining column of a table with ALTER TABLE"
                                .to_owned(),
                        );
                    }
                    if sim_schema.pk_cols().contains(&col_idx) {
                        precheck_errors
                            .push(format!("Cannot drop PRIMARY KEY column '{col_name}'"));
                    }
                    for fk in &sim_schema.foreign_keys {
                        if fk.columns.contains(&col_idx) {
                            precheck_errors.push(format!(
                            "Cannot drop column '{col_name}': needed in foreign key constraint '{}'",
                            fk.name
                        ));
                        }
                    }
                    for (other_key, other) in &sim_all_tables {
                        let (other_db, _) = split_storage_table_key(other_key, &eff_default);
                        for fk in &other.foreign_keys {
                            if fk_targets_table_in_schemas(
                                &sim_all_tables,
                                other_db,
                                fk,
                                &sim_db,
                                &sim_schema.name,
                                &eff_default,
                            ) && fk
                                .ref_columns
                                .iter()
                                .any(|rc| rc.eq_ignore_ascii_case(&col_def.name))
                            {
                                precheck_errors.push(format!(
                                "Cannot drop column '{col_name}': referenced by foreign key '{}.{}'",
                                other.name, fk.name
                            ));
                            }
                        }
                    }
                    for chk in &sim_schema.check_constraints {
                        if crate::exec::check_constraint_references_column(
                            &chk.expr_sql,
                            &col_def.name,
                        ) {
                            precheck_errors.push(format!(
                                "Cannot drop column '{col_name}': used in check constraint '{}'",
                                chk.name
                            ));
                        }
                    }
                    for (gcol_idx, gcol) in sim_schema.columns.iter().enumerate() {
                        if gcol_idx != col_idx
                            && let Some(ref g) = gcol.generated
                            && crate::exec::check_constraint_references_column(
                                &g.expr_sql,
                                &col_def.name,
                            )
                        {
                            precheck_errors.push(format!(
                                "Column '{col_name}' has a generated column dependency '{}'",
                                gcol.name
                            ));
                        }
                    }
                    for idx in &sim_schema.indexes {
                        if idx.key_parts.iter().any(|p| {
                            matches!(
                                p,
                                IndexKeyPart::Expr { expr_sql, .. }
                                    if crate::exec::check_constraint_references_column(
                                        expr_sql,
                                        &col_def.name,
                                    )
                            )
                        }) {
                            precheck_errors.push(format!(
                                "Column '{col_name}' is used in functional index '{}'",
                                idx.name
                            ));
                        } else if idx.columns.contains(&col_idx) {
                            if idx.key_parts.len() == 1 {
                                warnings.push(format!(
                                    "Secondary index '{}' on ({col_name}) will be dropped",
                                    idx.name
                                ));
                            } else {
                                warnings.push(format!(
                                    "Composite index '{}' will be rebuilt without column '{col_name}'",
                                    idx.name
                                ));
                                if idx.unique {
                                    let mut rem_idx = idx.clone();
                                    rem_idx.key_parts.retain(|p| {
                                        !matches!(
                                            p,
                                            IndexKeyPart::Column { col_idx: c, .. } if *c == col_idx
                                        )
                                    });
                                    rem_idx.sync_columns_from_key_parts();
                                    let mut seen = HashSet::new();
                                    for row in &sim_rows {
                                        let (prefix, has_null) =
                                            crate::storage::encode_index_prefix_for_def(
                                                &sim_schema,
                                                &rem_idx,
                                                row,
                                            )
                                            .map_err(SqlError::from)?;
                                        if !has_null && !seen.insert(prefix) {
                                            precheck_errors.push(format!(
                                                "Dropping '{col_name}' causes duplicate keys in UNIQUE index '{}'",
                                                idx.name
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for row in &sim_rows {
                        let mut r2 = row.clone();
                        r2.remove(col_idx);
                        est_bytes = est_bytes.saturating_add(encode_row(&r2).len() as u64);
                    }
                    Some(col_idx)
                } else {
                    precheck_errors.push(format!("Unknown column '{col_name}' in '{sim_table}'"));
                    None
                };

                if precheck_errors.is_empty()
                    && let Some(col_idx) = dropped_idx
                {
                    sim_schema.columns.remove(col_idx);
                    if col_idx < sim_schema.column_defaults.len() {
                        sim_schema.column_defaults.remove(col_idx);
                    }
                    if let Some(pk) = sim_schema.pk_index
                        && pk > col_idx
                    {
                        sim_schema.pk_index = Some(pk - 1);
                    }
                    for p in &mut sim_schema.pk_columns {
                        if *p > col_idx {
                            *p -= 1;
                        }
                    }
                    let mut next_indexes = Vec::with_capacity(sim_schema.indexes.len());
                    for mut ix in std::mem::take(&mut sim_schema.indexes) {
                        ix.key_parts.retain(|p| {
                            !matches!(p, IndexKeyPart::Column { col_idx: c, .. } if *c == col_idx)
                        });
                        if !ix.key_parts.is_empty() {
                            for p in &mut ix.key_parts {
                                if let IndexKeyPart::Column { col_idx: c, .. } = p
                                    && *c > col_idx
                                {
                                    *c -= 1;
                                }
                            }
                            ix.sync_columns_from_key_parts();
                            next_indexes.push(ix);
                        }
                    }
                    sim_schema.indexes = next_indexes;
                    for fk in &mut sim_schema.foreign_keys {
                        for c in &mut fk.columns {
                            if *c > col_idx {
                                *c -= 1;
                            }
                        }
                    }
                    for row in &mut sim_rows {
                        row.remove(col_idx);
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }

                let requires_table_rewrite = row_count > 0;
                let lock_risk = if requires_table_rewrite {
                    LockRisk::ExclusiveTableRewrite
                } else {
                    LockRisk::MetadataOnly
                };
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::RenameTable(new_target) => {
                let new_name = new_target.table_name();
                let operation = format!("RENAME TO {new_name}");
                let raw_new_db = new_target.schema_name().unwrap_or(&sim_db);
                let canonical_new_db = catalog.resolve_database(raw_new_db);
                if let Some(ref new_db) = canonical_new_db {
                    let new_key = encode_storage_table_key(new_db, new_name, &eff_default);
                    let collides_table = new_key != sim_table_key
                        && sim_all_tables.iter().any(|(k, _)| {
                            let (k_db, k_tbl) = split_storage_table_key(k, &eff_default);
                            k != &sim_table_key
                                && k_db.eq_ignore_ascii_case(new_db)
                                && k_tbl.eq_ignore_ascii_case(new_name)
                        });
                    let collides_view = catalog.views_entries_cloned().iter().any(|(k, _)| {
                        let (vdb, vname) = split_storage_table_key(k, &eff_default);
                        vdb.eq_ignore_ascii_case(new_db) && vname.eq_ignore_ascii_case(new_name)
                    });
                    if collides_table || collides_view {
                        precheck_errors.push(format!("Table '{new_name}' already exists"));
                    }
                } else {
                    precheck_errors.push(format!("Unknown database '{raw_new_db}'"));
                }
                for (other_key, other) in &sim_all_tables {
                    let (other_db, _) = split_storage_table_key(other_key, &eff_default);
                    for fk in &other.foreign_keys {
                        if fk_targets_table_in_schemas(
                            &sim_all_tables,
                            other_db,
                            fk,
                            &sim_db,
                            &sim_schema.name,
                            &eff_default,
                        ) {
                            warnings.push(format!(
                                "Foreign key '{}.{}' will be updated to reference '{new_name}'",
                                other.name, fk.name
                            ));
                        }
                    }
                }
                if precheck_errors.is_empty()
                    && let Some(new_db) = canonical_new_db
                {
                    let pre_rename_tables = sim_all_tables.clone();
                    let old_db = sim_db.clone();
                    let old_name = sim_schema.name.clone();
                    let old_key = sim_table_key.clone();
                    sim_db = new_db;
                    sim_table = new_name.to_owned();
                    sim_schema.name = new_name.to_owned();
                    sim_table_key = encode_storage_table_key(&sim_db, &sim_table, &eff_default);
                    for fk in &mut sim_schema.foreign_keys {
                        if fk_targets_table_in_schemas(
                            &pre_rename_tables,
                            &old_db,
                            fk,
                            &old_db,
                            &old_name,
                            &eff_default,
                        ) {
                            fk.ref_table = sim_schema.name.clone();
                            fk.ref_db = None;
                        } else if fk.ref_db.is_none() && !old_db.eq_ignore_ascii_case(&sim_db) {
                            fk.ref_db = Some(old_db.clone());
                        }
                    }
                    for chk in &mut sim_schema.check_constraints {
                        chk.expr_sql = crate::exec::rewrite_check_constraint_table(
                            &chk.expr_sql,
                            &old_name,
                            new_name,
                        );
                    }
                    for col in &mut sim_schema.columns {
                        if let Some(ref mut g) = col.generated {
                            g.expr_sql = crate::exec::rewrite_check_constraint_table(
                                &g.expr_sql,
                                &old_name,
                                new_name,
                            );
                        }
                    }
                    for idx in &mut sim_schema.indexes {
                        for part in &mut idx.key_parts {
                            if let IndexKeyPart::Expr { expr_sql, .. } = part {
                                *expr_sql = crate::exec::rewrite_check_constraint_table(
                                    expr_sql, &old_name, new_name,
                                );
                            }
                        }
                    }
                    sync_sim_all_tables(&mut sim_all_tables, &old_key, &sim_table_key, &sim_schema);
                    for (other_key, other) in &mut sim_all_tables {
                        if other_key == &sim_table_key {
                            continue;
                        }
                        let (other_db, _) = split_storage_table_key(other_key, &eff_default);
                        let other_db = other_db.to_owned();
                        for fk in &mut other.foreign_keys {
                            if fk_targets_table_in_schemas(
                                &pre_rename_tables,
                                &other_db,
                                fk,
                                &old_db,
                                &old_name,
                                &eff_default,
                            ) {
                                fk.ref_table = sim_schema.name.clone();
                                fk.ref_db = if other_db.eq_ignore_ascii_case(&sim_db) {
                                    None
                                } else {
                                    Some(sim_db.clone())
                                };
                            }
                        }
                    }
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::AddIndex {
                name,
                key_parts,
                unique,
                kind,
                ..
            } => {
                let (built_parts, col_indices) = match crate::session::validate_index_key_parts(
                    &sim_schema,
                    name.as_ref(),
                    key_parts,
                    *kind,
                    false,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        precheck_errors.push(err.message);
                        (Vec::new(), Vec::new())
                    }
                };
                let idx_name = match name {
                    Some(ident) => {
                        if ident.name.eq_ignore_ascii_case("PRIMARY")
                            || sim_schema.find_index(ident.name.as_ref()).is_some()
                        {
                            precheck_errors.push(format!("Duplicate key name '{}'", ident.name));
                        }
                        ident.name.as_ref().to_owned()
                    }
                    None => col_indices
                        .first()
                        .map(|&c| {
                            allocate_auto_index_name(
                                &sim_schema.columns[c].name,
                                &sim_schema.indexes,
                            )
                        })
                        .unwrap_or_else(|| "functional_index".to_owned()),
                };
                let operation = if *unique {
                    format!("ADD UNIQUE INDEX {idx_name}")
                } else {
                    format!("ADD INDEX {idx_name}")
                };

                let new_idx = IndexDef {
                    name: idx_name.clone(),
                    columns: col_indices.clone(),
                    unique: *unique,
                    root_page_id: 0,
                    kind: *kind,
                    key_parts: built_parts,
                };

                let mut est_bytes = 0u64;
                if precheck_errors.is_empty() && !new_idx.is_fulltext() {
                    // Check redundant / duplicate index warning.
                    let pk_cols = sim_schema.pk_cols();
                    if new_idx.is_plain_col_index() && !pk_cols.is_empty() && col_indices == pk_cols
                    {
                        let pk_names = pk_cols
                            .iter()
                            .map(|&c| sim_schema.columns[c].name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        warnings.push(format!(
                            "Index '{idx_name}' duplicates the table PRIMARY KEY on '{pk_names}'"
                        ));
                    }
                    for existing_idx in &sim_schema.indexes {
                        if existing_idx.kind == new_idx.kind
                            && existing_idx.key_parts == new_idx.key_parts
                        {
                            warnings.push(format!(
                                "Index '{idx_name}' duplicates existing index '{}'",
                                existing_idx.name
                            ));
                        }
                    }

                    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
                    let mut seen_unique = HashSet::new();
                    let mut dup_found = false;
                    for row in &sim_rows {
                        let (sk, prefix, has_null) = build_secondary_index_key_for_def(
                            layout_mode,
                            &sim_schema,
                            &new_idx,
                            row,
                            dummy_rid,
                        )
                        .map_err(SqlError::from)?;
                        est_bytes = est_bytes.saturating_add(sk.len() as u64);
                        if *unique && !has_null && !seen_unique.insert(prefix) && !dup_found {
                            dup_found = true;
                            let disp = if !new_idx.is_plain_col_index() {
                                new_idx.render_key_parts_sql(&sim_schema)
                            } else {
                                col_indices
                                    .iter()
                                    .map(|&c| row[c].to_string())
                                    .collect::<Vec<_>>()
                                    .join("-")
                            };
                            precheck_errors.push(format!(
                                "Duplicate entry '{disp}' would violate UNIQUE index '{idx_name}'"
                            ));
                        }
                    }
                }
                if precheck_errors.is_empty() {
                    sim_schema.indexes.push(new_idx);
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }

                let lock_risk = if row_count > 0 {
                    LockRisk::ExclusiveTableRewrite
                } else {
                    LockRisk::MetadataOnly
                };
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DropIndex(idx_ident) => {
                let idx_name = idx_ident.name.as_ref();
                let operation = format!("DROP INDEX {idx_name}");
                let idx_pos = sim_schema.find_index(idx_name).map(|(p, _)| p);
                if idx_pos.is_none() {
                    precheck_errors.push(format!(
                        "Can't DROP '{idx_name}'; check that index exists on '{sim_table}'"
                    ));
                }
                if precheck_errors.is_empty()
                    && let Some(pos) = idx_pos
                {
                    sim_schema.indexes.remove(pos);
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::AddForeignKey(fk_ast) => {
                let fk_name = fk_ast
                    .name
                    .as_ref()
                    .map(|i| i.name.as_ref().to_owned())
                    .unwrap_or_else(|| {
                        allocate_auto_fk_name(&sim_schema.name, &sim_schema.foreign_keys)
                    });
                let operation = format!("ADD FOREIGN KEY {fk_name}");
                preview_check_fk(
                    catalog,
                    &sim_all_tables,
                    &sim_db,
                    &eff_default,
                    &sim_table_key,
                    &sim_rows,
                    &sim_schema,
                    None,
                    fk_ast,
                    &[],
                    &mut precheck_errors,
                )?;
                if precheck_errors.is_empty()
                    && let Some((parent_key, parent_schema)) = find_preview_parent_table(
                        &sim_all_tables,
                        &sim_db,
                        &fk_ast.ref_table,
                        &eff_default,
                    )
                {
                    let child_idxs: Option<Vec<usize>> = fk_ast
                        .columns
                        .iter()
                        .map(|c| sim_schema.find_column(c.name.as_ref()).map(|(i, _)| i))
                        .collect();
                    let parent_idxs: Option<Vec<usize>> = fk_ast
                        .ref_columns
                        .iter()
                        .map(|c| parent_schema.find_column(c.name.as_ref()).map(|(i, _)| i))
                        .collect();
                    if let (Some(c_idxs), Some(p_idxs)) = (child_idxs, parent_idxs) {
                        let parent_rows = if parent_key == sim_table_key {
                            sim_rows.clone()
                        } else {
                            scan_catalog_table_rows(catalog, parent_key)?
                        };
                        let mut parent_tuples: BTreeSet<Vec<Value>> = BTreeSet::new();
                        for r in parent_rows {
                            let t: Vec<Value> = p_idxs.iter().map(|&i| r[i].clone()).collect();
                            if !t.iter().any(|v| matches!(v, Value::Null)) {
                                parent_tuples.insert(t);
                            }
                        }
                        for row in &sim_rows {
                            let t: Vec<Value> = c_idxs.iter().map(|&i| row[i].clone()).collect();
                            if !t.iter().any(|v| matches!(v, Value::Null))
                                && !parent_tuples.contains(&t)
                            {
                                let val_disp = t
                                    .iter()
                                    .map(ToString::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let col_disp = c_idxs
                                    .iter()
                                    .map(|&i| sim_schema.columns[i].name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let pcol_disp = p_idxs
                                    .iter()
                                    .map(|&i| parent_schema.columns[i].name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                precheck_errors.push(format!(
                                "Existing child value '{val_disp}' in '{}({col_disp})' has no matching parent in '{}({pcol_disp})'",
                                sim_schema.name, parent_schema.name
                            ));
                                break;
                            }
                        }
                    }
                }
                if precheck_errors.is_empty()
                    && let Some(fk_def) = build_sim_fk_def(
                        &sim_all_tables,
                        &sim_db,
                        &eff_default,
                        &sim_schema,
                        fk_ast,
                    )
                {
                    sim_schema.foreign_keys.push(fk_def);
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DropForeignKey(fk_ident) => {
                let fk_name = fk_ident.name.as_ref();
                let operation = format!("DROP FOREIGN KEY {fk_name}");
                let fk_pos = sim_schema.find_foreign_key(fk_name).map(|(p, _)| p);
                if fk_pos.is_none() {
                    precheck_errors.push(format!(
                    "Can't DROP foreign key '{fk_name}'; check that constraint exists on '{sim_table}'"
                ));
                }
                if precheck_errors.is_empty()
                    && let Some(pos) = fk_pos
                {
                    sim_schema.foreign_keys.remove(pos);
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::ModifyColumn(col_ast) => {
                let col_name = col_ast.name.name.as_ref();
                let operation = format!("MODIFY COLUMN {col_name}");
                let est_bytes: u64 = sim_rows.iter().map(|r| encode_row(r).len() as u64).sum();
                match crate::session::plan_modify_or_change_column(
                    &sim_schema,
                    &col_ast.name,
                    col_ast,
                    &sim_db,
                    &eff_default,
                    &sim_all_tables,
                    sim_rows.clone(),
                    0,
                    eval_ctx,
                    None,
                ) {
                    Ok((new_schema, new_rows, _, _)) => {
                        if let Err(err) = crate::session::validate_alter_modify_fk_integrity(
                            &sim_schema,
                            &new_schema,
                            col_name,
                            col_name,
                            &new_rows,
                            &sim_db,
                            &eff_default,
                            &sim_all_tables,
                            &mut |tbl| {
                                if tbl == sim_table_key {
                                    Ok(sim_rows.clone())
                                } else {
                                    scan_catalog_table_rows(catalog, tbl)
                                }
                            },
                        ) {
                            precheck_errors.push(err.message);
                        } else {
                            sim_schema = new_schema;
                            sim_rows = new_rows;
                            sync_sim_all_tables(
                                &mut sim_all_tables,
                                &sim_table_key,
                                &sim_table_key,
                                &sim_schema,
                            );
                        }
                    }
                    Err(err) => precheck_errors.push(err.message),
                }
                let requires_table_rewrite = row_count > 0;
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk: if requires_table_rewrite {
                        LockRisk::ExclusiveTableRewrite
                    } else {
                        LockRisk::MetadataOnly
                    },
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::ChangeColumn { old_name, new_col } => {
                let operation = format!("CHANGE COLUMN {} {}", old_name.name, new_col.name.name);
                let est_bytes: u64 = sim_rows.iter().map(|r| encode_row(r).len() as u64).sum();
                match crate::session::plan_modify_or_change_column(
                    &sim_schema,
                    old_name,
                    new_col,
                    &sim_db,
                    &eff_default,
                    &sim_all_tables,
                    sim_rows.clone(),
                    0,
                    eval_ctx,
                    None,
                ) {
                    Ok((new_schema, new_rows, _, col_rename)) => {
                        if let Err(err) = crate::session::validate_alter_modify_fk_integrity(
                            &sim_schema,
                            &new_schema,
                            old_name.name.as_ref(),
                            new_col.name.name.as_ref(),
                            &new_rows,
                            &sim_db,
                            &eff_default,
                            &sim_all_tables,
                            &mut |tbl| {
                                if tbl == sim_table_key {
                                    Ok(sim_rows.clone())
                                } else {
                                    scan_catalog_table_rows(catalog, tbl)
                                }
                            },
                        ) {
                            precheck_errors.push(err.message);
                        } else {
                            sim_schema = new_schema;
                            sim_rows = new_rows;
                            sync_sim_all_tables(
                                &mut sim_all_tables,
                                &sim_table_key,
                                &sim_table_key,
                                &sim_schema,
                            );
                            if let Some((old_c, new_c)) = col_rename {
                                update_sim_fk_ref_column(
                                    &mut sim_all_tables,
                                    &mut sim_schema,
                                    &sim_db,
                                    &eff_default,
                                    &old_c,
                                    &new_c,
                                );
                            }
                        }
                    }
                    Err(err) => precheck_errors.push(err.message),
                }
                let requires_table_rewrite = row_count > 0;
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk: if requires_table_rewrite {
                        LockRisk::ExclusiveTableRewrite
                    } else {
                        LockRisk::MetadataOnly
                    },
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::RenameColumn { old_name, new_name } => {
                let operation = format!("RENAME COLUMN {} TO {}", old_name.name, new_name.name);
                let col_pos = sim_schema
                    .find_column(old_name.name.as_ref())
                    .map(|(p, _)| p);
                if col_pos.is_none() {
                    precheck_errors.push(format!(
                        "Unknown column '{}' in '{sim_table}'",
                        old_name.name
                    ));
                }
                if !old_name.name.eq_ignore_ascii_case(new_name.name.as_ref())
                    && sim_schema.find_column(new_name.name.as_ref()).is_some()
                {
                    precheck_errors.push(format!("Duplicate column name '{}'", new_name.name));
                }
                if precheck_errors.is_empty()
                    && let Some(pos) = col_pos
                {
                    let old_c = sim_schema.columns[pos].name.clone();
                    let new_c = new_name.name.as_ref().to_owned();
                    sim_schema.columns[pos].name = new_c.clone();
                    for chk in &mut sim_schema.check_constraints {
                        chk.expr_sql = crate::exec::rewrite_check_constraint_column(
                            &chk.expr_sql,
                            &sim_schema.name,
                            &old_c,
                            &new_c,
                        );
                    }
                    for col in &mut sim_schema.columns {
                        if let Some(ref mut g) = col.generated {
                            g.expr_sql = crate::exec::rewrite_check_constraint_column(
                                &g.expr_sql,
                                &sim_schema.name,
                                &old_c,
                                &new_c,
                            );
                        }
                    }
                    for idx in &mut sim_schema.indexes {
                        for part in &mut idx.key_parts {
                            if let IndexKeyPart::Expr { expr_sql, .. } = part {
                                *expr_sql = crate::exec::rewrite_check_constraint_column(
                                    expr_sql,
                                    &sim_schema.name,
                                    &old_c,
                                    &new_c,
                                );
                            }
                        }
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                    update_sim_fk_ref_column(
                        &mut sim_all_tables,
                        &mut sim_schema,
                        &sim_db,
                        &eff_default,
                        &old_c,
                        &new_c,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DropPrimaryKey(_) => {
                let operation = "DROP PRIMARY KEY".to_owned();
                if !sim_schema.has_pk() {
                    precheck_errors.push(format!(
                        "Can't DROP 'PRIMARY'; check that column/key exists on '{sim_table}'"
                    ));
                }
                let est_bytes: u64 = sim_rows.iter().map(|r| encode_row(r).len() as u64).sum();
                if precheck_errors.is_empty() {
                    sim_schema.pk_index = None;
                    sim_schema.pk_columns.clear();
                    for col in &mut sim_schema.columns {
                        col.primary_key = false;
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                let requires_table_rewrite = row_count > 0;
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: est_bytes,
                    lock_risk: if requires_table_rewrite {
                        LockRisk::ExclusiveTableRewrite
                    } else {
                        LockRisk::MetadataOnly
                    },
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::AddCheck(chk_ast) => {
                let name = chk_ast
                    .name
                    .as_ref()
                    .map(|i| i.name.as_ref().to_owned())
                    .unwrap_or_else(|| format!("{}_chk", sim_schema.name));
                let operation = format!("ADD CHECK {name}");
                let mut canonical_expr: Option<String> = None;
                match crate::exec::validate_check_constraint_expr(
                    &name,
                    chk_ast.expr_sql.as_ref(),
                    &sim_schema,
                    eval_ctx,
                    None,
                ) {
                    Ok(canonical) => canonical_expr = Some(canonical),
                    Err(err) => precheck_errors.push(err.message),
                }
                if precheck_errors.is_empty() {
                    sim_schema.check_constraints.push(CheckConstraintDef {
                        name,
                        expr_sql: canonical_expr
                            .unwrap_or_else(|| chk_ast.expr_sql.as_ref().to_owned()),
                    });
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DropCheck { name, .. } => {
                let operation = format!("DROP CHECK {}", name.name);
                let chk_pos = sim_schema
                    .find_check_constraint(name.name.as_ref())
                    .map(|(p, _)| p);
                let fk_pos = sim_schema
                    .find_foreign_key(name.name.as_ref())
                    .map(|(p, _)| p);
                if chk_pos.is_none() && fk_pos.is_none() {
                    precheck_errors.push(format!(
                        "Check constraint '{}' is not found in the table",
                        name.name
                    ));
                }
                if precheck_errors.is_empty() {
                    if let Some(pos) = chk_pos {
                        sim_schema.check_constraints.remove(pos);
                    } else if let Some(pos) = fk_pos {
                        sim_schema.foreign_keys.remove(pos);
                    }
                    sync_sim_all_tables(
                        &mut sim_all_tables,
                        &sim_table_key,
                        &sim_table_key,
                        &sim_schema,
                    );
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation,
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: precheck_errors.is_empty(),
                    precheck_errors,
                })
            }
            AlterTableAction::DisableKeys => {
                warnings.push(format!(
                    "Table storage engine for '{sim_table}' doesn't have this option (no-op)"
                ));
                Ok(MigrationPreview {
                    table: String::new(),
                    operation: "DISABLE KEYS".to_owned(),
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: true,
                    precheck_errors,
                })
            }
            AlterTableAction::EnableKeys => {
                warnings.push(format!(
                    "Table storage engine for '{sim_table}' doesn't have this option (no-op)"
                ));
                Ok(MigrationPreview {
                    table: String::new(),
                    operation: "ENABLE KEYS".to_owned(),
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: true,
                    precheck_errors,
                })
            }
            AlterTableAction::Option(_) | AlterTableAction::NumberRows(_) => Ok(MigrationPreview {
                table: String::new(),
                operation: "TABLE OPTION".to_owned(),
                requires_table_rewrite: false,
                affected_rows: 0,
                estimated_rewrite_bytes: 0,
                lock_risk: LockRisk::MetadataOnly,
                warnings,
                safe_to_execute: true,
                precheck_errors,
            }),
            AlterTableAction::SetDefaultCollation(coll, _) => {
                sim_schema.default_collation = *coll;
                Ok(MigrationPreview {
                    table: String::new(),
                    operation: format!("DEFAULT COLLATE {}", coll.name()),
                    requires_table_rewrite: false,
                    affected_rows: 0,
                    estimated_rewrite_bytes: 0,
                    lock_risk: LockRisk::MetadataOnly,
                    warnings,
                    safe_to_execute: true,
                    precheck_errors,
                })
            }
            AlterTableAction::ConvertToCharset { collation, .. } => {
                sim_schema.default_collation = *collation;
                for col in &mut sim_schema.columns {
                    if col.col_type.is_text_like() {
                        col.collation = *collation;
                    }
                }
                Ok(MigrationPreview {
                    table: String::new(),
                    operation: format!(
                        "CONVERT TO CHARACTER SET utf8mb4 COLLATE {}",
                        collation.name()
                    ),
                    requires_table_rewrite: true,
                    affected_rows: row_count,
                    estimated_rewrite_bytes: sim_rows
                        .iter()
                        .map(|r| crate::storage::format::encode_row(r).len() as u64)
                        .sum(),
                    lock_risk: LockRisk::ExclusiveTableRewrite,
                    warnings,
                    safe_to_execute: true,
                    precheck_errors,
                })
            }
        };
        let step = step?;
        operations.push(step.operation);
        agg_requires_rewrite |= step.requires_table_rewrite;
        agg_affected_rows = agg_affected_rows.saturating_add(step.affected_rows);
        agg_est_bytes = agg_est_bytes.saturating_add(step.estimated_rewrite_bytes);
        if step.lock_risk == LockRisk::ExclusiveTableRewrite {
            agg_lock_risk = LockRisk::ExclusiveTableRewrite;
        }
        agg_warnings.extend(step.warnings);
        agg_precheck_errors.extend(step.precheck_errors);
        agg_safe &= step.safe_to_execute;
    }

    Ok(MigrationPreview {
        table: table_name,
        operation: operations.join(", "),
        requires_table_rewrite: agg_requires_rewrite,
        affected_rows: agg_affected_rows,
        estimated_rewrite_bytes: agg_est_bytes,
        lock_risk: agg_lock_risk,
        warnings: agg_warnings,
        safe_to_execute: agg_safe,
        precheck_errors: agg_precheck_errors,
    })
}

fn sync_sim_all_tables(
    sim_all_tables: &mut [(String, TableSchema)],
    old_key: &str,
    new_key: &str,
    sim_schema: &TableSchema,
) {
    if let Some(entry) = sim_all_tables.iter_mut().find(|(k, _)| k == old_key) {
        entry.0 = new_key.to_owned();
        entry.1 = sim_schema.clone();
    }
}

fn update_sim_fk_ref_column(
    sim_all_tables: &mut [(String, TableSchema)],
    sim_schema: &mut TableSchema,
    target_db: &str,
    eff_default: &str,
    old_col: &str,
    new_col: &str,
) {
    let snapshot: Vec<(String, TableSchema)> = sim_all_tables.to_vec();
    for fk in &mut sim_schema.foreign_keys {
        if fk_targets_table_in_schemas(
            &snapshot,
            target_db,
            fk,
            target_db,
            &sim_schema.name,
            eff_default,
        ) {
            for rc in &mut fk.ref_columns {
                if rc.eq_ignore_ascii_case(old_col) {
                    *rc = new_col.to_owned();
                }
            }
        }
    }
    for (other_key, other) in sim_all_tables.iter_mut() {
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        let other_db = other_db.to_owned();
        for fk in &mut other.foreign_keys {
            if fk_targets_table_in_schemas(
                &snapshot,
                &other_db,
                fk,
                target_db,
                &sim_schema.name,
                eff_default,
            ) {
                for rc in &mut fk.ref_columns {
                    if rc.eq_ignore_ascii_case(old_col) {
                        *rc = new_col.to_owned();
                    }
                }
            }
        }
    }
}

fn build_sim_fk_def(
    all_tables: &[(String, TableSchema)],
    target_db: &str,
    eff_default: &str,
    sim_schema: &TableSchema,
    fk_ast: &ForeignKeyAst<'_>,
) -> Option<ForeignKeyDef> {
    let columns: Vec<usize> = fk_ast
        .columns
        .iter()
        .map(|c| sim_schema.find_column(c.name.as_ref()).map(|(i, _)| i))
        .collect::<Option<Vec<_>>>()?;
    let (parent_key, parent_schema) =
        find_preview_parent_table(all_tables, target_db, &fk_ast.ref_table, eff_default)?;
    let (parent_db, _) = split_storage_table_key(parent_key, eff_default);
    let ref_columns: Vec<String> = fk_ast
        .ref_columns
        .iter()
        .map(|rc| {
            parent_schema
                .find_column(rc.name.as_ref())
                .map(|(_, c)| c.name.clone())
        })
        .collect::<Option<Vec<_>>>()?;
    let fk_name = fk_ast
        .name
        .as_ref()
        .map(|i| i.name.as_ref().to_owned())
        .unwrap_or_else(|| allocate_auto_fk_name(&sim_schema.name, &sim_schema.foreign_keys));
    let ref_db = if parent_db.eq_ignore_ascii_case(target_db) {
        None
    } else {
        Some(parent_db.to_owned())
    };
    Some(ForeignKeyDef {
        name: fk_name,
        columns,
        ref_db,
        ref_table: parent_schema.name.clone(),
        ref_columns,
        on_delete: fk_ast.on_delete,
        on_update: fk_ast.on_update,
    })
}

fn find_preview_parent_table<'a>(
    all_tables: &'a [(String, TableSchema)],
    target_db: &str,
    ref_table: &QualifiedTable<'_>,
    eff_default: &str,
) -> Option<(&'a str, &'a TableSchema)> {
    let ref_db = ref_table.schema_name().unwrap_or(target_db);
    let ref_name = ref_table.table_name();
    all_tables
        .iter()
        .find(|(k, s)| {
            let (k_db, _) = split_storage_table_key(k, eff_default);
            k_db.eq_ignore_ascii_case(ref_db) && s.name == ref_name
        })
        .or_else(|| {
            all_tables.iter().find(|(k, s)| {
                let (k_db, _) = split_storage_table_key(k, eff_default);
                k_db.eq_ignore_ascii_case(ref_db) && s.name.eq_ignore_ascii_case(ref_name)
            })
        })
        .map(|(k, s)| (k.as_str(), s))
}

#[allow(clippy::too_many_arguments)]
fn preview_check_fk(
    catalog: &mut Catalog,
    all_tables: &[(String, TableSchema)],
    target_db: &str,
    eff_default: &str,
    sim_table_key: &str,
    sim_rows: &[Vec<Value>],
    schema: &TableSchema,
    new_col: Option<&ColumnDef>,
    fk_ast: &ForeignKeyAst<'_>,
    backfill_check: &[&Value],
    precheck_errors: &mut Vec<String>,
) -> Result<(), SqlError> {
    if let Some(ref ident) = fk_ast.name
        && schema.find_foreign_key(ident.name.as_ref()).is_some()
    {
        precheck_errors.push(format!("Duplicate foreign key name '{}'", ident.name));
    }
    if fk_ast.columns.is_empty() || fk_ast.columns.len() != fk_ast.ref_columns.len() {
        precheck_errors.push("Foreign key column count mismatch".to_owned());
        return Ok(());
    }

    let parent = find_preview_parent_table(all_tables, target_db, &fk_ast.ref_table, eff_default);
    let Some((parent_key, parent_schema)) = parent else {
        let missing_disp = match fk_ast.ref_table.schema_name() {
            Some(db) => format!("{db}.{}", fk_ast.ref_table.table_name()),
            None => fk_ast.ref_table.table_name().to_owned(),
        };
        precheck_errors.push(format!(
            "Referenced parent table '{missing_disp}' does not exist"
        ));
        return Ok(());
    };
    let mut pcol_indices = Vec::with_capacity(fk_ast.ref_columns.len());
    for (c_ident, rc_ident) in fk_ast.columns.iter().zip(fk_ast.ref_columns.iter()) {
        let child_col = if let Some(nc) = new_col
            && nc.name.eq_ignore_ascii_case(c_ident.name.as_ref())
        {
            Some(nc)
        } else {
            schema.find_column(c_ident.name.as_ref()).map(|(_, c)| c)
        };
        let Some(cc) = child_col else {
            precheck_errors.push(format!("Unknown foreign key column '{}'", c_ident.name));
            return Ok(());
        };
        if (fk_ast.on_delete == crate::catalog::OnDeleteAction::SetNull
            || fk_ast.on_update == crate::catalog::OnDeleteAction::SetNull)
            && cc.not_null
        {
            precheck_errors.push(format!(
                "Column '{}' cannot be NOT NULL: needed in SET NULL foreign key",
                cc.name
            ));
        }
        let Some((pcol_idx, pcol)) = parent_schema.find_column(rc_ident.name.as_ref()) else {
            precheck_errors.push(format!(
                "Referenced column '{}.{}' does not exist",
                parent_schema.name, rc_ident.name
            ));
            return Ok(());
        };
        if !fk_column_types_compatible(cc.col_type, pcol.col_type) {
            precheck_errors.push(format!(
                "Incompatible column types between '{}.{}' and '{}.{}'",
                schema.name, c_ident.name, parent_schema.name, pcol.name
            ));
            return Ok(());
        }
        pcol_indices.push(pcol_idx);
    }
    if !backfill_check.is_empty() && pcol_indices.len() == 1 {
        let pcol_idx = pcol_indices[0];
        let parent_rows = if parent_key == sim_table_key {
            sim_rows.to_vec()
        } else {
            scan_catalog_table_rows(catalog, parent_key)?
        };
        let col = &parent_schema.columns[pcol_idx];
        let keys = parent_rows
            .iter()
            .map(|row| {
                let mut key = Vec::new();
                crate::storage::format::encode_index_col(&mut key, col, &row[pcol_idx])?;
                Ok(key)
            })
            .collect::<Result<std::collections::HashSet<_>, StorageError>>()?;
        for &value in backfill_check {
            if matches!(value, Value::Null) {
                continue;
            }
            let mut key = Vec::new();
            if crate::storage::format::encode_index_col(&mut key, col, value).is_err()
                || !keys.contains(&key)
            {
                precheck_errors.push(format!(
                    "Backfill value '{value}' does not exist in parent '{}.{}'",
                    parent_schema.name, col.name
                ));
                break;
            }
        }
    }
    Ok(())
}

/// Strictly read-only `migrate-preview` entry point operating directly on a data directory.
pub fn preview_alter_data_dir(
    data_dir: impl AsRef<Path>,
    sql: &str,
) -> Result<MigrationPreview, SqlError> {
    let (mut catalog, _) = open_readonly_catalog(data_dir)?;
    preview_alter(&mut catalog, sql)
}

// ============================================================================
// Snapshot Backup, Restore & Verify (`backup-manifest.json`)
// ============================================================================

fn ensure_empty_or_creatable_dir(dir: &Path, label: &str) -> Result<(), SqlError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SqlError::storage(format!(
            "failed to inspect {label} '{}': {e}",
            dir.display()
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SqlError::storage(format!(
                    "{label} '{}' must not be a symlink",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SqlError::storage(format!(
                    "{label} '{}' exists and is not a directory",
                    dir.display()
                )));
            }
            let mut entries = fs::read_dir(dir).map_err(|e| {
                SqlError::storage(format!("failed to read {label} '{}': {e}", dir.display()))
            })?;
            if entries.next().is_some() {
                return Err(SqlError::storage(format!(
                    "{label} '{}' is not empty; refusing to overwrite existing files",
                    dir.display()
                )));
            }
            Ok(())
        }
    }
}

fn create_dir_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().mode(0o700).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

/// Copies `src` to `dst` with restrictive owner-only permissions (`0o600` on Unix) without ever
/// copying/widening source permissions onto `dst`. Returns `Ok(false)` if `src` does not exist.
fn copy_and_sync_file_private_if_exists(src: &Path, dst: &Path) -> Result<bool, SqlError> {
    let mut src_file = match File::open(src) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(SqlError::storage(format!(
                "failed to open '{}' for copy: {e}",
                src.display()
            )));
        }
    };
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dst_file = opts.open(dst).map_err(|e| {
        SqlError::storage(format!(
            "failed to create '{}' for copy: {e}",
            dst.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dst_file
            .set_permissions(fs::Permissions::from_mode(
                src_file
                    .metadata()
                    .map_err(StorageError::from)?
                    .permissions()
                    .mode()
                    & 0o600,
            ))
            .map_err(|e| {
                SqlError::storage(format!(
                    "failed to set permissions on '{}': {e}",
                    dst.display()
                ))
            })?;
    }
    std::io::copy(&mut src_file, &mut dst_file).map_err(|e| {
        SqlError::storage(format!(
            "failed to copy '{}' to '{}': {e}",
            src.display(),
            dst.display()
        ))
    })?;
    dst_file
        .sync_all()
        .map_err(|e| SqlError::storage(format!("failed to sync '{}': {e}", dst.display())))?;
    Ok(true)
}

fn sync_dir_if_unix(dir: &Path) -> Result<(), SqlError> {
    #[cfg(unix)]
    {
        let target = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let d = File::open(target).map_err(|e| {
            SqlError::storage(format!(
                "failed to open directory '{}' for sync: {e}",
                target.display()
            ))
        })?;
        d.sync_all().map_err(|e| {
            SqlError::storage(format!(
                "failed to sync directory '{}': {e}",
                target.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn copy_sync_and_sha256_file(src: &Path, dst: &Path) -> Result<String, SqlError> {
    let mut src_file = crate::runtime_config::open_regular_readonly_nofollow(src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SqlError::storage(format!(
                "backup file '{}' listed in manifest is missing",
                src.display()
            ))
        } else {
            SqlError::storage(format!(
                "failed to open '{}' for replica seed: {e}",
                src.display()
            ))
        }
    })?;
    let src_perms = src_file.metadata().ok().map(|m| m.permissions());
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dst_file = opts.open(dst).map_err(|e| {
        SqlError::storage(format!(
            "failed to create '{}' for copy: {e}",
            dst.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match src_file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(SqlError::storage(format!(
                    "failed to read '{}': {e}",
                    src.display()
                )));
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst_file.write_all(&buf[..n]).map_err(|e| {
            SqlError::storage(format!(
                "failed to copy '{}' to '{}': {e}",
                src.display(),
                dst.display()
            ))
        })?;
    }
    dst_file
        .sync_all()
        .map_err(|e| SqlError::storage(format!("failed to sync '{}': {e}", dst.display())))?;
    if let Some(perms) = src_perms {
        dst_file.set_permissions(perms).map_err(|e| {
            SqlError::storage(format!(
                "failed to preserve permissions on '{}': {e}",
                dst.display()
            ))
        })?;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn copy_and_sync_file(src: &Path, dst: &Path) -> Result<(), SqlError> {
    let mut src_file = File::open(src).map_err(|e| {
        SqlError::storage(format!("failed to open '{}' for copy: {e}", src.display()))
    })?;
    let src_perms = src_file.metadata().ok().map(|m| m.permissions());
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    // Restrict newly created files to owner-only (0600) before writing any bytes so
    // secret files like `rustsql.auth` are never momentarily world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dst_file = opts.open(dst).map_err(|e| {
        SqlError::storage(format!(
            "failed to create '{}' for copy: {e}",
            dst.display()
        ))
    })?;
    std::io::copy(&mut src_file, &mut dst_file).map_err(|e| {
        SqlError::storage(format!(
            "failed to copy '{}' to '{}': {e}",
            src.display(),
            dst.display()
        ))
    })?;
    dst_file
        .sync_all()
        .map_err(|e| SqlError::storage(format!("failed to sync '{}': {e}", dst.display())))?;
    // Preserve source permissions AFTER syncing so read-only files (e.g. mode 0400 rustsql.auth)
    // can be backed up and restored cleanly without blocking `sync_all()`.
    if let Some(perms) = src_perms {
        dst_file.set_permissions(perms).map_err(|e| {
            SqlError::storage(format!(
                "failed to preserve permissions on '{}': {e}",
                dst.display()
            ))
        })?;
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn serialize_manifest_json(m: &BackupManifest) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"format_version\": {},", m.format_version);
    out.push_str("  \"file_sha256\": {\n");
    for (i, (k, v)) in m.file_sha256.iter().enumerate() {
        let comma = if i + 1 < m.file_sha256.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    \"{}\": \"{}\"{comma}",
            json_escape(k),
            json_escape(v)
        );
    }
    out.push_str("  },\n");
    out.push_str("  \"table_digests\": {\n");
    for (i, (tname, td)) in m.table_digests.iter().enumerate() {
        let comma = if i + 1 < m.table_digests.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(out, "    \"{}\": {{", json_escape(tname));
        let _ = writeln!(
            out,
            "      \"schema_sha256\": \"{}\",",
            json_escape(&td.schema_sha256)
        );
        let _ = writeln!(
            out,
            "      \"rows_sha256\": \"{}\",",
            json_escape(&td.rows_sha256)
        );
        let _ = writeln!(out, "      \"row_count\": {}", td.row_count);
        let _ = writeln!(out, "    }}{comma}");
    }
    out.push_str("  },\n");
    let _ = writeln!(out, "  \"total_rows\": {},", m.total_rows);
    let has_pitr_fields = m.backup_lsn.is_some()
        || m.wal_generation.is_some()
        || m.backup_ts_us.is_some()
        || m.timeline_id.is_some();
    if has_pitr_fields {
        let _ = writeln!(out, "  \"verified\": {},", m.verified);
        let mut extras: Vec<String> = Vec::with_capacity(4);
        if let Some(lsn) = m.backup_lsn {
            extras.push(format!("  \"backup_lsn\": {lsn}"));
        }
        if let Some(wal_gen) = m.wal_generation {
            extras.push(format!("  \"wal_generation\": {wal_gen}"));
        }
        if let Some(ts) = m.backup_ts_us {
            extras.push(format!("  \"backup_ts_us\": {ts}"));
        }
        if let Some(ref tid) = m.timeline_id {
            extras.push(format!("  \"timeline_id\": \"{}\"", json_escape(tid)));
        }
        for (i, line) in extras.iter().enumerate() {
            let comma = if i + 1 < extras.len() { "," } else { "" };
            let _ = writeln!(out, "{line}{comma}");
        }
    } else {
        let _ = writeln!(out, "  \"verified\": {}", m.verified);
    }
    out.push_str("}\n");
    out
}

// Minimal strict zero-dependency JSON parser for `backup-manifest.json`.
#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    NegNum(i64),
    Str(String),
    Arr,
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn parse(src: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: src.as_bytes(),
            pos: 0,
        };
        let v = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON bytes at offset {}", p.pos));
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON input".to_owned())
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        let got = self.peek()?;
        if got != expected {
            return Err(format!(
                "expected '{}' at offset {}, got byte 0x{got:02x}",
                expected as char, self.pos
            ));
        }
        self.pos += 1;
        Ok(())
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Ok(JsonVal::Str(self.parse_str()?)),
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(format!("invalid JSON token at offset {}", self.pos))
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(format!("invalid JSON token at offset {}", self.pos))
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(format!("invalid JSON token at offset {}", self.pos))
                }
            }
            b'0'..=b'9' => self.parse_u64(),
            b'-' => self.parse_neg_i64(),
            other => Err(format!(
                "unexpected JSON byte 0x{other:02x} at {}",
                self.pos
            )),
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.expect(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            self.expect(b':')?;
            let v = self.parse_value()?;
            map.insert(k, v);
            self.skip_ws();
            if self.peek()? == b',' {
                self.pos += 1;
            } else {
                self.expect(b'}')?;
                break;
            }
        }
        Ok(JsonVal::Obj(map))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.expect(b'[')?;
        self.skip_ws();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(JsonVal::Arr);
        }
        loop {
            let _ = self.parse_value()?;
            self.skip_ws();
            if self.peek()? == b',' {
                self.pos += 1;
            } else {
                self.expect(b']')?;
                break;
            }
        }
        Ok(JsonVal::Arr)
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0C'),
                    b'u' => {
                        let hex_slice = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "truncated \\u escape".to_owned())?;
                        let hex = std::str::from_utf8(hex_slice)
                            .map_err(|e| format!("invalid UTF-8 in \\u escape: {e}"))?;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|e| format!("invalid \\u hex: {e}"))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| format!("invalid Unicode scalar U+{cp:04X}"))?;
                        self.pos += 4;
                        out.push(ch);
                    }
                    other => return Err(format!("unsupported JSON escape \\0x{other:02x}")),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                let s = std::str::from_utf8(&self.bytes[start..])
                    .map_err(|e| format!("invalid UTF-8 in JSON string: {e}"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF".to_owned())?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_u64(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid integer bytes: {e}"))?;
        let n = s
            .parse::<u64>()
            .map_err(|e| format!("invalid integer '{s}': {e}"))?;
        Ok(JsonVal::Num(n))
    }

    fn parse_neg_i64(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        self.pos += 1; // '-'
        let digit_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid negative integer at offset {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid negative integer bytes: {e}"))?;
        let n = s
            .parse::<i64>()
            .map_err(|e| format!("invalid negative integer '{s}': {e}"))?;
        Ok(JsonVal::NegNum(n))
    }
}

fn parse_manifest_json(src: &str) -> Result<BackupManifest, SqlError> {
    let val = StrictJsonParser::parse(src)
        .map_err(|e| SqlError::storage(format!("corrupt backup manifest JSON: {e}")))?;
    let JsonVal::Obj(root) = val else {
        return Err(SqlError::storage(
            "corrupt backup manifest: root must be a JSON object",
        ));
    };

    let format_version = match root.get("format_version") {
        Some(JsonVal::Num(n)) => u32::try_from(*n)
            .map_err(|_| SqlError::storage("corrupt backup manifest: format_version overflow"))?,
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: missing integer 'format_version'",
            ));
        }
    };
    if format_version != BACKUP_FORMAT_VERSION_V1
        && format_version != BACKUP_FORMAT_VERSION_V2
        && format_version != BACKUP_FORMAT_VERSION_V3
        && format_version != BACKUP_FORMAT_VERSION
    {
        return Err(SqlError::storage(format!(
            "unsupported backup manifest format_version {format_version} (supported: {BACKUP_FORMAT_VERSION_V1}..={BACKUP_FORMAT_VERSION})"
        )));
    }

    let mut file_sha256 = BTreeMap::new();
    match root.get("file_sha256") {
        Some(JsonVal::Obj(map)) => {
            for (k, v) in map {
                let JsonVal::Str(hex) = v else {
                    return Err(SqlError::storage(format!(
                        "corrupt backup manifest: file_sha256['{k}'] must be a string"
                    )));
                };
                file_sha256.insert(k.clone(), hex.clone());
            }
        }
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: missing object 'file_sha256'",
            ));
        }
    }

    let mut table_digests = BTreeMap::new();
    match root.get("table_digests") {
        Some(JsonVal::Obj(map)) => {
            for (tname, v) in map {
                let JsonVal::Obj(td) = v else {
                    return Err(SqlError::storage(format!(
                        "corrupt backup manifest: table_digests['{tname}'] must be an object"
                    )));
                };
                let schema_sha256 = match td.get("schema_sha256") {
                    Some(JsonVal::Str(s)) => s.clone(),
                    _ => {
                        return Err(SqlError::storage(format!(
                            "corrupt backup manifest: missing schema_sha256 for table '{tname}'"
                        )));
                    }
                };
                let rows_sha256 = match td.get("rows_sha256") {
                    Some(JsonVal::Str(s)) => s.clone(),
                    _ => {
                        return Err(SqlError::storage(format!(
                            "corrupt backup manifest: missing rows_sha256 for table '{tname}'"
                        )));
                    }
                };
                let row_count = match td.get("row_count") {
                    Some(JsonVal::Num(n)) => *n,
                    _ => {
                        return Err(SqlError::storage(format!(
                            "corrupt backup manifest: missing row_count for table '{tname}'"
                        )));
                    }
                };
                table_digests.insert(
                    tname.clone(),
                    TableDigest {
                        schema_sha256,
                        rows_sha256,
                        row_count,
                    },
                );
            }
        }
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: missing object 'table_digests'",
            ));
        }
    }

    let total_rows = match root.get("total_rows") {
        Some(JsonVal::Num(n)) => *n,
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: missing integer 'total_rows'",
            ));
        }
    };
    let verified = match root.get("verified") {
        Some(JsonVal::Bool(b)) => *b,
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: missing boolean 'verified'",
            ));
        }
    };

    let backup_lsn = match root.get("backup_lsn") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Num(n)) => Some(*n),
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: 'backup_lsn' must be an integer",
            ));
        }
    };
    let wal_generation = match root.get("wal_generation") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Num(n)) => Some(*n),
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: 'wal_generation' must be an integer",
            ));
        }
    };
    let backup_ts_us = match root.get("backup_ts_us") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Num(n)) => Some(i64::try_from(*n).map_err(|_| {
            SqlError::storage("corrupt backup manifest: 'backup_ts_us' exceeds i64::MAX")
        })?),
        Some(JsonVal::NegNum(n)) => Some(*n),
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: 'backup_ts_us' must be an integer",
            ));
        }
    };

    let timeline_id = match root.get("timeline_id") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => {
            let parsed = parse_timeline_id_hex(s).map_err(|e| {
                SqlError::storage(format!(
                    "corrupt backup manifest: invalid 'timeline_id': {e}"
                ))
            })?;
            Some(format_timeline_id_hex(parsed).ok_or_else(|| {
                SqlError::storage("corrupt backup manifest: 'timeline_id' must be non-zero")
            })?)
        }
        _ => {
            return Err(SqlError::storage(
                "corrupt backup manifest: 'timeline_id' must be a 32-char hex string",
            ));
        }
    };

    Ok(BackupManifest {
        format_version,
        file_sha256,
        table_digests,
        total_rows,
        verified,
        backup_lsn,
        wal_generation,
        backup_ts_us,
        timeline_id,
    })
}

fn validate_safe_backup_filename(name: &str) -> Result<(), SqlError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
        || name.contains("..")
        || name == "."
    {
        return Err(SqlError::storage(format!(
            "unsafe filename '{name}' in backup manifest"
        )));
    }
    Ok(())
}

/// Creates a quiescent, checksummed snapshot backup of `src_dir` into a fresh empty `backup_dir`,
/// writing `backup-manifest.json` with `verified: false` (never claiming verified without a restore check).
pub fn backup_data_dir(
    src_dir: impl AsRef<Path>,
    backup_dir: impl AsRef<Path>,
) -> Result<BackupManifest, SqlError> {
    backup_data_dir_with_wal_archive(src_dir, backup_dir, None)
}

/// Creates a quiescent, checksummed snapshot backup of `src_dir` into a fresh empty `backup_dir`,
/// writing `backup-manifest.json` with `verified: false` (never claiming verified without a restore check).
///
/// Without a WAL archive the source is only read: committed WAL is replayed into the copy. This
/// matters for replicas, whose position a checkpoint of the source would invalidate.
///
/// With one (`wal_archive_dir`, or a persisted binding), opens the source catalog with WAL
/// archiving enabled so the pre-backup checkpoint archives any pending uncheckpointed WAL
/// generation before recycling `rustsql.wal`, preventing archive gaps in an active PITR chain.
pub fn backup_data_dir_with_wal_archive(
    src_dir: impl AsRef<Path>,
    backup_dir: impl AsRef<Path>,
    wal_archive_dir: Option<&Path>,
) -> Result<BackupManifest, SqlError> {
    backup_data_dir_with_report(src_dir, backup_dir, wal_archive_dir).map(|(manifest, _)| manifest)
}

/// As [`backup_data_dir_with_wal_archive`], and names the foreign keys that the copied rows break.
pub fn backup_data_dir_with_report(
    src_dir: impl AsRef<Path>,
    backup_dir: impl AsRef<Path>,
    wal_archive_dir: Option<&Path>,
) -> Result<(BackupManifest, Vec<BrokenForeignKey>), SqlError> {
    let src = src_dir.as_ref();
    let dst = backup_dir.as_ref();

    let src_db = src.join(DB_FILE_NAME);
    if !src_db.exists() {
        return Err(SqlError::storage(format!(
            "source data directory '{}' does not contain '{DB_FILE_NAME}'",
            src.display()
        )));
    }
    ensure_empty_or_creatable_dir(dst, "backup directory")?;
    if paths_overlap(src, dst) {
        return Err(SqlError::storage(
            "backup directory must not overlap the source data directory",
        ));
    }
    if let Some(arch) = wal_archive_dir {
        if paths_overlap(src, arch) {
            return Err(SqlError::storage(
                "WAL archive directory must not overlap the source data directory",
            ));
        }
        if paths_overlap(dst, arch) {
            return Err(SqlError::storage(
                "WAL archive directory must not overlap the backup directory",
            ));
        }
    }

    // 1. With a WAL archive: open, checkpoint so rustsql.db is self-contained and the WAL is
    //    archived, verify and digest. Validate any effective archive binding (explicit OR
    //    persisted `rustsql.archive.json`) against `src` and `dst` under the exclusive source lock
    //    BEFORE WAL recovery/recycle or creating/writing anything inside `dst`.
    //    Without one: hold the shared lock (no writer) and leave the source untouched.
    let archived = wal_archive_dir.is_some() || load_persisted_wal_archive_config(src)?.is_some();
    let mut checkpointed = None;
    let mut _source_lock = None;
    if archived {
        if crate::storage::standby::is_standby_dir(src)? {
            return Err(SqlError::storage(
                "a replica cannot archive WAL: back it up without --wal-archive-dir",
            ));
        }
        let cfg = PersistentStoreConfig {
            wal_archive_dir: wal_archive_dir.map(Path::to_path_buf),
            ..PersistentStoreConfig::default()
        };
        let mut catalog = Catalog::open_with_config_checked(src, cfg, |effective_arch| {
            if let Some(arch) = effective_arch {
                if paths_overlap(src, arch) {
                    return Err(StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "WAL archive directory must not overlap the source data directory",
                    )));
                }
                if paths_overlap(dst, arch) {
                    return Err(StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "WAL archive directory must not overlap the backup directory",
                    )));
                }
            }
            Ok(())
        })?;
        catalog.flush()?;
        checkpointed = Some(verify_and_digest(&mut catalog)?);
        // A backup taken before anything was archived: say whose archive the empty one is.
        let archive = match wal_archive_dir {
            Some(dir) => Some(dir.to_path_buf()),
            None => load_persisted_wal_archive_config(src)?.map(|config| config.archive_dir),
        };
        if let Some(archive) = archive
            && list_archived_segments(&archive)?.is_empty()
        {
            let superblock = read_db_superblock(&src_db)?;
            let timeline = format_timeline_id_hex(superblock.timeline_id);
            if let Some(generation) = read_wal_file_generation(&src.join(WAL_FILE_NAME))? {
                mark_wal_archive(
                    &archive,
                    timeline.as_deref().unwrap_or_default(),
                    generation,
                )?;
            }
        }
    } else {
        check_restore_marker(src, false)?;
        _source_lock = acquire_shared_dir_lock(src)?;
        check_log_present(src)?;
    }

    // 2. Copy rustsql.db and rustsql.wal into fresh backup_dir and hash every copied file.
    fs::create_dir_all(dst).map_err(|e| {
        SqlError::storage(format!(
            "failed to create backup directory '{}': {e}",
            dst.display()
        ))
    })?;

    let dst_db = dst.join(DB_FILE_NAME);
    copy_and_sync_file(&src_db, &dst_db)?;
    let src_wal = src.join(WAL_FILE_NAME);
    let dst_wal = dst.join(WAL_FILE_NAME);
    if src_wal.exists() {
        copy_and_sync_file(&src_wal, &dst_wal)?;
    }

    let (verified, backup_lsn) = match checkpointed {
        Some(digests) => (digests, read_db_superblock(&dst_db)?.checkpoint_lsn),
        None => {
            // Replay the copied WAL into the copied database, then verify the copy.
            let recovery = {
                let mut pages = StagingFilePageStore::open(&dst_db)?;
                let mut wal = FileWalStore::open(dst)?;
                recover_with_expected_timeline(&mut pages, &mut wal, None)?
            };
            if recovery.needs_wal_init {
                write_fresh_wal_header(dst, recovery.wal_generation)?;
            }
            let lsn = recovery
                .last_lsn
                .max(read_db_superblock(&dst_db)?.checkpoint_lsn);
            let (mut copy, _) =
                open_readonly_catalog_internal(dst, DEFAULT_MAX_CACHED_PAGES, None)?;
            (verify_and_digest(&mut copy)?, lsn)
        }
    };

    let mut file_sha256 = BTreeMap::new();
    file_sha256.insert(DB_FILE_NAME.to_owned(), sha256_file_hex(&dst_db)?);
    let timeline_id = format_timeline_id_hex(read_db_superblock(&dst_db)?.timeline_id);
    let mut wal_generation = None;
    if dst_wal.exists() {
        file_sha256.insert(WAL_FILE_NAME.to_owned(), sha256_file_hex(&dst_wal)?);
        wal_generation = read_wal_file_generation(&dst_wal)?;
    }

    let auth_file = "rustsql.auth";
    let src_auth = src.join(auth_file);
    if src_auth.exists() {
        let dst_auth = dst.join(auth_file);
        copy_and_sync_file(&src_auth, &dst_auth)?;
        file_sha256.insert(auth_file.to_owned(), sha256_file_hex(&dst_auth)?);
    }

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        file_sha256,
        table_digests: verified.digests,
        total_rows: verified.total_rows,
        verified: false,
        backup_lsn: Some(backup_lsn),
        wal_generation,
        backup_ts_us: Some(current_utc_datetime_us_precise()),
        timeline_id,
    };

    let manifest_path = dst.join(BACKUP_MANIFEST_FILE);
    let json = serialize_manifest_json(&manifest);
    let mut manifest_file = File::create(&manifest_path).map_err(|e| {
        SqlError::storage(format!(
            "failed to write backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    manifest_file.write_all(json.as_bytes()).map_err(|e| {
        SqlError::storage(format!(
            "failed to write backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    manifest_file.sync_all().map_err(|e| {
        SqlError::storage(format!(
            "failed to sync backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    sync_dir_if_unix(dst)?;

    Ok((manifest, verified.broken_foreign_keys))
}

/// What [`verify_and_digest`] found in the data of a backup.
struct Verified {
    digests: BTreeMap<String, TableDigest>,
    total_rows: u64,
    broken_foreign_keys: Vec<BrokenForeignKey>,
}

/// Integrity and foreign-key check, then per-table digests and the total row count.
fn verify_and_digest(catalog: &mut Catalog) -> Result<Verified, SqlError> {
    catalog.verify_integrity().map_err(SqlError::from)?;
    let broken_foreign_keys = broken_foreign_keys(catalog, None)?;
    let digests = compute_table_digests(catalog)?;
    let total_rows = digests.values().map(|d| d.row_count).sum();
    Ok(Verified {
        digests,
        total_rows,
        broken_foreign_keys,
    })
}

/// Summary returned by [`hot_backup_shared_catalog`] and `BACKUP DATABASE TO '<dir>'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotBackupReport {
    pub manifest: BackupManifest,
    pub broken_foreign_keys: Vec<BrokenForeignKey>,
    pub output_dir: PathBuf,
    pub bytes_copied: u64,
    pub wal_segments_replayed: usize,
    pub replayed_txs: u64,
    pub replayed_pages: u64,
    pub duration_ms: u64,
}

impl fmt::Display for HotBackupReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "output_dir: {}", self.output_dir.display())?;
        if let Some(lsn) = self.manifest.backup_lsn {
            writeln!(f, "backup_lsn: {lsn}")?;
        }
        if let Some(wal_gen) = self.manifest.wal_generation {
            writeln!(f, "wal_generation: {wal_gen}")?;
        }
        if let Some(ref tid) = self.manifest.timeline_id {
            writeln!(f, "timeline_id: {tid}")?;
        }
        if let Some(ts) = self.manifest.backup_ts_us {
            writeln!(f, "backup_ts_us: {ts}")?;
        }
        writeln!(f, "total_rows: {}", self.manifest.total_rows)?;
        writeln!(f, "bytes_copied: {}", self.bytes_copied)?;
        writeln!(f, "wal_segments_replayed: {}", self.wal_segments_replayed)?;
        writeln!(f, "replayed_txs: {}", self.replayed_txs)?;
        writeln!(f, "replayed_pages: {}", self.replayed_pages)?;
        writeln!(f, "duration_ms: {}", self.duration_ms)?;
        write_broken_foreign_keys(f, &self.broken_foreign_keys)
    }
}

/// Private lockless `PageStore` for materializing `staging/rustsql.db` during Block R2 Phase 5
/// (never creates or touches `rustsql.lock` inside the staged backup directory).
struct StagingFilePageStore {
    file: File,
}

impl StagingFilePageStore {
    fn open(db_path: &Path) -> Result<Self, StorageError> {
        let file = OpenOptions::new().read(true).write(true).open(db_path)?;
        Ok(Self { file })
    }
}

impl PageStore for StagingFilePageStore {
    fn page_count(&self) -> Result<u32, StorageError> {
        let len = self.file.metadata()?.len();
        let page_size_u64 = PAGE_SIZE as u64;
        if len % page_size_u64 != 0 {
            let expected_min_bytes = ((len / page_size_u64) + 1) * page_size_u64;
            return Err(StorageError::TruncatedFile {
                actual_bytes: len,
                expected_min_bytes,
            });
        }
        u32::try_from(len / page_size_u64).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: "staging database page count overflow".to_owned(),
        })
    }

    fn raw_len(&self) -> Result<u64, StorageError> {
        Ok(self.file.metadata()?.len())
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let offset = u64::from(page_id) * PAGE_SIZE as u64;
        let len = self.file.metadata()?.len();
        if offset + PAGE_SIZE as u64 > len {
            return Err(StorageError::TruncatedFile {
                actual_bytes: len,
                expected_min_bytes: offset + PAGE_SIZE as u64,
            });
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let offset = u64::from(page_id) * PAGE_SIZE as u64;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.file.sync_all()?;
        Ok(())
    }

    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
        let target_len = u64::from(page_count) * PAGE_SIZE as u64;
        self.file.set_len(target_len)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct BackupCancel<'a> {
    flag: Option<&'a AtomicBool>,
    deadline: Option<Instant>,
}

impl BackupCancel<'_> {
    fn interrupted(self) -> bool {
        self.flag.is_some_and(|f| f.load(Ordering::Acquire))
            || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

fn check_backup_cancelled(cancel: BackupCancel<'_>) -> Result<(), SqlError> {
    if cancel.interrupted() {
        return Err(SqlError::query_interrupted());
    }
    Ok(())
}

pub(crate) fn path_has_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.as_os_str().to_string_lossy().contains('\0')
    }
}

pub(crate) fn validate_path_component_portable(
    name: &str,
    full_display: &Path,
) -> Result<(), SqlError> {
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' contains component '{name}' with trailing space or dot",
            full_display.display()
        )));
    }
    if name.contains(':') {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' contains disallowed ':' in component '{name}'",
            full_display.display()
        )));
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' uses reserved Windows device name '{name}'",
            full_display.display()
        )));
    }
    Ok(())
}

fn check_containment_and_no_symlinks(
    candidate: &Path,
    raw_base: Option<&Path>,
    resolved_base: &Path,
) -> Result<(), SqlError> {
    if let Some(base) = raw_base {
        match fs::symlink_metadata(base) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(SqlError::storage(
                    "configured --backup-dir must remain a non-symlink directory",
                ));
            }
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return Err(SqlError::storage(format!(
                    "cannot inspect --backup-dir: {err}"
                )));
            }
            _ => {}
        }
        if !paths_equal_platform(&resolve_canonical_or_ancestor(base), resolved_base) {
            return Err(SqlError::storage(
                "configured --backup-dir resolution changed",
            ));
        }
    }
    let rel_opt = raw_base
        .and_then(|b| candidate.strip_prefix(b).ok())
        .or_else(|| candidate.strip_prefix(resolved_base).ok());

    if let Some(rel) = rel_opt {
        let mut cur = resolved_base.to_path_buf();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(SqlError::storage(format!(
                        "backup output directory '{}' must not contain '..' when --backup-dir is configured",
                        candidate.display()
                    )));
                }
                Component::Normal(name) => {
                    cur.push(name);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(SqlError::storage(format!(
                                "backup output directory '{}' must not traverse or target symlink '{}'",
                                candidate.display(),
                                cur.display()
                            )));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                        Err(e) => {
                            return Err(SqlError::storage(format!(
                                "failed to inspect backup path '{}': {e}",
                                cur.display()
                            )));
                        }
                    }
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(SqlError::storage(format!(
                        "backup output directory '{}' escapes configured --backup-dir",
                        candidate.display()
                    )));
                }
            }
        }
    } else {
        match fs::symlink_metadata(candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SqlError::storage(format!(
                    "backup output directory '{}' must not be a symlink",
                    candidate.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SqlError::storage(format!(
                    "failed to inspect backup path '{}': {e}",
                    candidate.display()
                )));
            }
        }
        let mut cur_opt = Some(candidate);
        while let Some(cur) = cur_opt {
            if paths_equal_platform(&resolve_canonical_or_ancestor(cur), resolved_base) {
                break;
            }
            match fs::symlink_metadata(cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(SqlError::storage(format!(
                        "backup output directory '{}' must not traverse or target symlink '{}'",
                        candidate.display(),
                        cur.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(SqlError::storage(format!(
                        "failed to inspect backup path '{}': {e}",
                        cur.display()
                    )));
                }
            }
            cur_opt = cur.parent();
        }
    }

    let resolved_candidate = resolve_canonical_or_ancestor(candidate);
    if paths_equal_platform(&resolved_candidate, resolved_base) {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' must be a subdirectory strictly inside configured --backup-dir '{}'",
            candidate.display(),
            resolved_base.display()
        )));
    }
    if !path_starts_with_platform(&resolved_candidate, resolved_base) {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' escapes configured --backup-dir '{}'",
            candidate.display(),
            resolved_base.display()
        )));
    }
    Ok(())
}

/// Validates and canonicalizes `--backup-dir` once at server startup.
pub(crate) fn validate_backup_base_dir(
    dir: &Path,
    data_dir: Option<&Path>,
    wal_archive_dir: Option<&Path>,
) -> Result<PathBuf, SqlError> {
    let Some(dd) = data_dir else {
        return Err(SqlError::storage("--backup-dir requires --data-dir"));
    };
    if dir.as_os_str().is_empty() || dir.as_os_str().to_string_lossy().trim().is_empty() {
        return Err(SqlError::storage(
            "--backup-dir must not be empty or whitespace-only",
        ));
    }
    if path_has_nul(dir) {
        return Err(SqlError::storage("--backup-dir must not contain NUL bytes"));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SqlError::storage(format!(
                    "--backup-dir '{}' must not be a symlink",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SqlError::storage(format!(
                    "--backup-dir '{}' exists and is not a directory",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SqlError::storage(format!(
                "failed to inspect --backup-dir '{}': {e}",
                dir.display()
            )));
        }
    }
    if paths_overlap(dir, dd) {
        return Err(SqlError::storage(
            "--backup-dir must not overlap --data-dir",
        ));
    }
    if let Some(arch) = wal_archive_dir
        && paths_overlap(dir, arch)
    {
        return Err(SqlError::storage(
            "--backup-dir must not overlap --wal-archive-dir",
        ));
    }
    Ok(resolve_canonical_or_ancestor(dir))
}

#[derive(Clone)]
struct BackupContainment {
    raw_base: Option<PathBuf>,
    resolved_base: PathBuf,
}

fn resolve_and_validate_hot_backup_output(
    output_dir: &Path,
    backup_base_dir: Option<&Path>,
) -> Result<(PathBuf, Option<BackupContainment>), SqlError> {
    if output_dir.as_os_str().is_empty()
        || output_dir.as_os_str().to_string_lossy().trim().is_empty()
    {
        return Err(SqlError::storage(
            "backup output directory must not be empty or whitespace-only",
        ));
    }
    if path_has_nul(output_dir) {
        return Err(SqlError::storage(
            "backup output directory must not contain NUL bytes",
        ));
    }
    for comp in output_dir.components() {
        if let Component::Normal(name) = comp {
            let s = name.to_string_lossy();
            validate_path_component_portable(&s, output_dir)?;
        }
    }

    let Some(base) = backup_base_dir else {
        return Ok((output_dir.to_path_buf(), None));
    };

    let has_prefix = output_dir
        .components()
        .any(|c| matches!(c, Component::Prefix(_)));
    if output_dir.is_relative() && (output_dir.has_root() || has_prefix) {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' must not be rooted or drive-relative when --backup-dir is configured",
            output_dir.display()
        )));
    }
    if output_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SqlError::storage(format!(
            "backup output directory '{}' must not contain '..' when --backup-dir is configured",
            output_dir.display()
        )));
    }
    let candidate = if output_dir.is_relative() {
        base.join(output_dir)
    } else {
        output_dir.to_path_buf()
    };
    let resolved_base = std::path::absolute(base)
        .map_err(|err| SqlError::storage(format!("cannot resolve --backup-dir: {err}")))?;
    check_containment_and_no_symlinks(&candidate, Some(base), &resolved_base)?;
    Ok((
        candidate,
        Some(BackupContainment {
            raw_base: Some(base.to_path_buf()),
            resolved_base,
        }),
    ))
}

fn write_bytes_synced_private(path: &Path, bytes: &[u8]) -> Result<(), SqlError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        SqlError::storage(format!(
            "failed to create '{}' for hot backup: {e}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                SqlError::storage(format!(
                    "failed to set permissions on '{}': {e}",
                    path.display()
                ))
            })?;
    }
    f.write_all(bytes).map_err(|e| {
        SqlError::storage(format!(
            "failed to write '{}' for hot backup: {e}",
            path.display()
        ))
    })?;
    f.sync_all()
        .map_err(|e| SqlError::storage(format!("failed to sync '{}': {e}", path.display())))?;
    Ok(())
}

/// Takes a non-blocking, crash-consistent online hot backup of a live persistent `SharedCatalog`
/// using the Block R2 fuzzy-copy + live-WAL-spool + FPI barrier + offline redo-to-cutoff-LSN
/// protocol, emitting a standard Block R1 `BackupManifest` v3 directory compatible with
/// `verify_backup`, `restore_backup`, and `restore_backup_pitr`.
///
/// Lock discipline:
/// - Acquires only `L_backup` (`catalog.hot_backup_lock()`) for the duration to serialize
///   overlapping hot backups.
/// - NEVER holds `checkpoint_gate` (`L1.5`), avoiding DML stalls behind checkpoints.
/// - Performs the `rustsql.db` copy (Phase 2), offline WAL materialization (Phase 5), and
///   read-only verification + atomic publish (Phase 6) with ZERO live catalog/WAL locks held.
///
/// Auth snapshot contract:
/// - Live servers with persistent authentication (`data_dir/rustsql.auth`) MUST pass
///   `accounts: Some(persistent_store)` so `rustsql.auth` is encoded atomically from memory.
/// - Passing a non-persistent `AccountStore` while `data_dir/rustsql.auth` exists fails closed.
/// - Passing `accounts: None` copies `data_dir/rustsql.auth` directly from disk with `0o600`
///   permissions on Unix (never widening permissions).
pub fn hot_backup_shared_catalog(
    catalog: &SharedCatalog,
    accounts: Option<&AccountStore>,
    output_dir: impl AsRef<Path>,
    backup_base_dir: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<HotBackupReport, SqlError> {
    hot_backup_with_deadline(catalog, accounts, output_dir, backup_base_dir, cancel, None)
}

pub(crate) fn hot_backup_with_deadline(
    catalog: &SharedCatalog,
    accounts: Option<&AccountStore>,
    output_dir: impl AsRef<Path>,
    backup_base_dir: Option<&Path>,
    flag: Option<&AtomicBool>,
    deadline: Option<Instant>,
) -> Result<HotBackupReport, SqlError> {
    let cancel = BackupCancel { flag, deadline };
    let start = Instant::now();
    check_backup_cancelled(cancel)?;

    // ---- Phase 0: Validate inputs, paths, halt status, and acquire L_backup ----
    let (out, containment) =
        resolve_and_validate_hot_backup_output(output_dir.as_ref(), backup_base_dir)?;
    let data_dir = catalog.data_dir().ok_or_else(|| {
        SqlError::new(
            crate::error::ErrorCategory::Unsupported,
            1235,
            "HY000",
            "BACKUP DATABASE requires a persistent data directory",
            None,
        )
    })?;
    let wal = catalog.wal().ok_or_else(|| {
        SqlError::new(
            crate::error::ErrorCategory::Unsupported,
            1235,
            "HY000",
            "BACKUP DATABASE requires a persistent WAL coordinator",
            None,
        )
    })?;
    if catalog.is_halted() {
        return Err(SqlError::from(StorageError::WalHalted(
            wal.halted_reason()
                .unwrap_or_else(|| "storage engine halted".to_owned()),
        )));
    }
    if paths_overlap(data_dir, &out) {
        return Err(SqlError::storage(
            "hot backup output directory must not overlap the source data directory",
        ));
    }
    if let Some(arch) = catalog.wal_archive_dir()
        && paths_overlap(&arch, &out)
    {
        return Err(SqlError::storage(
            "hot backup output directory must not overlap the WAL archive directory",
        ));
    }
    ensure_empty_or_creatable_dir(&out, "hot backup directory")?;

    let _backup_guard = if flag.is_some() || deadline.is_some() {
        loop {
            check_backup_cancelled(cancel)?;
            match catalog.hot_backup_lock().try_lock() {
                Ok(g) => break g,
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            }
        }
    } else {
        catalog
            .hot_backup_lock()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    };
    ensure_empty_or_creatable_dir(&out, "hot backup directory")?;

    let staging = RestoreStaging::new_with_prefix_and_containment(&out, "backup", containment)?;
    let work = staging.path();
    let spool_dir = work.join(".wal-spool");
    create_dir_private(&spool_dir).map_err(|e| {
        SqlError::storage(format!(
            "failed to create hot backup WAL spool directory '{}': {e}",
            spool_dir.display()
        ))
    })?;

    // ---- Phase 1: Register live WAL capture tap (L4) BEFORE Page 0 snapshot (L2) ----
    let (tap_guard, start_wal_gen) = wal
        .register_backup_tap(spool_dir.clone())
        .map_err(SqlError::from)?;
    let (start_sb, start_page0_bytes, start_arch_dir) =
        catalog.backup_start_snapshot().map_err(SqlError::from)?;
    if let Some(ref arch) = start_arch_dir
        && paths_overlap(arch, &out)
    {
        return Err(SqlError::storage(
            "hot backup output directory must not overlap the WAL archive directory",
        ));
    }
    check_backup_cancelled(cancel)?;

    // ---- Phase 2: Fuzzy-copy rustsql.db with ZERO live locks held ----
    let src_db_path = data_dir.join(DB_FILE_NAME);
    let dst_db_path = work.join(DB_FILE_NAME);
    let bytes_copied = {
        let mut src_db = File::open(&src_db_path).map_err(|e| {
            SqlError::storage(format!(
                "failed to open '{}' for hot backup copy: {e}",
                src_db_path.display()
            ))
        })?;
        let src_len = src_db
            .metadata()
            .map_err(|e| {
                SqlError::storage(format!(
                    "failed to stat '{}' for hot backup copy: {e}",
                    src_db_path.display()
                ))
            })?
            .len();
        let aligned_len = src_len - (src_len % PAGE_SIZE as u64);
        if aligned_len < PAGE_SIZE as u64 {
            return Err(SqlError::from(StorageError::TruncatedFile {
                actual_bytes: src_len,
                expected_min_bytes: PAGE_SIZE as u64,
            }));
        }

        let mut dst_opts = OpenOptions::new();
        dst_opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.mode(0o600);
        }
        let mut dst_db = dst_opts.open(&dst_db_path).map_err(|e| {
            SqlError::storage(format!(
                "failed to create staged database '{}': {e}",
                dst_db_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst_db
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    SqlError::storage(format!(
                        "failed to set permissions on '{}': {e}",
                        dst_db_path.display()
                    ))
                })?;
        }

        dst_db.write_all(start_page0_bytes.as_ref()).map_err(|e| {
            SqlError::storage(format!(
                "failed to write Page 0 snapshot to '{}': {e}",
                dst_db_path.display()
            ))
        })?;
        let mut copied = PAGE_SIZE as u64;
        if aligned_len > PAGE_SIZE as u64 {
            src_db
                .seek(SeekFrom::Start(PAGE_SIZE as u64))
                .map_err(|e| {
                    SqlError::storage(format!(
                        "failed to seek '{}' past Page 0: {e}",
                        src_db_path.display()
                    ))
                })?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut remaining = aligned_len - PAGE_SIZE as u64;
            while remaining > 0 {
                check_backup_cancelled(cancel)?;
                let want = remaining.min(buf.len() as u64) as usize;
                let n = src_db.read(&mut buf[..want]).map_err(|e| {
                    SqlError::storage(format!(
                        "failed to read '{}' during hot backup copy: {e}",
                        src_db_path.display()
                    ))
                })?;
                if n == 0 {
                    // File shrank concurrently (e.g. tail truncation); Phase 5 either replays WAL
                    // to restore the exact target layout or fails closed with TruncatedFile if the
                    // copy is short/unaligned without WAL replay.
                    break;
                }
                dst_db.write_all(&buf[..n]).map_err(|e| {
                    SqlError::storage(format!(
                        "failed to write '{}' during hot backup copy: {e}",
                        dst_db_path.display()
                    ))
                })?;
                copied += n as u64;
                remaining -= n as u64;
            }
        }
        dst_db.sync_all().map_err(|e| {
            SqlError::storage(format!(
                "failed to sync staged database '{}': {e}",
                dst_db_path.display()
            ))
        })?;
        copied
    }; // Source and destination DB handles dropped before Phase 3!

    // ---- Phase 3: Race-free rustsql.auth snapshot + FPI barrier / end fence (L2 -> L3) ----
    check_backup_cancelled(cancel)?;
    let auth_file_name = "rustsql.auth";
    let dst_auth_path = work.join(auth_file_name);
    if let Some(path) = accounts.and_then(AccountStore::persistent_path)
        && !paths_equal_platform(
            &resolve_canonical_or_ancestor(&path),
            &resolve_canonical_or_ancestor(&data_dir.join(auth_file_name)),
        )
    {
        return Err(SqlError::storage(
            "AccountStore belongs to a different data directory",
        ));
    }
    let has_auth = match accounts {
        Some(acct) => match acct.snapshot_encoded_bytes().map_err(SqlError::from)? {
            Some(encoded) => {
                write_bytes_synced_private(&dst_auth_path, &encoded)?;
                true
            }
            None => {
                let src_auth = data_dir.join(auth_file_name);
                match fs::symlink_metadata(&src_auth) {
                    Ok(_) => {
                        return Err(SqlError::storage(format!(
                            "hot backup refused: non-persistent AccountStore passed while '{}' exists on disk",
                            src_auth.display()
                        )));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => {
                        return Err(SqlError::storage(format!(
                            "failed to stat '{}': {e}",
                            src_auth.display()
                        )));
                    }
                }
            }
        },
        None => {
            let src_auth = data_dir.join(auth_file_name);
            copy_and_sync_file_private_if_exists(&src_auth, &dst_auth_path)?
        }
    };
    check_backup_cancelled(cancel)?;
    let fence = catalog.backup_end_fence().map_err(SqlError::from)?;

    // ---- Phase 4: Wait for end_lsn sync + capture active WAL + unregister tap ----
    if let Err(err) =
        wal.wait_for_backup_fence(fence.end_lsn, fence.abort_epoch, || cancel.interrupted())
    {
        if cancel.interrupted()
            && matches!(&err, StorageError::Io(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted)
        {
            return Err(SqlError::query_interrupted());
        }
        return Err(SqlError::from(err));
    }
    let captured_wal = wal
        .capture_active_wal_and_unregister(tap_guard, &spool_dir)
        .map_err(SqlError::from)?;
    check_backup_cancelled(cancel)?;

    // ---- Phase 5: Offline redo materialization to fence.end_lsn (ZERO live locks) ----
    let first_gen = captured_wal
        .segments
        .first()
        .map_or(captured_wal.active_wal_gen, |seg| seg.0);
    if first_gen != start_wal_gen
        || captured_wal.active_wal_gen < fence.end_wal_gen
        || captured_wal
            .segments
            .last()
            .is_some_and(|seg| seg.0.saturating_add(1) < captured_wal.active_wal_gen)
    {
        return Err(SqlError::storage(
            "incomplete WAL generation coverage during hot backup",
        ));
    }
    for w in captured_wal.segments.windows(2) {
        if w[0].0.checked_add(1) != Some(w[1].0) {
            return Err(SqlError::from(StorageError::CorruptWal(format!(
                "non-contiguous spooled WAL generations {} and {} during hot backup",
                w[0].0, w[1].0
            ))));
        }
    }
    let mut non_empty_segs: Vec<(u64, PathBuf)> = Vec::new();
    for (wal_gen, seg_path) in &captured_wal.segments {
        let len = fs::metadata(seg_path)
            .map_err(|e| {
                SqlError::storage(format!(
                    "failed to stat spooled WAL segment '{}': {e}",
                    seg_path.display()
                ))
            })?
            .len();
        if len > WAL_HEADER_SIZE as u64 {
            non_empty_segs.push((*wal_gen, seg_path.clone()));
        }
    }

    let expected_tid = (start_sb.timeline_id != [0u8; 16]).then_some(start_sb.timeline_id);
    let mut wal_segments_replayed = 0usize;
    let mut replayed_txs = 0u64;
    let mut replayed_pages = 0u64;
    let final_backup_lsn;
    {
        check_backup_cancelled(cancel)?;
        let mut staging_ps = StagingFilePageStore::open(&dst_db_path).map_err(SqlError::from)?;
        if !non_empty_segs.is_empty() && fence.end_lsn > start_sb.checkpoint_lsn {
            let mut replayer = PitrReplayer::new(
                &mut staging_ps,
                PitrTarget::TargetLsn {
                    lsn: fence.end_lsn,
                    inclusive: true,
                },
                expected_tid,
            )
            .map_err(SqlError::from)?;
            let mut covered = start_sb.checkpoint_lsn;
            for (wal_gen, seg_path) in &non_empty_segs {
                check_backup_cancelled(cancel)?;
                let seg_bytes = fs::read(seg_path).map_err(|e| {
                    SqlError::storage(format!(
                        "failed to read spooled WAL segment '{}': {e}",
                        seg_path.display()
                    ))
                })?;
                let summary = inspect_wal_bytes(&seg_bytes)?;
                if summary.wal_generation != *wal_gen {
                    return Err(SqlError::storage("unexpected spooled WAL generation"));
                }
                covered = covered.max(summary.last_lsn);
                replayer
                    .apply_segment(&mut staging_ps, &seg_bytes)
                    .map_err(SqlError::from)?;
            }
            check_backup_cancelled(cancel)?;
            if covered < fence.end_lsn {
                return Err(SqlError::storage(
                    "spooled WAL does not reach hot backup fence",
                ));
            }
            // Preserve the source database's timeline_id verbatim (restore forks timelines).
            let report = replayer
                .finish(&mut staging_ps, None)
                .map_err(SqlError::from)?;
            final_backup_lsn = report.stopped_at_lsn.max(start_sb.checkpoint_lsn);
            wal_segments_replayed = report.segments_replayed;
            replayed_txs = report.replayed_txs;
            replayed_pages = report.replayed_pages;
        } else {
            if fence.end_lsn > start_sb.checkpoint_lsn.saturating_add(1) {
                return Err(SqlError::storage("missing WAL at hot backup fence"));
            }
            let raw_len = staging_ps.raw_len().map_err(SqlError::from)?;
            let expected_bytes = u64::from(start_sb.total_pages) * PAGE_SIZE as u64;
            if !raw_len.is_multiple_of(PAGE_SIZE as u64) || raw_len < expected_bytes {
                return Err(SqlError::from(StorageError::TruncatedFile {
                    actual_bytes: raw_len,
                    expected_min_bytes: expected_bytes,
                }));
            }
            if raw_len > expected_bytes {
                staging_ps
                    .truncate_pages(start_sb.total_pages)
                    .map_err(SqlError::from)?;
            }
            final_backup_lsn = start_sb.checkpoint_lsn;
        }
        check_backup_cancelled(cancel)?;
        staging_ps.sync_all().map_err(SqlError::from)?;
    }

    // ---- Phase 6: Clean spool, write fresh WAL header, read-only verify, manifest, publish ----
    remove_dir_all_clearing_readonly(&spool_dir);
    if spool_dir.exists() {
        return Err(SqlError::storage(format!(
            "failed to clean up hot backup WAL spool directory '{}'",
            spool_dir.display()
        )));
    }
    check_backup_cancelled(cancel)?;
    write_fresh_wal_header(work, fence.end_wal_gen)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst_db_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            SqlError::storage(format!(
                "failed to set permissions on '{}': {e}",
                dst_db_path.display()
            ))
        })?;
    }

    // Open strictly read-only in-memory overlay so verification never mutates rustsql.db,
    // never writes frames into rustsql.wal (preserving PITR chaining at end_wal_gen), and never
    // creates rustsql.lock inside the backup directory.
    let (table_digests, total_rows, broken_foreign_keys) = {
        check_backup_cancelled(cancel)?;
        let (mut ro_catalog, _rec) =
            open_readonly_catalog_internal(work, DEFAULT_MAX_CACHED_PAGES, None)?;
        ro_catalog.verify_integrity().map_err(SqlError::from)?;
        check_backup_cancelled(cancel)?;
        let sort_dir = work.join(".verify");
        create_dir_private(&sort_dir).map_err(StorageError::from)?;
        let broken = broken_foreign_keys(&mut ro_catalog, Some((&sort_dir, cancel)))?;
        check_backup_cancelled(cancel)?;
        let digests = backup_sort::digests(&mut ro_catalog, &sort_dir, cancel)?;
        fs::remove_dir(&sort_dir).map_err(StorageError::from)?;
        let rows = digests.values().map(|d| d.row_count).sum();
        (digests, rows, broken)
    };

    let mut file_sha256 = BTreeMap::new();
    file_sha256.insert(
        DB_FILE_NAME.to_owned(),
        sha256_file_hex_cancellable(&dst_db_path, cancel)?,
    );
    file_sha256.insert(
        WAL_FILE_NAME.to_owned(),
        sha256_file_hex_cancellable(&work.join(WAL_FILE_NAME), cancel)?,
    );
    if has_auth {
        file_sha256.insert(
            auth_file_name.to_owned(),
            sha256_file_hex_cancellable(&dst_auth_path, cancel)?,
        );
    }

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        file_sha256,
        table_digests,
        total_rows,
        verified: false,
        backup_lsn: Some(final_backup_lsn),
        wal_generation: Some(fence.end_wal_gen),
        backup_ts_us: Some(fence.backup_ts_us),
        timeline_id: format_timeline_id_hex(start_sb.timeline_id),
    };

    let manifest_json = serialize_manifest_json(&manifest);
    write_bytes_synced_private(&work.join(BACKUP_MANIFEST_FILE), manifest_json.as_bytes())?;
    sync_dir_if_unix(work)?;
    check_backup_cancelled(cancel)?;
    staging.publish()?;

    let duration_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    Ok(HotBackupReport {
        manifest,
        broken_foreign_keys,
        output_dir: out,
        bytes_copied,
        wal_segments_replayed,
        replayed_txs,
        replayed_pages,
        duration_ms,
    })
}

/// Atomically initializes `<dst>/rustsql.wal` to a fresh synced 32-byte header at
/// `wal_generation` (`0o600` on Unix, synced temp file + atomic rename + parent directory sync).
fn write_fresh_wal_header(dst: &Path, wal_generation: u64) -> Result<(), SqlError> {
    let fresh_hdr = WalHeader::new(wal_generation).encode();
    write_file_atomic_replace(dst, WAL_FILE_NAME, &fresh_hdr).map_err(SqlError::from)
}

/// Restores a snapshot backup from `backup_dir` into a fresh empty `target_dir`, failing closed on
/// non-empty targets, SHA-256 mismatch, page/B+tree/WAL corruption, or digest drift. Broken foreign keys
/// are reported.
///
/// After verifying integrity and durably checkpointing recovered pages, forks the restored database
/// onto a fresh distinct 128-bit `timeline_id` and resets `rustsql.wal` cleanly so future writes
/// and WAL archives from the restored copy can never collide with the source timeline.
pub fn restore_backup(
    backup_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<RestoreReport, SqlError> {
    let src = backup_dir.as_ref();
    let dst = target_dir.as_ref();

    ensure_empty_or_creatable_dir(dst, "restore target directory")?;
    if paths_overlap(src, dst) {
        return Err(SqlError::storage(
            "restore target directory must not overlap backup directory",
        ));
    }

    let manifest_path = src.join(BACKUP_MANIFEST_FILE);
    let mut manifest_file = crate::runtime_config::open_regular_readonly_nofollow(&manifest_path)
        .map_err(|e| {
        SqlError::storage(format!(
            "failed to open backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let mut manifest_raw = String::new();
    manifest_file
        .read_to_string(&mut manifest_raw)
        .map_err(|e| {
            SqlError::storage(format!(
                "failed to read backup manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
    let manifest = parse_manifest_json(&manifest_raw)?;

    if !manifest.file_sha256.contains_key(DB_FILE_NAME) {
        return Err(SqlError::storage(format!(
            "backup manifest is missing required '{DB_FILE_NAME}' entry"
        )));
    }

    // 1. Verify every backed-up file SHA-256 BEFORE touching target_dir!
    for (filename, expected_sha) in &manifest.file_sha256 {
        validate_safe_backup_filename(filename)?;
        let file_path = src.join(filename);
        if !file_path.exists() {
            return Err(SqlError::storage(format!(
                "backup file '{}' listed in manifest is missing",
                file_path.display()
            )));
        }
        let actual_sha = sha256_file_hex(&file_path)?;
        if actual_sha != *expected_sha {
            return Err(SqlError::storage(format!(
                "backup checksum mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
    }

    // 2. Restore, verify, fork timeline, and reset WAL inside an exclusively owned staging
    //    directory, publishing into `target_dir` only after every check succeeds.
    let staging = RestoreStaging::new(dst)?;
    let work = staging.path();

    for filename in manifest.file_sha256.keys() {
        copy_and_sync_file(&src.join(filename), &work.join(filename))?;
    }
    // A backup made without a log needs none: its digests, checked below, are of the database file.
    if !manifest.file_sha256.contains_key(WAL_FILE_NAME) {
        write_fresh_wal_header(work, manifest.wal_generation.unwrap_or(1))?;
    }
    sync_dir_if_unix(work)?;

    // 3. Open staged catalog (running full WAL recovery), verify page/B+tree/index integrity,
    //    verify FK referential integrity, assert 100% digest match, and durably checkpoint!
    let (actual_digests, actual_total_rows, broken_foreign_keys) = {
        let mut catalog = Catalog::open(work)?;
        catalog.verify_integrity().map_err(SqlError::from)?;
        let broken = broken_foreign_keys(&mut catalog, None)?;
        let actual_digests = check_table_digests(&mut catalog, &manifest, "restored database")?;
        let actual_total_rows: u64 = actual_digests.values().map(|d| d.row_count).sum();
        if actual_total_rows != manifest.total_rows {
            return Err(SqlError::storage(format!(
                "restored database row count {actual_total_rows} != manifest total_rows {}",
                manifest.total_rows
            )));
        }
        catalog.flush()?;
        (actual_digests, actual_total_rows, broken)
    }; // Catalog dropped & staging lock released cleanly!

    // 4. Fork staged Page 0 onto a fresh distinct 128-bit timeline ID and reset rustsql.wal
    //    so this writable restored copy can never mix WAL archives with the source timeline.
    let work_wal = work.join(WAL_FILE_NAME);
    let disk_wal_gen = if work_wal.exists() {
        read_wal_file_generation(&work_wal)?.unwrap_or(1)
    } else {
        1
    };
    let next_wal_gen = disk_wal_gen
        .max(manifest.wal_generation.unwrap_or(1))
        .checked_add(1)
        .ok_or_else(|| SqlError::storage("WAL generation overflow"))?
        .max(2);
    {
        let mut page_store = FilePageStore::open(work).map_err(SqlError::from)?;
        let mut page0 = Box::new([0u8; PAGE_SIZE]);
        page_store
            .read_page(0, &mut page0)
            .map_err(SqlError::from)?;
        let (mut sb, hdr) =
            Superblock::decode_without_size_check(&page0).map_err(SqlError::from)?;
        let prev_tid = (sb.timeline_id != [0u8; 16]).then_some(sb.timeline_id);
        sb.timeline_id = generate_distinct_timeline_id(prev_tid);
        let stamped = sb.encode_page_with_lsn(hdr.lsn);
        page_store.write_page(0, &stamped).map_err(SqlError::from)?;
        page_store.sync_all().map_err(SqlError::from)?;
        write_fresh_wal_header(work, next_wal_gen)?;
    }

    // 5. Publish the verified, timeline-forked database atomically into `target_dir`.
    staging.publish()?;

    Ok(RestoreReport {
        backup_dir: src.to_path_buf(),
        target_dir: dst.to_path_buf(),
        files_verified: manifest.file_sha256.len(),
        tables_verified: actual_digests.len(),
        total_rows: actual_total_rows,
        table_digests: actual_digests,
        integrity_ok: true,
        fk_integrity_ok: broken_foreign_keys.is_empty(),
        broken_foreign_keys,
        verified: true,
    })
}

/// Block R3: seeds a read-replica data directory from a verified backup WITHOUT forking
/// `timeline_id` or opening a writable `Catalog` (keeps `rustsql.db` and `rustsql.wal` bit-for-bit
/// untouched with the source `timeline_id` and `wal_generation`).
pub fn seed_replica_from_backup(
    backup_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<RestoreReport, SqlError> {
    let src = backup_dir.as_ref();
    let dst = target_dir.as_ref();

    ensure_empty_or_creatable_dir(dst, "replica target directory")?;
    if paths_overlap(src, dst) {
        return Err(SqlError::storage(
            "replica target directory must not overlap backup directory",
        ));
    }

    let manifest_path = src.join(BACKUP_MANIFEST_FILE);
    let mut manifest_file = crate::runtime_config::open_regular_readonly_nofollow(&manifest_path)
        .map_err(|e| {
        SqlError::storage(format!(
            "failed to open backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let mut manifest_raw = String::new();
    manifest_file
        .read_to_string(&mut manifest_raw)
        .map_err(|e| {
            SqlError::storage(format!(
                "failed to read backup manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
    let manifest = parse_manifest_json(&manifest_raw)?;

    if !manifest.file_sha256.contains_key(DB_FILE_NAME) {
        return Err(SqlError::storage(format!(
            "backup manifest is missing required '{DB_FILE_NAME}' entry"
        )));
    }
    if manifest
        .timeline_id
        .as_deref()
        .is_none_or(|t| t.is_empty() || parse_timeline_id_hex(t).is_err())
    {
        return Err(SqlError::storage(
            "replica seed requires a backup manifest with a valid non-zero timeline_id",
        ));
    }
    let backup_lsn = manifest.backup_lsn.unwrap_or(0);
    if backup_lsn == 0 {
        return Err(SqlError::storage(
            "replica seed requires a backup manifest with non-zero backup_lsn",
        ));
    }
    let wal_gen = manifest.wal_generation.unwrap_or(0);
    if wal_gen == 0 {
        return Err(SqlError::storage(
            "replica seed requires a backup manifest with non-zero wal_generation",
        ));
    }

    // Explicit allowlist excludes `rustsql.archive.json`, `rustsql.auto.cnf`, or any unexpected files.
    const ALLOWED_REPLICA_SEED_FILES: &[&str] = &[DB_FILE_NAME, WAL_FILE_NAME, "rustsql.auth"];

    // 1. Validate allowlist & copy + SHA-256 hash every backed-up file in a single pass via
    //    `open_regular_readonly_nofollow` (eliminates TOCTOU and symlink/reparse races).
    let staging = RestoreStaging::new(dst)?;
    let work = staging.path();
    for (filename, expected_sha) in &manifest.file_sha256 {
        validate_safe_backup_filename(filename)?;
        if !ALLOWED_REPLICA_SEED_FILES.contains(&filename.as_str()) {
            return Err(SqlError::storage(format!(
                "backup manifest entry '{filename}' is not allowed when seeding a replica"
            )));
        }
        let src_path = src.join(filename);
        let dst_path = work.join(filename);
        let actual_sha = copy_sync_and_sha256_file(&src_path, &dst_path)?;
        if actual_sha != *expected_sha {
            return Err(SqlError::storage(format!(
                "backup checksum mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
    }
    // A seed copies data only. Primary accounts and grants are never streamed;
    // carrying them forward would preserve stale authorization on the replica.
    let copied_auth = work.join("rustsql.auth");
    if manifest.file_sha256.contains_key("rustsql.auth") {
        fs::remove_file(&copied_auth).map_err(|err| SqlError::storage(err.to_string()))?;
    }
    if !manifest.file_sha256.contains_key(WAL_FILE_NAME) {
        write_fresh_wal_header(work, wal_gen)?;
    }
    sync_dir_if_unix(work)?;

    // 3. Verify integrity, foreign keys, and digests strictly read-only via
    //    `open_readonly_catalog_internal` so `rustsql.db`, `rustsql.wal`, `timeline_id`, and
    //    `wal_generation` remain bit-for-bit untouched.
    let (actual_digests, actual_total_rows, broken_foreign_keys) = {
        let (mut ro_catalog, recovery) =
            open_readonly_catalog_internal(work, DEFAULT_MAX_CACHED_PAGES, None)?;
        let checkpoint_lsn = read_db_superblock(&work.join(DB_FILE_NAME))?.checkpoint_lsn;
        let recovered_lsn = recovery.last_lsn.max(checkpoint_lsn);
        if recovered_lsn != backup_lsn {
            return Err(SqlError::storage(format!(
                "replica seed recovered LSN {recovered_lsn} differs from backup LSN {backup_lsn}"
            )));
        }
        ro_catalog.verify_integrity().map_err(SqlError::from)?;
        let broken = broken_foreign_keys(&mut ro_catalog, None)?;
        let actual_digests = check_table_digests(&mut ro_catalog, &manifest, "replica seed")?;
        let actual_total_rows: u64 = actual_digests.values().map(|d| d.row_count).sum();
        if actual_total_rows != manifest.total_rows {
            return Err(SqlError::storage(format!(
                "replica seed row count {actual_total_rows} != manifest total_rows {}",
                manifest.total_rows
            )));
        }
        (actual_digests, actual_total_rows, broken)
    };

    // 4. Verify staged WAL file still matches manifest wal_generation and DB timeline
    //    matches manifest timeline_id, then publish atomically.
    let db_sb = read_db_superblock(&work.join(DB_FILE_NAME))?;
    let expected_tid = manifest
        .timeline_id
        .as_deref()
        .ok_or_else(|| SqlError::storage("missing manifest timeline_id"))?;
    let db_tid = format_timeline_id_hex(db_sb.timeline_id).ok_or_else(|| {
        SqlError::storage("replica seed database has all-zero legacy timeline_id")
    })?;
    if db_tid != expected_tid {
        return Err(SqlError::storage(format!(
            "replica seed timeline mismatch: database has '{db_tid}', manifest has '{expected_tid}'"
        )));
    }
    let disk_gen = read_wal_file_generation(&work.join(WAL_FILE_NAME))?.unwrap_or(0);
    if disk_gen != wal_gen {
        return Err(SqlError::storage(format!(
            "replica seed WAL generation mismatch: rustsql.wal has {disk_gen}, manifest has {wal_gen}"
        )));
    }
    // A replica directory from the start: it must not open writable except through promotion.
    crate::storage::standby::write_standby_marker(
        work,
        &crate::storage::standby::StandbyMarker {
            timeline_id: db_sb.timeline_id,
            wal_generation: wal_gen,
            history: manifest
                .backup_ts_us
                .map_or(crate::storage::standby::HistoryPoint::Unknown, |ts_us| {
                    crate::storage::standby::HistoryPoint::Before { ts_us }
                }),
        },
    )?;

    staging.publish()?;

    Ok(RestoreReport {
        backup_dir: src.to_path_buf(),
        target_dir: dst.to_path_buf(),
        files_verified: manifest.file_sha256.len(),
        tables_verified: actual_digests.len(),
        total_rows: actual_total_rows,
        table_digests: actual_digests,
        integrity_ok: true,
        fk_integrity_ok: broken_foreign_keys.is_empty(),
        broken_foreign_keys,
        verified: true,
    })
}

/// Verifies `backup_dir` by restoring it into a fresh temporary directory, validating all file
/// SHA-256 checksums, page/B+tree/FK integrity, and table/row digests, then cleaning up temp files.
pub fn verify_backup(backup_dir: impl AsRef<Path>) -> Result<RestoreReport, SqlError> {
    let mut rand_bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut rand_bytes);
    let suffix = u64::from_le_bytes(rand_bytes);
    let seq = VERIFY_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir().join(format!(
        "rustsql_verify_{}_{}_{:016x}",
        std::process::id(),
        seq,
        suffix
    ));

    let res = restore_backup(backup_dir, &temp_dir);
    let _ = fs::remove_dir_all(&temp_dir);
    res
}

// ============================================================================
// Block R1: Point-in-Time Recovery (PITR) & WAL Archive Operations
// ============================================================================

fn read_db_superblock(db_path: &Path) -> Result<Superblock, SqlError> {
    let mut f = File::open(db_path).map_err(|e| {
        SqlError::storage(format!(
            "failed to open '{}' to read superblock: {e}",
            db_path.display()
        ))
    })?;
    let mut page0 = [0u8; PAGE_SIZE];
    f.read_exact(&mut page0).map_err(|e| {
        SqlError::storage(format!(
            "failed to read Page 0 of '{}': {e}",
            db_path.display()
        ))
    })?;
    let (sb, _) = Superblock::decode_without_size_check(&page0).map_err(SqlError::from)?;
    Ok(sb)
}

fn read_wal_file_generation(wal_path: &Path) -> Result<Option<u64>, SqlError> {
    let bytes = fs::read(wal_path).map_err(|e| {
        SqlError::storage(format!(
            "failed to read WAL file '{}': {e}",
            wal_path.display()
        ))
    })?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let hdr = WalHeader::decode_and_verify(&bytes).map_err(SqlError::from)?;
    Ok(Some(hdr.wal_generation))
}

/// Parses an ISO-8601 / RFC 3339 UTC timestamp string (`YYYY-MM-DD HH:MM:SS[.ffffff]` or
/// `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`) into UTC microseconds since Unix epoch for `--target-time`.
pub fn parse_pitr_timestamp_utc(raw: &str) -> Result<i64, SqlError> {
    parse_datetime_str(raw)
        .map_err(|e| SqlError::storage(format!("invalid PITR UTC timestamp '{raw}': {e}")))
}

/// Atomically snapshots `<data_dir>/rustsql.wal` into `<archive_dir>` as a non-colliding
/// recovery-tail file (`wal-{gen:020}.live.wal`), suitable for passing via `--live-wal` /
/// `PitrRestoreOptions::with_live_wal`.
///
/// Finalized archive segment names (`wal-{gen:020}.wal`) remain immutable and untouched by live
/// snapshots so future checkpoints and backups of the same WAL generation never collide.
pub fn archive_live_wal_snapshot(
    data_dir: impl AsRef<Path>,
    archive_dir: impl AsRef<Path>,
) -> Result<ArchivedSegmentMeta, SqlError> {
    let data = data_dir.as_ref();
    let arch = archive_dir.as_ref();
    if paths_overlap(data, arch) {
        return Err(SqlError::storage(
            "WAL archive directory must not overlap the source data directory",
        ));
    }
    let wal_path = data.join(WAL_FILE_NAME);
    let bytes = fs::read(&wal_path).map_err(|e| {
        SqlError::storage(format!(
            "failed to read live WAL '{}': {e}",
            wal_path.display()
        ))
    })?;
    archive_live_wal_snapshot_bytes(arch, &bytes).map_err(SqlError::from)
}

/// Disables persisted WAL archiving (`rustsql.archive.json`) for `data_dir`.
///
/// - Without `force`: acquires the exclusive directory lock via `Catalog::open(data_dir)` (which
///   automatically enforces the persisted archive configuration), cleanly checkpoints and archives
///   any pending WAL via `catalog.flush()`, and removes `rustsql.archive.json` while still holding
///   the exclusive lock.
/// - With `force`: acquires the exclusive directory lock via `FilePageStore::open(data_dir)`
///   (refusing to race a live server) and removes `rustsql.archive.json` without checkpointing
///   (break-glass when the archive destination is permanently unreachable).
///
/// Take a new base backup before starting a new PITR archive chain.
pub fn disable_wal_archiving(
    data_dir: impl AsRef<Path>,
    force: bool,
) -> Result<ArchiveDisableReport, SqlError> {
    let dir = data_dir.as_ref();
    let db_path = dir.join(DB_FILE_NAME);
    if !dir.is_dir() || !db_path.exists() {
        return Err(SqlError::storage(format!(
            "data directory '{}' does not contain an initialized '{DB_FILE_NAME}'",
            dir.display()
        )));
    }

    let persisted = match load_persisted_wal_archive_config(dir) {
        Ok(cfg) => cfg,
        Err(err) if force => {
            if !dir.join(WAL_ARCHIVE_CONFIG_FILE).exists() {
                return Err(SqlError::from(err));
            }
            let lock = FilePageStore::open(dir).map_err(SqlError::from)?;
            let removed = remove_persisted_wal_archive_config(dir).map_err(SqlError::from)?;
            drop(lock);
            return Ok(ArchiveDisableReport {
                data_dir: dir.to_path_buf(),
                previous_archive_dir: None,
                forced: true,
                disabled: removed,
            });
        }
        Err(err) => return Err(SqlError::from(err)),
    };

    let Some(cfg) = persisted else {
        return Ok(ArchiveDisableReport {
            data_dir: dir.to_path_buf(),
            previous_archive_dir: None,
            forced: force,
            disabled: false,
        });
    };

    let removed = if !force {
        let mut catalog = Catalog::open(dir)?;
        catalog.flush()?;
        let removed = remove_persisted_wal_archive_config(dir).map_err(SqlError::from)?;
        drop(catalog);
        removed
    } else {
        let lock = FilePageStore::open(dir).map_err(SqlError::from)?;
        let removed = remove_persisted_wal_archive_config(dir).map_err(SqlError::from)?;
        drop(lock);
        removed
    };

    Ok(ArchiveDisableReport {
        data_dir: dir.to_path_buf(),
        previous_archive_dir: Some(cfg.archive_dir),
        forced: force,
        disabled: removed,
    })
}

fn verify_segment_timeline_matches(
    base_timeline_hex: Option<&str>,
    seg_timeline_hex: Option<&str>,
    has_timeline_bearing_frames: bool,
    source_desc: &str,
) -> Result<(), SqlError> {
    match base_timeline_hex {
        Some(expected_hex) => {
            if seg_timeline_hex != Some(expected_hex)
                && (has_timeline_bearing_frames || seg_timeline_hex.is_some())
            {
                return Err(SqlError::storage(format!(
                    "WAL archive timeline mismatch: {source_desc} has timeline_id '{}' but the database has '{expected_hex}'",
                    seg_timeline_hex.unwrap_or("<legacy-unbound>")
                )));
            }
        }
        None => {
            if let Some(found_hex) = seg_timeline_hex {
                return Err(SqlError::storage(format!(
                    "WAL archive timeline mismatch: timeline-bound archive ({source_desc}, timeline_id='{found_hex}') cannot be replayed onto legacy unbound backup"
                )));
            }
        }
    }
    Ok(())
}

/// Verifies every archived WAL segment's SHA-256, frame CRCs, and generation/LSN continuity.
/// A directory without segments is verified only if a database is bound to it as its archive.
pub fn verify_wal_archive_dir(archive_dir: impl AsRef<Path>) -> Result<WalArchiveReport, SqlError> {
    let mut report = verify_wal_archive(archive_dir.as_ref()).map_err(SqlError::from)?;
    if report.segments.is_empty() && read_wal_archive_marker(&report.archive_dir).is_none() {
        report
            .continuity_errors
            .push("the directory holds no WAL segments and is no database's archive".to_owned());
        report.verified = false;
    }
    Ok(report)
}

/// [`verify_wal_archive_dir`], and that the archive belongs to the database in `database_dir`, a
/// data directory or a backup, and holds everything before the log that the database is writing.
pub fn verify_wal_archive_for(
    archive_dir: impl AsRef<Path>,
    database_dir: impl AsRef<Path>,
) -> Result<WalArchiveReport, SqlError> {
    let database_dir = database_dir.as_ref();
    let report = verify_wal_archive_dir(archive_dir)?;
    if !report.verified {
        return Ok(report);
    }
    let superblock = read_db_superblock(&database_dir.join(DB_FILE_NAME))?;
    let timeline = format_timeline_id_hex(superblock.timeline_id);
    for meta in &report.segments {
        verify_segment_timeline_matches(
            timeline.as_deref(),
            meta.timeline_id.as_deref(),
            meta.committed_txs > 0 || meta.ended_with_checkpoint,
            &format!("archived segment '{}'", meta.file_name),
        )?;
    }
    let mut bound_at = None;
    if report.segments.is_empty()
        && let Some((marker, generation)) = read_wal_archive_marker(&report.archive_dir)
    {
        if marker != timeline.as_deref().unwrap_or_default() {
            return Err(SqlError::storage(format!(
                "WAL archive timeline mismatch: the archive was bound to timeline_id '{marker}' but the database has '{}'",
                timeline.as_deref().unwrap_or("<legacy-unbound>")
            )));
        }
        bound_at = Some(generation);
    }
    let manifest_path = database_dir.join(BACKUP_MANIFEST_FILE);
    let from_manifest = if manifest_path.exists() {
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            SqlError::storage(format!(
                "failed to read backup manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
        parse_manifest_json(&raw)?.wal_generation
    } else {
        None
    };
    let generation = match from_manifest {
        Some(generation) => Some(generation),
        None => read_wal_file_generation(&database_dir.join(WAL_FILE_NAME))?,
    };
    check_archive_reaches(&report.segments, bound_at, generation)?;
    Ok(report)
}

/// Every log generation before `generation` must have reached the archive, from the one that was
/// current at `bound_at` on for an archive that has no segment.
fn check_archive_reaches(
    segments: &[ArchivedSegmentMeta],
    bound_at: Option<u64>,
    generation: Option<u64>,
) -> Result<(), SqlError> {
    let first_missing = segments
        .last()
        .map(|last| last.wal_generation.saturating_add(1))
        .or(bound_at);
    if let (Some(first_missing), Some(generation)) = (first_missing, generation)
        && first_missing < generation
    {
        return Err(SqlError::storage(format!(
            "WAL archive is short: the database is at generation {generation} and generations {first_missing} to {} are missing",
            generation - 1
        )));
    }
    Ok(())
}

/// Safely removes the oldest contiguous prefix of archived WAL segments strictly older than
/// `retain_from_lsn`, refusing to prune corrupt or gap-containing archives.
pub fn prune_wal_archive_dir(
    archive_dir: impl AsRef<Path>,
    retain_from_lsn: u64,
) -> Result<ArchivePruneReport, SqlError> {
    prune_wal_archive(archive_dir.as_ref(), retain_from_lsn).map_err(SqlError::from)
}

pub(crate) fn resolve_canonical_or_ancestor(path: &Path) -> PathBuf {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    if let Ok(canon) = fs::canonicalize(&abs) {
        return canon;
    }

    let mut comps: Vec<Component<'_>> = abs.components().collect();
    let mut trailing: Vec<Component<'_>> = Vec::new();
    let mut base = PathBuf::new();

    while let Some(last) = comps.pop() {
        trailing.push(last);
        if comps.is_empty() {
            break;
        }
        let candidate: PathBuf = comps.iter().collect();
        if let Ok(canon) = fs::canonicalize(&candidate) {
            base = canon;
            break;
        }
    }

    for comp in trailing.into_iter().rev() {
        match comp {
            Component::Prefix(p) => base.push(p.as_os_str()),
            Component::RootDir => base.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(base.components().next_back(), Some(Component::Normal(_))) {
                    base.pop();
                } else if base.as_os_str().is_empty()
                    || matches!(base.components().next_back(), Some(Component::ParentDir))
                {
                    base.push(comp.as_os_str());
                }
            }
            Component::Normal(s) => {
                base.push(s);
                if let Ok(canon) = fs::canonicalize(&base) {
                    base = canon;
                }
            }
        }
    }

    base
}

#[cfg(windows)]
pub(crate) fn normalize_path_for_compare(path: &Path) -> PathBuf {
    use std::path::Prefix;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => match p.kind() {
                Prefix::VerbatimDisk(d) | Prefix::Disk(d) => {
                    let drive = (d as char).to_ascii_lowercase();
                    out.push(format!("{drive}:"));
                }
                Prefix::VerbatimUNC(server, share) | Prefix::UNC(server, share) => {
                    out.push(format!(
                        r"\\{}\{}",
                        server.to_string_lossy().to_ascii_lowercase(),
                        share.to_string_lossy().to_ascii_lowercase()
                    ));
                }
                _ => out.push(p.as_os_str().to_string_lossy().to_ascii_lowercase()),
            },
            Component::Normal(s) => out.push(s.to_string_lossy().to_ascii_lowercase()),
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(not(windows))]
pub(crate) fn normalize_path_for_compare(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub(crate) fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    normalize_path_for_compare(a) == normalize_path_for_compare(b)
}

pub(crate) fn path_starts_with_platform(path: &Path, base: &Path) -> bool {
    normalize_path_for_compare(path).starts_with(normalize_path_for_compare(base))
}

pub(crate) fn paths_overlap(a: &Path, b: &Path) -> bool {
    let ca = normalize_path_for_compare(&resolve_canonical_or_ancestor(a));
    let cb = normalize_path_for_compare(&resolve_canonical_or_ancestor(b));
    ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
}

/// Exclusively owned staging directory for `restore_backup` and `restore_backup_pitr`.
///
/// - When `target_dir` does not yet exist, stages inside a private sibling directory and publishes
///   atomically via `fs::rename(staging_dir, target_dir)` only after verification & timeline fork.
/// - When `target_dir` already exists as an empty directory, acquires and holds an exclusive OS
///   lock on `target_dir/rustsql.lock` from before creating the private staging subdirectory until
///   after publishing the finished files (or rolling back only the private staging subdirectory),
///   guaranteeing no concurrent server can open half-restored files and restore cleanup can never
///   delete another process's files.
struct RestoreStaging {
    dst: PathBuf,
    dst_existed: bool,
    staging_dir: PathBuf,
    dst_lock: Option<File>,
    containment: Option<BackupContainment>,
    published: bool,
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_non_unix(path: &Path) -> std::io::Result<()> {
    let meta = fs::metadata(path)?;
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn finalize_restore_marker(
    marker_path: &Path,
    mut marker_file: File,
    sync_fn: impl FnOnce(&File) -> std::io::Result<()>,
) -> Result<(), SqlError> {
    let res = marker_file
        .seek(SeekFrom::Start(0))
        .and_then(|_| marker_file.write_all(RESTORE_MARKER_COMPLETE))
        .and_then(|()| marker_file.set_len(RESTORE_MARKER_COMPLETE.len() as u64))
        .and_then(|()| sync_fn(&marker_file));
    drop(marker_file);
    res.map_err(|e| {
        SqlError::storage(format!(
            "failed to durably mark restore completion in '{}': {e}",
            marker_path.display()
        ))
    })
}

impl RestoreStaging {
    fn new(dst: &Path) -> Result<Self, SqlError> {
        Self::new_with_prefix_and_containment(dst, "restore", None)
    }

    fn new_with_prefix_and_containment(
        dst: &Path,
        kind: &str,
        containment: Option<BackupContainment>,
    ) -> Result<Self, SqlError> {
        if let Some(ref c) = containment {
            check_containment_and_no_symlinks(dst, c.raw_base.as_deref(), &c.resolved_base)?;
        }

        let mut rand_bytes = [0u8; 8];
        let _ = getrandom::getrandom(&mut rand_bytes);
        let suffix = u64::from_le_bytes(rand_bytes);
        let seq = VERIFY_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_name = format!(
            ".rustsql-{kind}-stage-{}_{}_{:016x}",
            std::process::id(),
            seq,
            suffix
        );

        let dst_meta = match fs::symlink_metadata(dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SqlError::storage(format!(
                        "{kind} target directory '{}' must not be a symlink",
                        dst.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(SqlError::storage(format!(
                        "{kind} target directory '{}' exists and is not a directory",
                        dst.display()
                    )));
                }
                Some(meta)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(SqlError::storage(format!(
                    "failed to inspect {kind} target directory '{}': {e}",
                    dst.display()
                )));
            }
        };

        if dst_meta.is_some() {
            let lock_path = dst.join(LOCK_FILE_NAME);
            let mut lock_opts = OpenOptions::new();
            lock_opts
                .read(true)
                .write(true)
                .create(true)
                .truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                lock_opts.mode(0o600);
            }
            let mut lock_file = lock_opts.open(&lock_path).map_err(|e| {
                SqlError::storage(format!(
                    "failed to open restore lock '{}': {e}",
                    lock_path.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                lock_file
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        SqlError::storage(format!(
                            "failed to set permissions on '{}': {e}",
                            lock_path.display()
                        ))
                    })?;
            }
            match lock_file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(SqlError::from(StorageError::DirectoryLocked(
                        dst.to_path_buf(),
                    )));
                }
                Err(TryLockError::Error(err)) => {
                    return Err(SqlError::from(StorageError::Io(err)));
                }
            }
            // Verify under the exclusive lock that no other files exist in `dst`.
            let has_other_entries = fs::read_dir(dst)
                .map_err(|e| {
                    SqlError::storage(format!(
                        "failed to inspect restore target directory '{}': {e}",
                        dst.display()
                    ))
                })?
                .any(|entry| {
                    entry
                        .map(|e| e.file_name() != LOCK_FILE_NAME)
                        .unwrap_or(true)
                });
            if has_other_entries {
                let _ = lock_file.unlock();
                return Err(SqlError::storage(format!(
                    "restore target directory '{}' is not empty (refusing to overwrite existing files)",
                    dst.display()
                )));
            }
            if let Some(ref c) = containment {
                check_containment_and_no_symlinks(dst, c.raw_base.as_deref(), &c.resolved_base)
                    .inspect_err(|_| {
                        let _ = lock_file.unlock();
                    })?;
            }
            let _ = lock_file.set_len(0);
            let _ = lock_file.seek(SeekFrom::Start(0));
            let _ = writeln!(lock_file, "{}", std::process::id());
            let _ = lock_file.flush();

            let staging_dir = dst.join(&stage_name);
            create_dir_private(&staging_dir).map_err(|e| {
                let _ = lock_file.unlock();
                SqlError::storage(format!(
                    "failed to create restore staging directory '{}': {e}",
                    staging_dir.display()
                ))
            })?;
            Ok(Self {
                dst: dst.to_path_buf(),
                dst_existed: true,
                staging_dir,
                dst_lock: Some(lock_file),
                containment,
                published: false,
            })
        } else {
            let parent = dst
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            create_dir_all_durable(parent).map_err(SqlError::from)?;
            if let Some(ref c) = containment {
                check_containment_and_no_symlinks(dst, c.raw_base.as_deref(), &c.resolved_base)?;
            }
            let staging_dir = parent.join(&stage_name);
            create_dir_private(&staging_dir).map_err(|e| {
                SqlError::storage(format!(
                    "failed to create restore staging directory '{}': {e}",
                    staging_dir.display()
                ))
            })?;
            Ok(Self {
                dst: dst.to_path_buf(),
                dst_existed: false,
                staging_dir,
                dst_lock: None,
                containment,
                published: false,
            })
        }
    }

    fn path(&self) -> &Path {
        &self.staging_dir
    }

    fn publish(mut self) -> Result<(), SqlError> {
        if let Some(ref c) = self.containment {
            check_containment_and_no_symlinks(&self.dst, c.raw_base.as_deref(), &c.resolved_base)?;
        }
        if !self.dst_existed {
            match fs::symlink_metadata(&self.dst) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(SqlError::storage(format!(
                        "backup/restore target directory '{}' became a symlink before publish",
                        self.dst.display()
                    )));
                }
                Ok(_) => {
                    return Err(SqlError::storage(format!(
                        "backup/restore target directory '{}' appeared concurrently before publish",
                        self.dst.display()
                    )));
                }
                Err(e) => {
                    return Err(SqlError::storage(format!(
                        "failed to inspect target directory '{}' before publish: {e}",
                        self.dst.display()
                    )));
                }
            }
        } else {
            let meta = fs::symlink_metadata(&self.dst).map_err(|e| {
                SqlError::storage(format!(
                    "failed to inspect target directory '{}' before publish: {e}",
                    self.dst.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SqlError::storage(format!(
                    "backup/restore target directory '{}' was replaced before publish",
                    self.dst.display()
                )));
            }
        }

        let stage_lock = self.staging_dir.join(LOCK_FILE_NAME);
        match fs::remove_file(&stage_lock) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SqlError::storage(format!(
                    "failed to remove staging lock '{}': {e}",
                    stage_lock.display()
                )));
            }
        }

        if !self.dst_existed {
            fs::rename(&self.staging_dir, &self.dst).map_err(|e| {
                SqlError::storage(format!(
                    "failed to publish restored database from '{}' to '{}': {e}",
                    self.staging_dir.display(),
                    self.dst.display()
                ))
            })?;
            let parent = self
                .dst
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            sync_dir_best_effort(parent).map_err(SqlError::from)?;
            self.published = true;
            return Ok(());
        }

        // Pre-existing empty directory: write a durable `.rustsql-restore-in-progress` marker
        // BEFORE moving any file so an interrupted publish fails closed on every storage/server
        // open (never omitting `rustsql.auth` or exposing partial files). Move auxiliary files
        // (`rustsql.auth`, `rustsql.wal`) before `rustsql.db`, sync the target directory, and
        // clear the marker only after all files are durably in place.
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&self.staging_dir).map_err(|e| {
            SqlError::storage(format!(
                "failed to list restore staging directory '{}': {e}",
                self.staging_dir.display()
            ))
        })? {
            let entry = entry.map_err(|e| {
                SqlError::storage(format!(
                    "failed to read restore staging entry in '{}': {e}",
                    self.staging_dir.display()
                ))
            })?;
            entries.push(entry.path());
        }
        // Deterministic publish order: auxiliary files (e.g. `rustsql.auth`, `rustsql.wal`) first,
        // `rustsql.db` last.
        entries.sort_by(|a, b| {
            let a_is_db = a.file_name().is_some_and(|n| n == DB_FILE_NAME);
            let b_is_db = b.file_name().is_some_and(|n| n == DB_FILE_NAME);
            a_is_db
                .cmp(&b_is_db)
                .then_with(|| a.file_name().cmp(&b.file_name()))
        });

        let marker_path = self.dst.join(RESTORE_IN_PROGRESS_MARKER);
        let mut marker_opts = OpenOptions::new();
        marker_opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            marker_opts.mode(0o600);
        }
        let mut marker_file = marker_opts.open(&marker_path).map_err(|e| {
            SqlError::storage(format!(
                "failed to create restore marker '{}': {e}",
                marker_path.display()
            ))
        })?;
        if let Err(e) = marker_file
            .write_all(RESTORE_MARKER_IN_PROGRESS)
            .and_then(|()| marker_file.sync_all())
        {
            drop(marker_file);
            let _ = fs::remove_file(&marker_path);
            let _ = sync_dir_best_effort(&self.dst);
            return Err(SqlError::storage(format!(
                "failed to sync restore marker '{}': {e}",
                marker_path.display()
            )));
        }
        if let Err(e) = sync_dir_best_effort(&self.dst) {
            drop(marker_file);
            let _ = fs::remove_file(&marker_path);
            let _ = sync_dir_best_effort(&self.dst);
            return Err(SqlError::from(e));
        }

        let mut moved: Vec<(PathBuf, Option<File>, Option<fs::Permissions>)> =
            Vec::with_capacity(entries.len());
        let rollback_published =
            |dst: &Path,
             marker_path: &Path,
             marker_file: File,
             mut moved: Vec<(PathBuf, Option<File>, Option<fs::Permissions>)>| {
                // Close all open handles first so Windows allows unlinking rolled-back files.
                for (_, handle, _) in &mut moved {
                    let _ = handle.take();
                }
                let mut all_rolled_back = true;
                for (prev, _, _) in moved.iter().rev() {
                    #[cfg(not(unix))]
                    let _ = clear_readonly_non_unix(prev);
                    if fs::remove_file(prev).is_err() {
                        all_rolled_back = false;
                    }
                }
                drop(marker_file);
                if all_rolled_back {
                    let _ = sync_dir_best_effort(dst);
                    let _ = fs::remove_file(marker_path);
                    let _ = sync_dir_best_effort(dst);
                }
            };

        for src_path in entries {
            let Some(name) = src_path.file_name() else {
                continue;
            };
            let dst_path = self.dst.join(name);

            #[cfg(unix)]
            {
                if let Err(e) = fs::rename(&src_path, &dst_path) {
                    rollback_published(&self.dst, &marker_path, marker_file, moved);
                    return Err(SqlError::storage(format!(
                        "failed to publish '{}' into '{}': {e}",
                        src_path.display(),
                        dst_path.display()
                    )));
                }
                let handle = match File::open(&dst_path) {
                    Ok(f) => f,
                    Err(e) => {
                        moved.push((dst_path.clone(), None, None));
                        rollback_published(&self.dst, &marker_path, marker_file, moved);
                        return Err(SqlError::storage(format!(
                            "failed to open published file '{}' for sync: {e}",
                            dst_path.display()
                        )));
                    }
                };
                if let Err(e) = handle.sync_all() {
                    moved.push((dst_path.clone(), Some(handle), None));
                    rollback_published(&self.dst, &marker_path, marker_file, moved);
                    return Err(SqlError::storage(format!(
                        "failed to sync published file '{}': {e}",
                        dst_path.display()
                    )));
                }
                moved.push((dst_path, None, None));
            }

            #[cfg(not(unix))]
            {
                let orig_perms = match fs::metadata(&src_path) {
                    Ok(m) => m.permissions(),
                    Err(e) => {
                        rollback_published(&self.dst, &marker_path, marker_file, moved);
                        return Err(SqlError::storage(format!(
                            "failed to inspect staged file '{}': {e}",
                            src_path.display()
                        )));
                    }
                };
                let was_readonly = orig_perms.readonly();
                if was_readonly {
                    // Clear read-only attribute temporarily so Windows allows both
                    // `FlushFileBuffers` via a writable handle after rename and clean unlink on
                    // rollback.
                    if let Err(e) = clear_readonly_non_unix(&src_path) {
                        rollback_published(&self.dst, &marker_path, marker_file, moved);
                        return Err(SqlError::storage(format!(
                            "failed to make staged file '{}' writable for publish sync: {e}",
                            src_path.display()
                        )));
                    }
                }
                if let Err(e) = fs::rename(&src_path, &dst_path) {
                    rollback_published(&self.dst, &marker_path, marker_file, moved);
                    return Err(SqlError::storage(format!(
                        "failed to publish '{}' into '{}': {e}",
                        src_path.display(),
                        dst_path.display()
                    )));
                }
                let handle = match OpenOptions::new().read(true).write(true).open(&dst_path) {
                    Ok(f) => f,
                    Err(e) => {
                        moved.push((dst_path.clone(), None, None));
                        rollback_published(&self.dst, &marker_path, marker_file, moved);
                        return Err(SqlError::storage(format!(
                            "failed to open published file '{}' for sync: {e}",
                            dst_path.display()
                        )));
                    }
                };
                if let Err(e) = handle.sync_all() {
                    moved.push((dst_path.clone(), Some(handle), None));
                    rollback_published(&self.dst, &marker_path, marker_file, moved);
                    return Err(SqlError::storage(format!(
                        "failed to sync published file '{}': {e}",
                        dst_path.display()
                    )));
                }
                moved.push((dst_path, Some(handle), was_readonly.then_some(orig_perms)));
            }
        }

        // Restore any original read-only attributes through the still-open writable handles and
        // flush again before closing them, so `FlushFileBuffers` succeeds on Windows without
        // reopening a read-only file.
        for idx in 0..moved.len() {
            if let Some(perms) = moved[idx].2.take() {
                let res = moved[idx]
                    .1
                    .as_ref()
                    .expect("open writable handle")
                    .set_permissions(perms)
                    .and_then(|()| {
                        moved[idx]
                            .1
                            .as_ref()
                            .expect("open writable handle")
                            .sync_all()
                    });
                if let Err(e) = res {
                    let failed_path = moved[idx].0.clone();
                    rollback_published(&self.dst, &marker_path, marker_file, moved);
                    return Err(SqlError::storage(format!(
                        "failed to restore permissions and sync published file '{}': {e}",
                        failed_path.display()
                    )));
                }
            }
            let _ = moved[idx].1.take();
        }
        let _ = fs::remove_dir(&self.staging_dir);
        if let Err(e) = sync_dir_best_effort(&self.dst) {
            rollback_published(&self.dst, &marker_path, marker_file, moved);
            return Err(SqlError::from(e));
        }

        // All verified restored files are now moved, synced, and directory-synced. From this
        // point forward, NEVER delete published files: if marking completion fails, preserve the
        // full intact file set (openers will either see the complete DB or fail closed on a
        // non-complete marker) and return the error.
        self.published = true;
        let mark_res = finalize_restore_marker(&marker_path, marker_file, File::sync_all);
        if let Err(err) = mark_res {
            if let Some(lock_file) = self.dst_lock.take() {
                let _ = lock_file.unlock();
            }
            return Err(err);
        }
        let _ = fs::remove_file(&marker_path);
        let dir_sync_res = sync_dir_best_effort(&self.dst);
        if let Some(lock_file) = self.dst_lock.take() {
            let _ = lock_file.unlock();
        }
        dir_sync_res.map_err(SqlError::from)?;
        Ok(())
    }
}

fn remove_dir_all_clearing_readonly(dir: &Path) {
    #[cfg(not(unix))]
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                remove_dir_all_clearing_readonly(&p);
            } else {
                let _ = clear_readonly_non_unix(&p);
            }
        }
    }
    let _ = fs::remove_dir_all(dir);
}

impl Drop for RestoreStaging {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        // Only ever remove our own private staging directory — never foreign files in `dst`.
        remove_dir_all_clearing_readonly(&self.staging_dir);
        if let Some(lock_file) = self.dst_lock.take() {
            #[cfg(unix)]
            {
                let only_lock_remains = fs::read_dir(&self.dst).ok().is_some_and(|mut it| {
                    it.all(|e| e.ok().is_some_and(|e| e.file_name() == LOCK_FILE_NAME))
                });
                if only_lock_remains {
                    let _ = fs::remove_file(self.dst.join(LOCK_FILE_NAME));
                }
                let _ = lock_file.unlock();
                drop(lock_file);
            }
            #[cfg(not(unix))]
            {
                // On Windows a locked handle must be unlocked and closed before unlinking.
                let _ = lock_file.unlock();
                drop(lock_file);
                let only_lock_remains = fs::read_dir(&self.dst).ok().is_some_and(|mut it| {
                    it.all(|e| e.ok().is_some_and(|e| e.file_name() == LOCK_FILE_NAME))
                });
                if only_lock_remains {
                    let _ = fs::remove_file(self.dst.join(LOCK_FILE_NAME));
                }
            }
        }
    }
}

/// Restores a verified base backup from `backup_dir` into a fresh empty `target_dir` and replays
/// contiguous archived WAL segments from `archive_dir` (plus an optional `live_wal_path` tail)
/// up to `opts.target` (LSN, UTC timestamp, tx ID, or Latest).
///
/// Fail-closed invariants:
/// - Verifies base backup manifest & SHA-256 checksums before modifying `target_dir`.
/// - Verifies WAL archive SHA-256 checksums, frame CRCs, and strict generation/LSN continuity.
/// - Refuses targets earlier than the base backup snapshot.
/// - Cleans up `target_dir` on any failure so half-recovered directories are never left behind.
/// - Resets `target_dir/rustsql.wal` to a fresh synced header at `next_wal_generation`.
/// - Runs full `Catalog::verify_integrity()` and `verify_foreign_keys()` on the recovered DB.
pub fn restore_backup_pitr(
    backup_dir: impl AsRef<Path>,
    archive_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
    opts: &PitrRestoreOptions,
) -> Result<PitrRestoreReport, SqlError> {
    let src = backup_dir.as_ref();
    let arch = archive_dir.as_ref();
    let dst = target_dir.as_ref();

    ensure_empty_or_creatable_dir(dst, "PITR restore target directory")?;
    if paths_overlap(src, dst) {
        return Err(SqlError::storage(
            "PITR restore target directory must not overlap backup directory",
        ));
    }
    if paths_overlap(arch, dst) {
        return Err(SqlError::storage(
            "PITR restore target directory must not overlap WAL archive directory",
        ));
    }
    if let Some(ref live_wal) = opts.live_wal_path
        && let Some(live_parent) = live_wal.parent()
        && paths_overlap(live_parent, dst)
    {
        return Err(SqlError::storage(
            "PITR restore target directory must not overlap live WAL directory",
        ));
    }

    // 1. Read & verify base backup manifest and every backed-up file's SHA-256 BEFORE touching dst.
    let manifest_path = src.join(BACKUP_MANIFEST_FILE);
    let mut manifest_file = crate::runtime_config::open_regular_readonly_nofollow(&manifest_path)
        .map_err(|e| {
        SqlError::storage(format!(
            "failed to open backup manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let mut manifest_raw = String::new();
    manifest_file
        .read_to_string(&mut manifest_raw)
        .map_err(|e| {
            SqlError::storage(format!(
                "failed to read backup manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
    let manifest = parse_manifest_json(&manifest_raw)?;

    if !manifest.file_sha256.contains_key(DB_FILE_NAME) {
        return Err(SqlError::storage(format!(
            "backup manifest is missing required '{DB_FILE_NAME}' entry"
        )));
    }
    for (filename, expected_sha) in &manifest.file_sha256 {
        validate_safe_backup_filename(filename)?;
        let file_path = src.join(filename);
        if !file_path.exists() {
            return Err(SqlError::storage(format!(
                "backup file '{}' listed in manifest is missing",
                file_path.display()
            )));
        }
        let actual_sha = sha256_file_hex(&file_path)?;
        if actual_sha != *expected_sha {
            return Err(SqlError::storage(format!(
                "backup checksum mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
    }

    // 2. Read base backup Page 0 Superblock and determine LSN, WAL generation, and timeline anchors.
    let base_sb = read_db_superblock(&src.join(DB_FILE_NAME))?;
    let base_checkpoint_lsn = match manifest.backup_lsn {
        Some(lsn) => lsn,
        None => base_sb.checkpoint_lsn,
    };
    let base_timeline_id: Option<[u8; 16]> = if base_sb.timeline_id == [0u8; 16] {
        None
    } else {
        Some(base_sb.timeline_id)
    };
    let base_timeline_hex: Option<String> = format_timeline_id_hex(base_sb.timeline_id);
    if let Some(ref manifest_tid_hex) = manifest.timeline_id {
        let parsed_manifest_tid =
            parse_timeline_id_hex(manifest_tid_hex).map_err(SqlError::from)?;
        if base_timeline_id != Some(parsed_manifest_tid) {
            return Err(SqlError::storage(format!(
                "backup timeline mismatch: {BACKUP_MANIFEST_FILE} declares timeline_id '{manifest_tid_hex}' but '{DB_FILE_NAME}' Page 0 has '{}'",
                base_timeline_hex.as_deref().unwrap_or("<legacy-unbound>")
            )));
        }
    }
    let base_wal_gen = match manifest.wal_generation {
        Some(g) => Some(g),
        None => {
            let bw = src.join(WAL_FILE_NAME);
            if bw.exists() {
                read_wal_file_generation(&bw)?
            } else {
                None
            }
        }
    };

    // 3. Verify the WAL archive integrity & continuity BEFORE writing anything into target_dir.
    let archive_report = verify_wal_archive(arch).map_err(SqlError::from)?;
    if !archive_report.verified {
        return Err(SqlError::storage(format!(
            "WAL archive '{}' failed continuity verification (missing generations: {:?}, errors: {:?})",
            arch.display(),
            archive_report.missing_generations,
            archive_report.continuity_errors
        )));
    }

    // 4. Timestamp-based PITR requires a timestamped base backup and must not precede backup_ts_us.
    if let PitrTarget::TargetTimeUs { ts_us, inclusive } = opts.target {
        let Some(backup_ts_us) = manifest.backup_ts_us else {
            return Err(SqlError::storage(
                "cannot perform timestamp-based PITR from a legacy backup without backup_ts_us; use --target-lsn or take a new timestamped base backup",
            ));
        };
        if ts_us < backup_ts_us || (!inclusive && ts_us == backup_ts_us) {
            return Err(SqlError::storage(format!(
                "PITR target timestamp {} precedes base backup timestamp {}",
                format_datetime(ts_us),
                format_datetime(backup_ts_us)
            )));
        }
    }

    // 5. Select qualifying archived WAL segment metadata (streaming: zero WAL bytes held in RAM)
    //    and reject wrong-timeline segments before touching target_dir.
    let mut selected_metas: Vec<&ArchivedSegmentMeta> = Vec::new();
    for meta in &archive_report.segments {
        verify_segment_timeline_matches(
            base_timeline_hex.as_deref(),
            meta.timeline_id.as_deref(),
            meta.committed_txs > 0 || meta.ended_with_checkpoint,
            &format!("archived segment '{}'", meta.file_name),
        )?;
        let include = match base_wal_gen {
            Some(bg) => {
                if meta.wal_generation < bg && meta.last_commit_lsn > base_checkpoint_lsn {
                    return Err(SqlError::storage(format!(
                        "WAL archive timeline mismatch: generation {} precedes backup wal_generation {bg} yet commits past backup LSN {base_checkpoint_lsn}",
                        meta.wal_generation
                    )));
                }
                meta.wal_generation >= bg
            }
            None => meta.last_commit_lsn > base_checkpoint_lsn || meta.last_lsn == 0,
        };
        if include {
            selected_metas.push(meta);
        }
    }
    selected_metas.sort_by_key(|m| m.wal_generation);

    // Optional live uncheckpointed WAL tail: inspect metadata/timeline/SHA-256 upfront and release
    // bytes before copying base files; re-verified when streamed at the end of replay.
    let mut live_tail_expected: Option<(PathBuf, u64, String)> = None;
    if let Some(ref live_path) = opts.live_wal_path {
        let live_bytes = fs::read(live_path).map_err(|e| {
            SqlError::storage(format!(
                "failed to read live WAL '{}': {e}",
                live_path.display()
            ))
        })?;
        if !live_bytes.is_empty() {
            let live_summary = inspect_wal_bytes(&live_bytes).map_err(SqlError::from)?;
            if let Some(bg) = base_wal_gen
                && live_summary.wal_generation < bg
            {
                return Err(SqlError::storage(format!(
                    "live WAL timeline mismatch: generation {} precedes backup wal_generation {bg}",
                    live_summary.wal_generation
                )));
            }
            let live_timeline_hex = live_summary.timeline_id.and_then(format_timeline_id_hex);
            verify_segment_timeline_matches(
                base_timeline_hex.as_deref(),
                live_timeline_hex.as_deref(),
                live_summary.committed_txs > 0 || live_summary.ended_with_checkpoint,
                &format!("live WAL '{}'", live_path.display()),
            )?;
            let live_sha256 = sha256_hex(&live_bytes[..live_summary.valid_bytes]);
            if let Some(existing) = selected_metas
                .iter()
                .find(|m| m.wal_generation == live_summary.wal_generation)
            {
                if existing.sha256 != live_sha256 {
                    return Err(SqlError::storage(format!(
                        "live WAL generation {} diverges from archived segment '{}' (expected sha256 {}, got {live_sha256})",
                        live_summary.wal_generation, existing.file_name, existing.sha256
                    )));
                }
                // Identical to an already-archived segment; deduplicate cleanly.
            } else {
                if let Some(last) = selected_metas.last() {
                    if live_summary.wal_generation <= last.wal_generation {
                        return Err(SqlError::storage(format!(
                            "live WAL generation {} must be strictly greater than last archived generation {}",
                            live_summary.wal_generation, last.wal_generation
                        )));
                    }
                    let expected_next = last
                        .wal_generation
                        .checked_add(1)
                        .ok_or_else(|| SqlError::storage("WAL generation overflow"))?;
                    if live_summary.wal_generation != expected_next {
                        return Err(SqlError::storage(format!(
                            "missing WAL generation {expected_next} between last archived segment (wal_generation={}) and live WAL (wal_generation={})",
                            last.wal_generation, live_summary.wal_generation
                        )));
                    }
                }
                live_tail_expected =
                    Some((live_path.clone(), live_summary.wal_generation, live_sha256));
            }
        }
    }

    // With nothing to replay, the archive must at least reach the backup. Otherwise it is a wrong
    // or stale directory, and the restore would quietly give back the backup alone.
    if selected_metas.is_empty() && live_tail_expected.is_none() {
        if !archive_report.segments.is_empty() {
            check_archive_reaches(&archive_report.segments, None, base_wal_gen)?;
        } else if read_wal_archive_marker(arch).map(|(timeline, _)| timeline)
            != Some(base_timeline_hex.clone().unwrap_or_default())
        {
            return Err(SqlError::storage(format!(
                "WAL archive '{}' holds no WAL segments and is not the archive of this backup's database; to restore the backup alone, leave out the archive",
                arch.display()
            )));
        }
    }

    // Ensure no generation gap right after base backup's WAL generation!
    let first_gen = match (
        selected_metas.first().map(|m| m.wal_generation),
        live_tail_expected.as_ref().map(|(_, g, _)| *g),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let (Some(bg), Some(fg)) = (base_wal_gen, first_gen)
        && fg > bg
    {
        return Err(SqlError::storage(format!(
            "missing WAL generation {bg} between base backup (wal_generation={bg}) and first available WAL segment (wal_generation={fg})"
        )));
    }

    // 6. Stage base copy, streaming WAL replay, timeline fork, WAL reset, and full integrity/FK
    //    verification inside an exclusively owned staging directory; publish into `target_dir`
    //    only after every check succeeds.
    let staging = RestoreStaging::new(dst)?;
    let work = staging.path();

    for filename in manifest.file_sha256.keys() {
        // WAL_FILE_NAME was already SHA-256 verified in Step 1 and is freshly initialized
        // in Step 8; skipping avoids redundant I/O and PermissionDenied on read-only backups.
        if filename == WAL_FILE_NAME {
            continue;
        }
        copy_and_sync_file(&src.join(filename), &work.join(filename))?;
    }
    sync_dir_if_unix(work)?;

    // 7. Stream WAL segments one at a time directly onto staged rustsql.db up to opts.target,
    //    forking the restored database onto a fresh distinct timeline ID.
    let new_timeline_id = generate_distinct_timeline_id(base_timeline_id);
    let mut recovery = {
        let mut page_store = FilePageStore::open(work).map_err(SqlError::from)?;
        let mut replayer = PitrReplayer::new(&mut page_store, opts.target, base_timeline_id)
            .map_err(SqlError::from)?;

        for meta in &selected_metas {
            if replayer.can_skip_remaining_segments() {
                replayer
                    .record_skipped_verified_segment(meta)
                    .map_err(SqlError::from)?;
            } else {
                let seg_bytes = fs::read(arch.join(&meta.file_name)).map_err(|e| {
                    SqlError::storage(format!(
                        "failed to read verified archive segment '{}': {e}",
                        meta.file_name
                    ))
                })?;
                let actual_sha = sha256_hex(&seg_bytes);
                if actual_sha != meta.sha256 {
                    return Err(SqlError::storage(format!(
                        "WAL archive segment '{}' SHA-256 mismatch on load: expected {}, got {actual_sha}",
                        meta.file_name, meta.sha256
                    )));
                }
                replayer
                    .apply_segment(&mut page_store, &seg_bytes)
                    .map_err(SqlError::from)?;
            }
        }

        if let Some((ref live_path, expected_gen, ref expected_sha)) = live_tail_expected {
            let live_bytes = fs::read(live_path).map_err(|e| {
                SqlError::storage(format!(
                    "failed to read live WAL '{}': {e}",
                    live_path.display()
                ))
            })?;
            let live_summary = inspect_wal_bytes(&live_bytes).map_err(SqlError::from)?;
            if live_summary.wal_generation != expected_gen {
                return Err(SqlError::storage(format!(
                    "live WAL '{}' changed during restore: expected generation {expected_gen}, got {}",
                    live_path.display(),
                    live_summary.wal_generation
                )));
            }
            let actual_sha = sha256_hex(&live_bytes[..live_summary.valid_bytes]);
            if actual_sha != *expected_sha {
                return Err(SqlError::storage(format!(
                    "live WAL '{}' changed during restore: expected sha256 {expected_sha}, got {actual_sha}",
                    live_path.display()
                )));
            }
            replayer
                .apply_segment(&mut page_store, &live_bytes)
                .map_err(SqlError::from)?;
        }

        replayer
            .finish(&mut page_store, Some(new_timeline_id))
            .map_err(SqlError::from)?
    };

    if opts.require_target_reached && !recovery.target_reached {
        return Err(SqlError::storage(format!(
            "PITR target {:?} was not reached in supplied WAL archive (stopped at LSN {})",
            opts.target, recovery.stopped_at_lsn
        )));
    }

    let min_next_gen = base_wal_gen
        .unwrap_or(1)
        .checked_add(1)
        .ok_or_else(|| SqlError::storage("WAL generation overflow"))?;
    if recovery.next_wal_generation < min_next_gen {
        recovery.next_wal_generation = min_next_gen;
    }

    // 8. Reset staged rustsql.wal to a fresh synced header on `recovery.next_wal_generation`
    //    so opening `target_dir` begins cleanly on the new timeline without replaying old WAL.
    write_fresh_wal_header(work, recovery.next_wal_generation)?;

    // 9. Open staged Catalog and verify full page, B+ tree, secondary index, and FK integrity!
    let (table_digests, total_rows, broken_foreign_keys) = {
        let mut catalog = Catalog::open(work)?;
        catalog.verify_integrity().map_err(SqlError::from)?;
        let broken = broken_foreign_keys(&mut catalog, None)?;
        let table_digests = compute_table_digests(&mut catalog)?;
        let total_rows: u64 = table_digests.values().map(|d| d.row_count).sum();
        (table_digests, total_rows, broken)
    }; // Catalog dropped & staging handles closed before atomic publish!

    // 10. Publish the verified, timeline-forked database atomically into `target_dir`.
    staging.publish()?;

    Ok(PitrRestoreReport {
        backup_dir: src.to_path_buf(),
        archive_dir: arch.to_path_buf(),
        target_dir: dst.to_path_buf(),
        base_files_verified: manifest.file_sha256.len(),
        recovery,
        new_timeline_id: format_timeline_id_hex(new_timeline_id).unwrap_or_default(),
        tables_verified: table_digests.len(),
        total_rows,
        table_digests,
        integrity_ok: true,
        fk_integrity_ok: broken_foreign_keys.is_empty(),
        broken_foreign_keys,
        verified: true,
    })
}

// ============================================================================
// Logical SQL Export (`export_logical_sql`) & Import (`check_import_sql`, `import_logical_sql`)
// ============================================================================

fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Topologically orders table names so referenced parent tables precede child tables.
fn topological_table_order(
    schemas: &BTreeMap<String, TableSchema>,
    eff_default: &str,
) -> Vec<String> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for name in schemas.keys() {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), BTreeSet::new());
    }

    let resolve_parent_key = |child_key: &str, fk: &ForeignKeyDef| -> Option<String> {
        let (child_db, _) = split_storage_table_key(child_key, eff_default);
        let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
        schemas
            .iter()
            .find(|(k, s)| {
                let (k_db, _) = split_storage_table_key(k, eff_default);
                k_db.eq_ignore_ascii_case(parent_db) && s.name == fk.ref_table
            })
            .or_else(|| {
                schemas.iter().find(|(k, s)| {
                    let (k_db, _) = split_storage_table_key(k, eff_default);
                    k_db.eq_ignore_ascii_case(parent_db)
                        && s.name.eq_ignore_ascii_case(&fk.ref_table)
                })
            })
            .map(|(k, _)| k.clone())
    };

    for (child, schema) in schemas {
        let mut parents_seen: BTreeSet<String> = BTreeSet::new();
        for fk in &schema.foreign_keys {
            if let Some(parent_canonical) = resolve_parent_key(child, fk)
                && parent_canonical != *child
                && parents_seen.insert(parent_canonical.clone())
            {
                dependents
                    .entry(parent_canonical)
                    .or_default()
                    .insert(child.clone());
                *in_degree.get_mut(child).expect("child present") += 1;
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(schemas.len());

    while let Some(next) = ready.pop_first() {
        order.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                let deg = in_degree.get_mut(child).expect("child present");
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    ready.insert(child.clone());
                }
            }
        }
    }

    // Tables in or below a foreign key cycle have no such order; the dump turns the checks off.
    if order.len() < schemas.len() {
        let placed: HashSet<String> = order.iter().cloned().collect();
        order.extend(schemas.keys().filter(|k| !placed.contains(*k)).cloned());
    }

    order
}

/// Exports the entire logical database (all databases and tables in FK parent-before-child
/// topological order, secondary/unique indexes, and deterministic `INSERT` rows) as pure SQL text.
pub fn export_logical_sql(catalog: &mut Catalog) -> Result<String, SqlError> {
    let eff_default = catalog.effective_default_db().to_owned();
    let databases = catalog.databases();
    let table_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
    let is_multi_db = databases.len() > 1
        || databases
            .iter()
            .any(|d| !d.eq_ignore_ascii_case(DEFAULT_DATABASE))
        || table_names.iter().any(|k| k.contains(TABLE_KEY_SEP));

    let mut schemas: BTreeMap<String, TableSchema> = BTreeMap::new();
    for name in &table_names {
        schemas.insert(name.clone(), catalog.get_schema(name)?.clone());
    }

    let order = topological_table_order(&schemas, &eff_default);

    let mut out = String::with_capacity(1024);
    out.push_str("-- RustSQL logical SQL export\n");
    out.push_str(
        "SET SESSION sql_mode='STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_AUTO_VALUE_ON_ZERO';\n",
    );
    // Rows that point at later rows or at tables not loaded yet are restored as they are.
    out.push_str("SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS;\nSET FOREIGN_KEY_CHECKS=0;\n");

    if is_multi_db {
        for db in &databases {
            let db_coll = catalog.database_collation(db);
            if db_coll != crate::collation::Collation::Utf8mb4Bin {
                let _ = writeln!(
                    out,
                    "CREATE DATABASE IF NOT EXISTS {} DEFAULT CHARACTER SET {} COLLATE {};",
                    quote_ident(db),
                    db_coll.charset_name(),
                    db_coll.name()
                );
                let _ = writeln!(
                    out,
                    "ALTER DATABASE {} DEFAULT CHARACTER SET {} COLLATE {};",
                    quote_ident(db),
                    db_coll.charset_name(),
                    db_coll.name()
                );
            } else {
                let _ = writeln!(out, "CREATE DATABASE IF NOT EXISTS {};", quote_ident(db));
            }
        }
    } else {
        let db_coll = catalog.database_collation(&eff_default);
        if db_coll != crate::collation::Collation::Utf8mb4Bin {
            let _ = writeln!(
                out,
                "ALTER DATABASE DEFAULT CHARACTER SET {} COLLATE {};",
                db_coll.charset_name(),
                db_coll.name()
            );
        }
    }

    let mut active_db: Option<String> = None;

    for table_key in &order {
        let (table_db, _) = split_storage_table_key(table_key, &eff_default);
        if is_multi_db && active_db.as_deref() != Some(table_db) {
            let _ = writeln!(out, "\nUSE {};", quote_ident(table_db));
            active_db = Some(table_db.to_owned());
        }

        let schema = &schemas[table_key];

        let next_ai = catalog.get_table_next_auto_inc(table_key);
        out.push('\n');
        out.push_str(&schema.render_create_table_ddl_with_auto_inc(false, next_ai));
        out.push_str(";\n");

        let mut idxs: Vec<&IndexDef> = schema.indexes.iter().collect();
        idxs.sort_by(|a, b| a.name.cmp(&b.name));
        for idx in idxs {
            let prefix_kw = if idx.is_fulltext() {
                "FULLTEXT "
            } else if idx.unique {
                "UNIQUE "
            } else {
                ""
            };
            let parts = schema.index_key_sql(idx);
            let _ = writeln!(
                out,
                "CREATE {prefix_kw}INDEX {} ON {} {parts};",
                quote_ident(&idx.name),
                quote_ident(&schema.name)
            );
        }

        let mut rows = scan_catalog_table_rows(catalog, table_key)?;
        rows.sort();
        if !rows.is_empty() {
            let write_cols: Vec<usize> = schema
                .columns
                .iter()
                .enumerate()
                .filter_map(|(i, c)| (!c.is_generated()).then_some(i))
                .collect();
            let col_list = write_cols
                .iter()
                .map(|&i| quote_ident(&schema.columns[i].name))
                .collect::<Vec<_>>()
                .join(", ");
            for row in &rows {
                let vals = write_cols
                    .iter()
                    .map(|&i| match &row[i] {
                        // Empty and comma-containing SET members cannot round-trip as labels.
                        Value::Set { bits, .. } => bits.to_string(),
                        value => format_sql_literal(value),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    out,
                    "INSERT INTO {} ({col_list}) VALUES ({vals});",
                    quote_ident(&schema.name)
                );
            }
        }
    }

    // Export views in dependency order using real AST table-ref extraction (resolving each
    // reference against its explicit schema or the view's own database, excluding CTEs/aliases)
    // so cross-database and same-named views import cleanly.
    let views: Vec<(String, crate::catalog::ViewDef)> = catalog.views_entries_cloned();
    if !views.is_empty() {
        let mut remaining: Vec<(&str, &crate::catalog::ViewDef)> = views
            .iter()
            .map(|(k, v)| (split_storage_table_key(k, &eff_default).0, v))
            .collect();
        remaining.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.name.cmp(&b.1.name)));

        let view_key_set: HashSet<(String, String)> = remaining
            .iter()
            .map(|(vdb, v)| (vdb.to_ascii_lowercase(), v.name.clone()))
            .collect();

        let mut deps_by_view: HashMap<(String, String), HashSet<(String, String)>> =
            HashMap::with_capacity(remaining.len());
        for (vdb, v) in &remaining {
            let self_key = (vdb.to_ascii_lowercase(), v.name.clone());
            let parse_cfg = SessionConfig {
                max_sql_bytes: v
                    .definition_sql
                    .len()
                    .max(crate::parser::MAX_STORED_SQL_BYTES),
                ..SessionConfig::default()
            };
            let mut deps = HashSet::new();
            if let Ok(body) =
                crate::parser::parse_query_body_standalone(&v.definition_sql, &parse_cfg)
            {
                let mut refs = Vec::new();
                crate::session::collect_query_table_refs(&body, &mut refs);
                for (schema_opt, tbl_name) in refs {
                    let dep_key = (
                        schema_opt.unwrap_or(vdb).to_ascii_lowercase(),
                        tbl_name.to_owned(),
                    );
                    if dep_key != self_key && view_key_set.contains(&dep_key) {
                        deps.insert(dep_key);
                    }
                }
            }
            deps_by_view.insert(self_key, deps);
        }

        let mut emitted: HashSet<(String, String)> = HashSet::new();
        let mut ordered_views: Vec<(&str, &crate::catalog::ViewDef)> =
            Vec::with_capacity(remaining.len());
        while !remaining.is_empty() {
            let before = remaining.len();
            let mut next_remaining = Vec::new();
            for (vdb, v) in remaining {
                let key = (vdb.to_ascii_lowercase(), v.name.clone());
                let deps_satisfied = deps_by_view
                    .get(&key)
                    .is_none_or(|deps| deps.iter().all(|d| emitted.contains(d)));
                if deps_satisfied {
                    emitted.insert(key);
                    ordered_views.push((vdb, v));
                } else {
                    next_remaining.push((vdb, v));
                }
            }
            if next_remaining.len() == before {
                // Break any cycle deterministically.
                if let Some((fdb, first)) = next_remaining.first().copied() {
                    emitted.insert((fdb.to_ascii_lowercase(), first.name.clone()));
                    ordered_views.push((fdb, first));
                    next_remaining.remove(0);
                }
            }
            remaining = next_remaining;
        }
        for (vdb, v) in ordered_views {
            if is_multi_db && active_db.as_deref() != Some(vdb) {
                let _ = writeln!(out, "\nUSE {};", quote_ident(vdb));
                active_db = Some(vdb.to_owned());
            }
            out.push('\n');
            out.push_str(&v.render_create_view_ddl());
            out.push_str(";\n");
        }
    }
    out.push_str("\nSET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS;\n");

    // Export triggers AFTER tables, rows, deferred FKs, and views, grouped by DB and ordered by
    // (table_name, timing, event, action_order) so FOLLOWS/PRECEDES order is preserved identically.
    let mut triggers: Vec<(String, crate::catalog::TriggerDef)> = catalog.triggers_entries_cloned();
    if !triggers.is_empty() {
        triggers.sort_by(|(ka, ta), (kb, tb)| {
            let (dba, _) = split_storage_table_key(ka, &eff_default);
            let (dbb, _) = split_storage_table_key(kb, &eff_default);
            dba.cmp(dbb)
                .then_with(|| ta.table_name.cmp(&tb.table_name))
                .then_with(|| (ta.timing as u8).cmp(&(tb.timing as u8)))
                .then_with(|| (ta.event as u8).cmp(&(tb.event as u8)))
                .then_with(|| ta.action_order.cmp(&tb.action_order))
                .then_with(|| ta.name.cmp(&tb.name))
        });
        for (tk, trig) in &triggers {
            let (tdb, _) = split_storage_table_key(tk, &eff_default);
            if is_multi_db && active_db.as_deref() != Some(tdb) {
                let _ = writeln!(out, "\nUSE {};", quote_ident(tdb));
                active_db = Some(tdb.to_owned());
            }
            out.push('\n');
            let _ = writeln!(out, "SET SESSION sql_mode='{}';", trig.sql_mode);
            if let Some(collation) =
                crate::collation::Collation::from_name(&trig.collation_connection)
                    .filter(|c| c.charset_name() == "utf8mb4")
            {
                let _ = writeln!(out, "SET NAMES utf8mb4 COLLATE {};", collation.name());
            }
            out.push_str(&trig.render_create_trigger_ddl());
            out.push_str(";\n");
        }
    }

    Ok(out)
}

/// Read-only logical SQL export directly from a persistent data directory.
pub fn export_logical_sql_from_dir(data_dir: impl AsRef<Path>) -> Result<String, SqlError> {
    let (mut catalog, _) = open_readonly_catalog(data_dir)?;
    export_logical_sql(&mut catalog)
}

/// Lightweight token emitted by the unsupported-clause import pre-scanner with exact 1-based line.
struct ScanTok {
    word: String,
    line: usize,
    is_symbol: bool,
}

fn scan_sql_for_unsupported_clauses(
    sql: &str,
    mut line: usize,
    no_backslash_escapes: bool,
) -> Vec<UnsupportedClause> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_exec_comment = false;
    let mut unsupported = Vec::new();
    let mut stmt_tokens: Vec<ScanTok> = Vec::new();

    let flush_stmt = |tokens: &mut Vec<ScanTok>, out: &mut Vec<UnsupportedClause>| {
        analyze_statement_tokens(tokens, out);
        tokens.clear();
    };

    while i < len {
        let b = bytes[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b if b.is_ascii_whitespace() => {
                i += 1;
            }
            quote @ (b'\'' | b'"') => {
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\n' {
                        line += 1;
                        i += 1;
                    } else if c == b'\\' && !no_backslash_escapes {
                        i += 1;
                        if i < len {
                            if bytes[i] == b'\n' {
                                line += 1;
                            }
                            i += 1;
                        }
                    } else if c == quote {
                        if bytes.get(i + 1) == Some(&quote) {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\n' {
                        line += 1;
                        i += 1;
                    } else if c == b'`' {
                        if i + 1 < len && bytes[i + 1] == b'`' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'#' => {
                i += 1;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'-' if i + 1 < len
                && bytes[i + 1] == b'-'
                && bytes.get(i + 2).is_none_or(|&n| n <= 0x20) =>
            {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'*' if in_exec_comment && bytes.get(i + 1) == Some(&b'/') => {
                in_exec_comment = false;
                i += 2;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                let start_line = line;
                // The engine runs the body of `/*!NNNNN ... */` up to its own MySQL version, so
                // scan that body like ordinary SQL. Later versions are plain comments.
                if bytes.get(i + 2) == Some(&b'!') && !in_exec_comment {
                    match crate::lexer::parse_exec_comment_version(bytes, i + 3) {
                        Some((ver, _)) if ver > crate::lexer::MYSQL_EXEC_COMMENT_VERSION => {}
                        version => {
                            in_exec_comment = true;
                            i += 3 + version.map_or(0, |(_, digits)| digits);
                            continue;
                        }
                    }
                }
                let is_maria_exec = matches!(bytes.get(i + 2), Some(b'M' | b'm'))
                    && bytes.get(i + 3) == Some(&b'!');
                if is_maria_exec {
                    unsupported.push(UnsupportedClause {
                        line: start_line,
                        clause: "/*M!...*/".to_owned(),
                        detail: "MariaDB version-gated executable comments are not supported"
                            .to_owned(),
                    });
                }
                i += 2;
                while i < len {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        i += 2;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b';' => {
                flush_stmt(&mut stmt_tokens, &mut unsupported);
                i += 1;
            }
            b'=' | b'(' | b')' | b',' => {
                stmt_tokens.push(ScanTok {
                    word: (b as char).to_string(),
                    line,
                    is_symbol: true,
                });
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                let start_line = line;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                let word = sql[start..i].to_ascii_uppercase();
                stmt_tokens.push(ScanTok {
                    word,
                    line: start_line,
                    is_symbol: false,
                });
            }
            _ => {
                i += 1;
            }
        }
    }

    if !stmt_tokens.is_empty() {
        flush_stmt(&mut stmt_tokens, &mut unsupported);
    }

    unsupported
}

fn analyze_statement_tokens(tokens: &[ScanTok], out: &mut Vec<UnsupportedClause>) {
    if tokens.is_empty() {
        return;
    }

    let first = tokens[0].word.as_str();
    if first == "DELIMITER" {
        out.push(UnsupportedClause {
            line: tokens[0].line,
            clause: "DELIMITER".to_owned(),
            detail: "Client DELIMITER directives (stored programs/triggers) are not supported"
                .to_owned(),
        });
        return;
    }

    // Detect CREATE/DROP/ALTER TRIGGER | PROCEDURE | FUNCTION | EVENT (and ALTER VIEW).
    if matches!(first, "CREATE" | "DROP" | "ALTER") {
        let mut paren_depth = 0usize;
        for tok in tokens.iter().skip(1) {
            if tok.word == "(" {
                paren_depth += 1;
                continue;
            }
            if tok.word == ")" {
                paren_depth = paren_depth.saturating_sub(1);
                continue;
            }
            if paren_depth == 0 {
                match tok.word.as_str() {
                    "TRIGGER" if first == "ALTER" => {
                        out.push(UnsupportedClause {
                            line: tok.line,
                            clause: tok.word.clone(),
                            detail: format!(
                                "Stored object / DDL clause '{}' is not supported in RustSQL",
                                tok.word
                            ),
                        });
                        break;
                    }
                    "PROCEDURE" | "FUNCTION" | "EVENT" => {
                        out.push(UnsupportedClause {
                            line: tok.line,
                            clause: tok.word.clone(),
                            detail: format!(
                                "Stored routines and events are not supported ({}); \
                                 dump without them: no --routines or --events",
                                tok.word
                            ),
                        });
                        break;
                    }
                    "VIEW" if first == "ALTER" => {
                        out.push(UnsupportedClause {
                            line: tok.line,
                            clause: tok.word.clone(),
                            detail:
                                "ALTER VIEW is not supported in RustSQL; use CREATE OR REPLACE VIEW"
                                    .to_owned(),
                        });
                        break;
                    }
                    "VIEW" | "TABLE" | "INDEX" | "DATABASE" | "SCHEMA" => break,
                    _ => {}
                }
            }
        }
    }

    // Scan remaining tokens inside statement for SPATIAL, PARTITION, and ENGINE=<...>.
    for idx in 0..tokens.len() {
        let tok = &tokens[idx];
        if tok.is_symbol {
            continue;
        }
        match tok.word.as_str() {
            "SPATIAL" => {
                out.push(UnsupportedClause {
                    line: tok.line,
                    clause: "SPATIAL".to_owned(),
                    detail: "SPATIAL indexes/types are not supported".to_owned(),
                });
            }
            "PARTITION"
                if tokens
                    .get(idx + 1)
                    .is_some_and(|n| n.word == "BY" || n.word == "(") =>
            {
                out.push(UnsupportedClause {
                    line: tok.line,
                    clause: "PARTITION".to_owned(),
                    detail: "Table PARTITION clauses are not supported".to_owned(),
                });
            }
            "ENGINE"
                if tokens.get(idx + 1).is_some_and(|n| n.word == "=")
                    && !tokens
                        .get(idx + 2)
                        .is_some_and(|n| n.word == "INNODB" || n.word == "RUSTSQL") =>
            {
                let engine_name = tokens
                    .get(idx + 2)
                    .map(|n| n.word.as_str())
                    .unwrap_or("UNKNOWN");
                let clause = if engine_name.eq_ignore_ascii_case("MYISAM") {
                    "ENGINE=MyISAM".to_owned()
                } else {
                    format!("ENGINE={engine_name}")
                };
                out.push(UnsupportedClause {
                    line: tok.line,
                    clause: clause.clone(),
                    detail: format!(
                        "Storage engine table option '{clause}' is not supported; remove MySQL table options before importing"
                    ),
                });
            }
            _ => {}
        }
    }
}

/// Lines of blank space and comments that lead a statement.
fn lines_before_code(statement: &str) -> usize {
    statement
        .lines()
        .take_while(|line| {
            let line = line.trim();
            line.is_empty() || line.starts_with("--") || line.starts_with('#')
        })
        .count()
}

/// Pre-scans ALL SQL statements BEFORE executing anything, detecting unsupported mysqldump
/// clauses with exact 1-based line numbers as well as any syntax errors.
pub fn check_import_sql(sql: &str) -> ImportPrecheck {
    check_import_sql_with_mode(sql, false)
}

fn check_import_sql_with_mode(sql: &str, no_backslash_escapes: bool) -> ImportPrecheck {
    let mut parse_cfg = SessionConfig {
        max_sql_bytes: IMPORT_MAX_SQL_BYTES,
        no_backslash_escapes,
        ..SessionConfig::default()
    };
    let mut unsupported_clauses = Vec::new();
    let mut syntax_errors = Vec::new();
    let sql = delimiter::without_delimiter_commands(sql);
    let mut remaining = sql.as_ref();
    let mut first_line = 1;
    let mut total_statements = 0;
    // The pieces of a trigger body after `DELIMITER` are not statements of their own.
    let mut has_delimiter = false;
    while let Some((stmt_sql, rest)) =
        take_next_statement(remaining, parse_cfg.no_backslash_escapes)
    {
        total_statements += 1;
        // An empty statement is not a part of `remaining`.
        let offset = if stmt_sql.is_empty() {
            0
        } else {
            stmt_sql.as_ptr().addr() - remaining.as_ptr().addr()
        };
        let line = first_line
            + remaining.as_bytes()[..offset]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
        first_line += remaining.as_bytes()[..remaining.len() - rest.len()]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        remaining = rest;
        let clauses =
            scan_sql_for_unsupported_clauses(stmt_sql, line, parse_cfg.no_backslash_escapes);
        has_delimiter |= clauses.iter().any(|c| c.clause == "DELIMITER");
        if !clauses.is_empty() {
            unsupported_clauses.extend(clauses);
            continue;
        }
        if has_delimiter {
            continue;
        }
        match parse_statement(stmt_sql, &parse_cfg) {
            Ok(stmt) => {
                if let Err(err) = advance_import_mode(&stmt, &mut parse_cfg) {
                    syntax_errors.push(format!("statement #{total_statements}: {}", err.message));
                    break;
                }
            }
            Err(err) => {
                let line = line + lines_before_code(stmt_sql);
                syntax_errors.push(format!(
                    "statement #{total_statements} (line {line}): {}",
                    err.message
                ));
            }
        }
    }

    let ok = unsupported_clauses.is_empty() && syntax_errors.is_empty();
    ImportPrecheck {
        total_statements,
        unsupported_clauses,
        syntax_errors,
        ok,
    }
}

/// How many consecutive inserts `import` commits together, and their most SQL text.
const IMPORT_BATCH_STATEMENTS: usize = 1_000;
const IMPORT_BATCH_SQL_BYTES: usize = 4 * 1024 * 1024;

fn advance_import_mode(stmt: &Statement<'_>, config: &mut SessionConfig) -> Result<(), SqlError> {
    if let Statement::Set(SetStmt::Assignments(assignments)) = stmt {
        for assignment in assignments {
            if !matches!(
                &assignment.target,
                SetAssignmentTarget::SysVar { name, scope: SetScope::Session }
                    if name.eq_ignore_ascii_case("sql_mode")
            ) {
                continue;
            }
            let mode = match &assignment.value {
                SetAssignmentValue::Default => None,
                SetAssignmentValue::Ident(s) => Some(s.as_ref()),
                SetAssignmentValue::Expr(e) if let ExprKind::StrLit(s) = &e.kind => {
                    Some(s.as_ref())
                }
                // A dump restores the mode it saved in a variable; only the import knows it.
                _ => continue,
            };
            apply_session_sql_mode(config, mode, assignment.span)?;
        }
    }
    Ok(())
}

/// Pre-scans and imports a logical SQL dump into `session`.
///
/// Refuses to execute ANY statement if `check_import_sql` finds unsupported clauses or syntax errors.
/// Values are checked strictly even where the file, as every `mysqldump` file does, sets a `sql_mode`
/// that is not strict: nobody would see the warnings about changed values.
/// Expects to be the only writer, as the `import` command is: it holds the directory's lock.
pub fn import_logical_sql(session: &mut Session, sql: &str) -> Result<ImportReport, SqlError> {
    let precheck = check_import_sql_with_mode(sql, session.config().no_backslash_escapes);
    if !precheck.ok {
        let mut details = Vec::new();
        for c in &precheck.unsupported_clauses {
            details.push(format!("line {}: {} ({})", c.line, c.clause, c.detail));
        }
        for s in &precheck.syntax_errors {
            details.push(s.clone());
        }
        return Err(SqlError::unsupported(
            format!(
                "Import pre-check failed before executing any statement: {}",
                details.join("; ")
            ),
            None,
        ));
    }

    let prev_max_bytes = session.config().max_sql_bytes;
    let prev_no_backslash_escapes = session.config().no_backslash_escapes;
    let prev_no_auto_value_on_zero = session.config().no_auto_value_on_zero;
    let prev_sql_modes = session.config().sql_modes;
    let prev_strict_mode = session.config().strict_mode;
    let prev_database = session.config().database.clone();
    let prev_foreign_key_checks = session.config().foreign_key_checks;
    let prev_collation = session.config().collation_connection.clone();
    let prev_character_set_results = session.config().character_set_results.clone();
    if prev_max_bytes < IMPORT_MAX_SQL_BYTES {
        session.config_mut().max_sql_bytes = IMPORT_MAX_SQL_BYTES;
    }

    let mut report = ImportReport {
        statements_executed: 0,
        tables_created: 0,
        indexes_created: 0,
        rows_inserted: 0,
    };

    // Consecutive inserts share a transaction, so that a commit is not paid for every row. That
    // transaction is committed whenever the loop stops, on an error too: a failed statement has
    // been rolled back by itself, so what is left after a failure is what committing row by row
    // left, every statement before the failing one. A process that is killed leaves the
    // statements up to the end of the last full batch.
    let mut batch_open = false;
    let mut failed_statement = None;
    let mut exec_res: Result<(), SqlError> = (|| {
        let (mut batched, mut batched_bytes) = (0usize, 0usize);
        let sql = delimiter::without_delimiter_commands(sql);
        let mut remaining = sql.as_ref();
        let mut number = 0usize;
        while let Some((stmt_sql, rest)) =
            take_next_statement(remaining, session.config().no_backslash_escapes)
        {
            remaining = rest;
            number += 1;
            failed_statement = Some(number);
            let parsed = parse_statement(stmt_sql, session.config())?;
            let is_insert = matches!(parsed, Statement::Insert(_));
            if batch_open && !is_insert {
                session.execute_one("COMMIT")?;
                batch_open = false;
            }
            // A transaction that the file itself opened is left to the file.
            if is_insert && !batch_open && session.autocommit() && !session.in_transaction() {
                session.execute_one("BEGIN")?;
                batch_open = true;
                (batched, batched_bytes) = (0, 0);
            }
            if matches!(parsed, Statement::CreateTrigger(_)) {
                // A trigger keeps the mode of the file.
                let modes = session.config().sql_modes;
                session.config_mut().set_sql_modes(modes);
            }
            let mut result = session.execute_statement(&parsed, &[]);
            // Too large to share a transaction: commit the others and run it on its own.
            if batch_open && result.as_ref().is_err_and(|err| err.errno == 1197) {
                session.execute_one("COMMIT")?;
                batch_open = false;
                result = session.execute_statement(&parsed, &[]);
            }
            let out = result?;
            report.statements_executed += 1;
            match parsed {
                Statement::CreateTable(_) => report.tables_created += 1,
                Statement::CreateIndex(_) => report.indexes_created += 1,
                Statement::Set(_) | Statement::CreateTrigger(_) => {
                    session.config_mut().strict_mode = true;
                }
                Statement::Insert(_) => {
                    if let QueryOutput::Exec { affected_rows, .. } = out {
                        report.rows_inserted = report.rows_inserted.saturating_add(affected_rows);
                    }
                }
                _ => {}
            }
            if batch_open {
                batched += 1;
                batched_bytes += stmt_sql.len();
                if batched >= IMPORT_BATCH_STATEMENTS || batched_bytes >= IMPORT_BATCH_SQL_BYTES {
                    session.execute_one("COMMIT")?;
                    batch_open = false;
                }
            }
        }
        failed_statement = None;
        Ok(())
    })();
    if let Err(err) = &mut exec_res
        && let Some(number) = failed_statement
    {
        err.message = format!("{} (import statement #{number})", err.message);
    }
    if batch_open {
        let committed = session.execute_one("COMMIT").map(drop);
        exec_res = exec_res.and(committed);
    }
    exec_res = exec_res.and_then(|()| session.flush());

    session.config_mut().max_sql_bytes = prev_max_bytes;
    session.config_mut().set_sql_modes(prev_sql_modes);
    session.config_mut().strict_mode = prev_strict_mode;
    session.config_mut().no_backslash_escapes = prev_no_backslash_escapes;
    session.config_mut().no_auto_value_on_zero = prev_no_auto_value_on_zero;
    session.config_mut().foreign_key_checks = prev_foreign_key_checks;
    session.config_mut().collation_connection = prev_collation;
    session.config_mut().character_set_results = prev_character_set_results;
    if let Some(ref prev_db) = prev_database
        && session.with_catalog(|c| c.has_database(prev_db))
    {
        session.config_mut().database = prev_database;
    }
    exec_res?;
    Ok(report)
}

// ============================================================================
// Integrity Check, Status & Read-Only Doctor Diagnostics
// ============================================================================

/// Runs a full read-only integrity check (WAL recovery verification, Page 0 superblock & CRC32,
/// every B+ tree structure & overflow chain, index-to-row count parity, zero page leaks, and
/// foreign-key referential integrity).
pub fn integrity_check(data_dir: impl AsRef<Path>) -> Result<IntegrityReport, SqlError> {
    let (mut catalog, recovery) = open_readonly_catalog(data_dir)?;
    let stats = catalog
        .verify_integrity()
        .map_err(SqlError::from)?
        .ok_or_else(|| SqlError::storage("expected persistent catalog for integrity check"))?;

    let fk_violations = verify_foreign_keys(&mut catalog)?;

    let mut index_count = 0usize;
    let mut foreign_key_count = 0usize;
    let table_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
    for name in &table_names {
        let s = catalog.get_schema(name)?;
        index_count += s.indexes.len();
        foreign_key_count += s.foreign_keys.len();
    }
    let total_rows: u64 = stats.tables.values().map(|s| s.entry_count).sum();

    if !fk_violations.is_empty() {
        let first = &fk_violations[0];
        return Err(SqlError::storage(format!(
            "foreign key integrity violation ({} total): {}.{} value '{}' missing in {}.{}",
            fk_violations.len(),
            first.child_table,
            first.child_column,
            first.orphan_value,
            first.parent_table,
            first.parent_column
        )));
    }

    Ok(IntegrityReport {
        ok: true,
        total_pages: stats.total_pages,
        catalog_pages: stats.catalog_pages,
        free_pages: stats.free_pages,
        table_count: table_names.len(),
        index_count,
        foreign_key_count,
        total_rows,
        wal_frames_replayed: recovery.replayed_pages,
        fk_violations,
    })
}

/// Strictly read-only operational status summary for `data_dir`.
pub fn status_report(data_dir: impl AsRef<Path>) -> Result<StatusReport, SqlError> {
    let dir = data_dir.as_ref();
    let db_path = dir.join(DB_FILE_NAME);
    let wal_path = dir.join(WAL_FILE_NAME);
    let lock_path = dir.join(LOCK_FILE_NAME);

    let db_file_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let wal_file_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let wal_pending_bytes = wal_file_bytes.saturating_sub(WAL_HEADER_SIZE as u64);
    let lock_file_present = lock_path.exists();
    let initialized = db_path.exists() && db_file_bytes > 0;

    if !initialized {
        return Ok(StatusReport {
            data_dir: redact_secrets(&dir.display().to_string()),
            initialized: false,
            healthy: false,
            lock_file_present,
            db_file_bytes,
            wal_file_bytes,
            wal_pending_bytes,
            total_pages: 0,
            catalog_pages: 0,
            free_pages: 0,
            checkpoint_lsn: 0,
            table_count: 0,
            index_count: 0,
            foreign_key_count: 0,
            total_rows: 0,
            tables: Vec::new(),
            error: Some(format!("Database file '{DB_FILE_NAME}' not initialized")),
        });
    }

    match open_readonly_catalog(dir) {
        Ok((mut catalog, _recovery)) => {
            let checkpoint_lsn = catalog
                .persistent_store()
                .map(|s| s.pager().superblock().checkpoint_lsn)
                .unwrap_or(0);
            match catalog.verify_integrity() {
                Ok(Some(stats)) => {
                    let table_names: Vec<String> =
                        catalog.table_names().map(str::to_owned).collect();
                    let mut tables = Vec::with_capacity(table_names.len());
                    let mut index_count = 0usize;
                    let mut foreign_key_count = 0usize;
                    let mut total_rows = 0u64;

                    for name in &table_names {
                        if let Ok(schema) = catalog.get_schema(name) {
                            let stats_key = format_storage_key_for_stats(name);
                            let row_count = stats
                                .tables
                                .get(&stats_key)
                                .map(|s| s.entry_count)
                                .unwrap_or(0);
                            let layout_mode = match select_layout_mode(schema) {
                                TableLayoutMode::Clustered => "Clustered".to_owned(),
                                TableLayoutMode::RowId => "RowId".to_owned(),
                            };
                            index_count += schema.indexes.len();
                            foreign_key_count += schema.foreign_keys.len();
                            total_rows = total_rows.saturating_add(row_count);
                            tables.push(TableStatusSummary {
                                name: stats_key,
                                row_count,
                                index_count: schema.indexes.len(),
                                fk_count: schema.foreign_keys.len(),
                                layout_mode,
                            });
                        }
                    }

                    let error = match verify_foreign_keys(&mut catalog) {
                        Ok(violations) if violations.is_empty() => None,
                        Ok(violations) => Some(format!(
                            "{} foreign key referential integrity violation(s) detected",
                            violations.len()
                        )),
                        Err(err) => Some(redact_secrets(&err.to_string())),
                    };
                    let healthy = error.is_none();

                    Ok(StatusReport {
                        data_dir: redact_secrets(&dir.display().to_string()),
                        initialized: true,
                        healthy,
                        lock_file_present,
                        db_file_bytes,
                        wal_file_bytes,
                        wal_pending_bytes,
                        total_pages: stats.total_pages,
                        catalog_pages: stats.catalog_pages,
                        free_pages: stats.free_pages,
                        checkpoint_lsn,
                        table_count: tables.len(),
                        index_count,
                        foreign_key_count,
                        total_rows,
                        tables,
                        error,
                    })
                }
                Ok(None) => Ok(StatusReport {
                    data_dir: redact_secrets(&dir.display().to_string()),
                    initialized: true,
                    healthy: false,
                    lock_file_present,
                    db_file_bytes,
                    wal_file_bytes,
                    wal_pending_bytes,
                    total_pages: 0,
                    catalog_pages: 0,
                    free_pages: 0,
                    checkpoint_lsn,
                    table_count: 0,
                    index_count: 0,
                    foreign_key_count: 0,
                    total_rows: 0,
                    tables: Vec::new(),
                    error: Some("Unexpected non-persistent catalog".to_owned()),
                }),
                Err(err) => Ok(StatusReport {
                    data_dir: redact_secrets(&dir.display().to_string()),
                    initialized: true,
                    healthy: false,
                    lock_file_present,
                    db_file_bytes,
                    wal_file_bytes,
                    wal_pending_bytes,
                    total_pages: 0,
                    catalog_pages: 0,
                    free_pages: 0,
                    checkpoint_lsn,
                    table_count: 0,
                    index_count: 0,
                    foreign_key_count: 0,
                    total_rows: 0,
                    tables: Vec::new(),
                    error: Some(redact_secrets(&err.to_string())),
                }),
            }
        }
        Err(err) => Ok(StatusReport {
            data_dir: redact_secrets(&dir.display().to_string()),
            initialized: true,
            healthy: false,
            lock_file_present,
            db_file_bytes,
            wal_file_bytes,
            wal_pending_bytes,
            total_pages: 0,
            catalog_pages: 0,
            free_pages: 0,
            checkpoint_lsn: 0,
            table_count: 0,
            index_count: 0,
            foreign_key_count: 0,
            total_rows: 0,
            tables: Vec::new(),
            error: Some(redact_secrets(&err.message)),
        }),
    }
}

fn find_duplicate_indexes(schema: &TableSchema) -> Vec<DuplicateIndexFinding> {
    let mut findings = Vec::new();
    let mut flagged: HashSet<String> = HashSet::new();

    // 1. Secondary index duplicating the table's PRIMARY KEY (single-column or composite).
    let pk_cols = schema.pk_cols();
    if !pk_cols.is_empty() {
        for idx in &schema.indexes {
            if idx.is_plain_col_index()
                && idx.columns == pk_cols
                && flagged.insert(idx.name.clone())
            {
                let reason = if pk_cols.len() == 1 {
                    format!(
                        "Index '{}' duplicates PRIMARY KEY on column '{}'",
                        idx.name, schema.columns[pk_cols[0]].name
                    )
                } else {
                    let cols = pk_cols
                        .iter()
                        .map(|&c| schema.columns[c].name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "Index '{}' duplicates composite PRIMARY KEY on ({cols})",
                        idx.name
                    )
                };
                findings.push(DuplicateIndexFinding {
                    table: schema.name.clone(),
                    index_name: idx.name.clone(),
                    shadowed_by: "PRIMARY".to_owned(),
                    reason,
                });
            }
        }
    }

    // 2. Pairwise exact duplicate or redundant prefix secondary indexes.
    for (i, idx_a) in schema.indexes.iter().enumerate() {
        for (j, idx_b) in schema.indexes.iter().enumerate() {
            if i == j {
                continue;
            }
            if idx_a.kind != idx_b.kind {
                continue;
            }
            // Exact duplicate: flag the later (or non-unique if one is unique) index.
            if idx_a.key_parts == idx_b.key_parts {
                let a_is_redundant =
                    (!idx_a.unique && idx_b.unique) || (idx_a.unique == idx_b.unique && i > j);
                if a_is_redundant && flagged.insert(idx_a.name.clone()) {
                    let cols = idx_a.render_key_parts_sql(schema);
                    findings.push(DuplicateIndexFinding {
                        table: schema.name.clone(),
                        index_name: idx_a.name.clone(),
                        shadowed_by: idx_b.name.clone(),
                        reason: format!(
                            "Duplicate index '{}' on ({cols}) is identical to '{}'",
                            idx_a.name, idx_b.name
                        ),
                    });
                }
            } else if !idx_a.unique
                && !idx_a.is_fulltext()
                && idx_a.key_parts.len() < idx_b.key_parts.len()
                && idx_b.key_parts.starts_with(&idx_a.key_parts)
                && flagged.insert(idx_a.name.clone())
            {
                let a_cols = idx_a.render_key_parts_sql(schema);
                let b_cols = idx_b.render_key_parts_sql(schema);
                findings.push(DuplicateIndexFinding {
                    table: schema.name.clone(),
                    index_name: idx_a.name.clone(),
                    shadowed_by: idx_b.name.clone(),
                    reason: format!(
                        "Redundant prefix index '{}' on ({a_cols}) is covered by '{}' on ({b_cols})",
                        idx_a.name, idx_b.name
                    ),
                });
            }
        }
    }

    findings
}

fn inspect_backup_dir_readonly(
    backup_dir: &Path,
    findings: &mut Vec<DoctorFinding>,
    unverified_backups: &mut Vec<String>,
) {
    if !backup_dir.exists() {
        findings.push(DoctorFinding {
            severity: DiagnosticSeverity::Warning,
            code: "BACKUP_DIR_MISSING".to_owned(),
            message: format!("Backup directory '{}' does not exist", backup_dir.display()),
            recommendation:
                "Run `rustsql backup --data-dir <DIR> --output <BACKUP_DIR>` to create a backup"
                    .to_owned(),
        });
        return;
    }

    // Support either passing a single backup directory or a parent directory of backup snapshots.
    let mut manifest_dirs: Vec<PathBuf> = Vec::new();
    if backup_dir.join(BACKUP_MANIFEST_FILE).exists() {
        manifest_dirs.push(backup_dir.to_path_buf());
    } else if let Ok(entries) = fs::read_dir(backup_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join(BACKUP_MANIFEST_FILE).exists() {
                manifest_dirs.push(p);
            }
        }
        manifest_dirs.sort();
    }

    if manifest_dirs.is_empty() {
        findings.push(DoctorFinding {
            severity: DiagnosticSeverity::Warning,
            code: "NO_BACKUP_MANIFEST".to_owned(),
            message: format!(
                "No '{BACKUP_MANIFEST_FILE}' found inside '{}'",
                backup_dir.display()
            ),
            recommendation: "Verify the backup path or take a fresh snapshot with `rustsql backup`"
                .to_owned(),
        });
        return;
    }

    for dir in manifest_dirs {
        let mpath = dir.join(BACKUP_MANIFEST_FILE);
        let raw = match fs::read_to_string(&mpath) {
            Ok(s) => s,
            Err(err) => {
                findings.push(DoctorFinding {
                    severity: DiagnosticSeverity::Critical,
                    code: "CORRUPT_BACKUP_MANIFEST".to_owned(),
                    message: format!("Unable to read '{}': {err}", mpath.display()),
                    recommendation: "Take a fresh backup and verify it with `rustsql verify`"
                        .to_owned(),
                });
                continue;
            }
        };
        let manifest = match parse_manifest_json(&raw) {
            Ok(m) => m,
            Err(err) => {
                findings.push(DoctorFinding {
                    severity: DiagnosticSeverity::Critical,
                    code: "CORRUPT_BACKUP_MANIFEST".to_owned(),
                    message: format!(
                        "Invalid backup manifest '{}': {}",
                        mpath.display(),
                        err.message
                    ),
                    recommendation: "Do not rely on this backup; take and verify a new backup"
                        .to_owned(),
                });
                continue;
            }
        };

        let mut checksum_ok = true;
        for (fname, expected_sha) in &manifest.file_sha256 {
            if validate_safe_backup_filename(fname).is_err() {
                checksum_ok = false;
                findings.push(DoctorFinding {
                    severity: DiagnosticSeverity::Critical,
                    code: "CORRUPT_BACKUP_FILE".to_owned(),
                    message: format!("Unsafe filename '{fname}' in '{}'", mpath.display()),
                    recommendation: "Discard tampered backup and create a fresh snapshot"
                        .to_owned(),
                });
                continue;
            }
            let fpath = dir.join(fname);
            match sha256_file_hex(&fpath) {
                Ok(actual) if actual == *expected_sha => {}
                Ok(actual) => {
                    checksum_ok = false;
                    findings.push(DoctorFinding {
                        severity: DiagnosticSeverity::Critical,
                        code: "CORRUPT_BACKUP_FILE".to_owned(),
                        message: format!(
                            "Backup file '{}' checksum mismatch (expected {expected_sha}, got {actual})",
                            fpath.display()
                        ),
                        recommendation: "Backup is damaged; do not restore from it and take a new verified backup".to_owned(),
                    });
                }
                Err(err) => {
                    checksum_ok = false;
                    findings.push(DoctorFinding {
                        severity: DiagnosticSeverity::Critical,
                        code: "CORRUPT_BACKUP_FILE".to_owned(),
                        message: format!(
                            "Missing or unreadable backup file '{}': {}",
                            fpath.display(),
                            err.message
                        ),
                        recommendation: "Backup is incomplete; take and verify a fresh backup"
                            .to_owned(),
                    });
                }
            }
        }

        if checksum_ok && !manifest.verified {
            let dir_str = redact_secrets(&dir.display().to_string());
            unverified_backups.push(dir_str.clone());
            findings.push(DoctorFinding {
                severity: DiagnosticSeverity::Warning,
                code: "UNVERIFIED_BACKUP".to_owned(),
                message: format!(
                    "Backup snapshot '{dir_str}' has verified=false and has not completed a restore verification drill"
                ),
                recommendation: format!("Run `rustsql verify --backup-dir \"{dir_str}\"`"),
            });
        }
    }
}

/// Strictly read-only diagnostic check on `data_dir` (without backup directory inspection).
pub fn doctor_report(data_dir: impl AsRef<Path>) -> Result<DoctorReport, SqlError> {
    doctor_report_with_backup(data_dir, None)
}

/// Strictly read-only diagnostic check on `data_dir` and optional `backup_dir`.
///
/// Never mutates data files, never attempts automatic destructive repair, flags corrupt files,
/// duplicate/redundant indexes, unindexed foreign keys, pending WAL bytes, and unverified backups,
/// and redacts any secret-like strings from diagnostic output.
pub fn doctor_report_with_backup(
    data_dir: impl AsRef<Path>,
    backup_dir: Option<&Path>,
) -> Result<DoctorReport, SqlError> {
    let dir = data_dir.as_ref();
    let status = status_report(dir)?;
    let mut findings = Vec::new();
    let mut duplicate_indexes = Vec::new();
    let mut unverified_backups = Vec::new();

    if !status.initialized {
        findings.push(DoctorFinding {
            severity: DiagnosticSeverity::Warning,
            code: "UNINITIALIZED_DATA_DIR".to_owned(),
            message: format!(
                "Data directory '{}' does not contain an initialized '{DB_FILE_NAME}'",
                status.data_dir
            ),
            recommendation: "Initialize by running SQL or restoring a verified backup".to_owned(),
        });
    } else if !status.healthy {
        let is_locked = status
            .error
            .as_deref()
            .is_some_and(|e| e.contains("already locked"));
        if is_locked {
            findings.push(DoctorFinding {
                severity: DiagnosticSeverity::Warning,
                code: "DIRECTORY_LOCKED".to_owned(),
                message: status
                    .error
                    .clone()
                    .unwrap_or_else(|| "Data directory is locked by a running server".to_owned()),
                recommendation: "Stop the running RustSQL server (or inspect a quiescent backup) to run offline read-only integrity diagnostics.".to_owned(),
            });
        } else {
            findings.push(DoctorFinding {
                severity: DiagnosticSeverity::Critical,
                code: "CORRUPT_STORAGE".to_owned(),
                message: status
                    .error
                    .clone()
                    .unwrap_or_else(|| "Storage integrity check failed".to_owned()),
                recommendation: "Read-only diagnosis only (no automatic destructive repair). Preserve files and restore from a verified backup into a fresh directory.".to_owned(),
            });
        }
    } else if let Ok((catalog, _)) = open_readonly_catalog(dir) {
        let table_names: Vec<String> = catalog.table_names().map(str::to_owned).collect();
        for name in &table_names {
            if let Ok(schema) = catalog.get_schema(name) {
                for dup in find_duplicate_indexes(schema) {
                    findings.push(DoctorFinding {
                        severity: DiagnosticSeverity::Warning,
                        code: "DUPLICATE_INDEX".to_owned(),
                        message: dup.reason.clone(),
                        recommendation: format!(
                            "Consider dropping redundant index via `ALTER TABLE {} DROP INDEX {};`",
                            quote_ident(&dup.table),
                            quote_ident(&dup.index_name)
                        ),
                    });
                    duplicate_indexes.push(dup);
                }

                for fk in &schema.foreign_keys {
                    let covered_by_pk = schema.pk_cols().starts_with(&fk.columns);
                    let covered_by_idx = schema
                        .indexes
                        .iter()
                        .any(|idx| idx.columns.starts_with(&fk.columns));
                    if !covered_by_pk && !covered_by_idx {
                        let col_names = fk
                            .columns
                            .iter()
                            .map(|&c| schema.columns[c].name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        let idx_suffix = fk
                            .columns
                            .iter()
                            .map(|&c| schema.columns[c].name.as_str())
                            .collect::<Vec<_>>()
                            .join("_");
                        let quoted_cols = fk
                            .columns
                            .iter()
                            .map(|&c| quote_ident(&schema.columns[c].name))
                            .collect::<Vec<_>>()
                            .join(", ");
                        findings.push(DoctorFinding {
                            severity: DiagnosticSeverity::Info,
                            code: "UNINDEXED_FOREIGN_KEY".to_owned(),
                            message: format!(
                                "Foreign key '{}.{}' on column(s) '{}' has no leading index",
                                schema.name, fk.name, col_names
                            ),
                            recommendation: format!(
                                "Consider adding an index: `ALTER TABLE {} ADD INDEX idx_{idx_suffix} ({quoted_cols});`",
                                quote_ident(&schema.name),
                            ),
                        });
                    }
                }
            }
        }

        let auth_path = dir.join("rustsql.auth");
        if auth_path.exists() {
            match crate::auth::AccountStore::open_existing(&auth_path) {
                Ok(store) => {
                    for conflict in store.find_legacy_table_grant_conflicts(&catalog) {
                        findings.push(DoctorFinding {
                            severity: DiagnosticSeverity::Critical,
                            code: "LEGACY_TABLE_GRANT_CONFLICT".to_owned(),
                            message: conflict.to_string(),
                            recommendation: format!(
                                "Run `rustsql auth-upgrade --data-dir {} --clear-conflicting-grants` to remove conflicting legacy V1 table grants and upgrade rustsql.auth to v2, then reapply exact-case GRANT statements.",
                                dir.display()
                            ),
                        });
                    }
                }
                Err(err) => {
                    findings.push(DoctorFinding {
                        severity: DiagnosticSeverity::Critical,
                        code: "CORRUPT_AUTH_FILE".to_owned(),
                        message: format!(
                            "Failed to read '{}': {}",
                            auth_path.display(),
                            redact_secrets(&err.to_string())
                        ),
                        recommendation:
                            "Verify file permissions/integrity or restore `rustsql.auth` from a verified backup."
                                .to_owned(),
                    });
                }
            }
        }

        if status.wal_pending_bytes > 0 {
            findings.push(DoctorFinding {
                severity: DiagnosticSeverity::Info,
                code: "WAL_PENDING_CHECKPOINT".to_owned(),
                message: format!(
                    "WAL contains {} uncheckpointed byte(s) beyond header",
                    status.wal_pending_bytes
                ),
                recommendation: "Run a clean checkpoint or backup to flush and recycle WAL"
                    .to_owned(),
            });
        }
    }

    if let Some(bdir) = backup_dir {
        inspect_backup_dir_readonly(bdir, &mut findings, &mut unverified_backups);
    }

    let healthy = status.healthy
        && !findings
            .iter()
            .any(|f| f.severity == DiagnosticSeverity::Critical);

    Ok(DoctorReport {
        status,
        findings,
        duplicate_indexes,
        unverified_backups,
        healthy,
    })
}

/// Computes a deterministic SHA-256 hex string of arbitrary bytes (useful for comparing artifacts).
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn composite_pk_schema(pk_columns: Vec<usize>) -> TableSchema {
        let pk_index = if pk_columns.len() == 1 {
            Some(pk_columns[0])
        } else {
            None
        };
        let pk0 = pk_columns.contains(&0);
        let pk1 = pk_columns.contains(&1);
        TableSchema {
            name: "memberships".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "tenant_id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: pk0,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: crate::collation::Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "member_id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: pk1,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: crate::collation::Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "role".to_owned(),
                    col_type: ColumnType::Varchar(32),
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: crate::collation::Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index,
            pk_columns,
            indexes: Vec::new(),
            column_defaults: vec![None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: crate::collation::Collation::Utf8mb4Bin,
            extra: None,
        }
    }

    #[test]
    fn schema_hash_distinguishes_composite_pk_columns_and_order() {
        let heap = hash_logical_schema(&composite_pk_schema(Vec::new()));
        let single = hash_logical_schema(&composite_pk_schema(vec![0]));
        let comp_ab = hash_logical_schema(&composite_pk_schema(vec![0, 1]));
        let comp_ba = hash_logical_schema(&composite_pk_schema(vec![1, 0]));

        assert_ne!(heap, single);
        assert_ne!(heap, comp_ab);
        assert_ne!(single, comp_ab);
        assert_ne!(comp_ab, comp_ba);
    }

    #[test]
    fn schema_hash_distinguishes_temporal_fsp() {
        let make_ts_schema = |col_type: ColumnType, fsp: u8| TableSchema {
            name: "events".to_owned(),
            columns: vec![ColumnDef {
                name: "created_at".to_owned(),
                col_type,
                temporal_fsp: fsp,
                not_null: true,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            }],
            pk_index: None,
            pk_columns: Vec::new(),
            indexes: Vec::new(),
            column_defaults: vec![None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: crate::collation::Collation::Utf8mb4Bin,
            extra: None,
        };

        let dt0 = make_ts_schema(ColumnType::DateTime, 0);
        let dt3 = make_ts_schema(ColumnType::DateTime, 3);
        let dt6 = make_ts_schema(ColumnType::DateTime, 6);
        let ts0 = make_ts_schema(ColumnType::Timestamp, 0);
        let ts3 = make_ts_schema(ColumnType::Timestamp, 3);

        assert_ne!(hash_logical_schema(&dt0), hash_logical_schema(&dt3));
        assert_ne!(hash_logical_schema(&dt3), hash_logical_schema(&dt6));
        assert_ne!(hash_logical_schema(&ts0), hash_logical_schema(&ts3));
        assert_ne!(hash_logical_schema(&dt3), hash_logical_schema(&ts3));
        // V1 hash stays untouched for legacy backup manifest compatibility.
        assert_eq!(hash_logical_schema_v1(&dt0), hash_logical_schema_v1(&dt3));
    }

    #[test]
    fn preview_alter_and_duplicate_index_check_handle_composite_pk() {
        let mut schema = composite_pk_schema(vec![0, 1]);
        schema.indexes.push(IndexDef::plain(
            "idx_dup_pk".to_owned(),
            vec![0, 1],
            false,
            0,
        ));
        let dups = find_duplicate_indexes(&schema);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].index_name, "idx_dup_pk");
        assert_eq!(dups[0].shadowed_by, "PRIMARY");

        let mut catalog = Catalog::new();
        catalog
            .create_table(composite_pk_schema(vec![0, 1]))
            .expect("create table");

        let drop_pk = preview_alter(
            &mut catalog,
            "ALTER TABLE memberships DROP COLUMN member_id",
        )
        .expect("preview drop pk");
        assert!(!drop_pk.safe_to_execute);
        assert!(
            drop_pk
                .precheck_errors
                .iter()
                .any(|e| e.contains("PRIMARY KEY"))
        );

        let add_pk = preview_alter(
            &mut catalog,
            "ALTER TABLE memberships ADD COLUMN extra INT PRIMARY KEY",
        )
        .expect("preview add pk");
        assert!(!add_pk.safe_to_execute);
        assert!(
            add_pk
                .precheck_errors
                .iter()
                .any(|e| e.contains("Multiple primary key"))
        );

        let add_dup = preview_alter(
            &mut catalog,
            "ALTER TABLE memberships ADD INDEX idx_tm (tenant_id, member_id)",
        )
        .expect("preview add dup idx");
        assert!(add_dup.safe_to_execute);
        assert!(
            add_dup
                .warnings
                .iter()
                .any(|w| w.contains("duplicates the table PRIMARY KEY"))
        );
    }

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let mut r = [0u8; 8];
            let _ = getrandom::getrandom(&mut r);
            let seq = VERIFY_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "rustsql_admin_test_{tag}_{}_{}_{:016x}",
                std::process::id(),
                seq,
                u64::from_le_bytes(r)
            ));
            fs::create_dir_all(&p).expect("create test temp dir");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn restore_and_verify_accept_both_v1_legacy_and_v2_backup_manifests() {
        let src_dir = TestTempDir::new("src");
        let bkp_v2 = TestTempDir::new("bkp_v2");
        let bkp_v1 = TestTempDir::new("bkp_v1");
        let restore_v1 = TestTempDir::new("restore_v1");

        {
            let mut session = Session::open(src_dir.path()).expect("open");
            session
                .execute_one(
                    "CREATE TABLE legacy_t (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL)",
                )
                .expect("create");
            session
                .execute_one("INSERT INTO legacy_t VALUES (1, 'alpha'), (2, 'beta')")
                .expect("insert");
            session.flush().expect("flush");
        }

        let manifest_v2 = backup_data_dir(src_dir.path(), bkp_v2.path()).expect("create v2 backup");
        assert_eq!(manifest_v2.format_version, BACKUP_FORMAT_VERSION);
        verify_backup(bkp_v2.path()).expect("verify v2 backup");

        // Synthesize a pre-upgrade V1 manifest for the exact same backed-up files.
        for name in manifest_v2.file_sha256.keys() {
            fs::copy(bkp_v2.path().join(name), bkp_v1.path().join(name)).expect("copy file");
        }
        let mut cat = Catalog::open(src_dir.path()).expect("open src");
        let v1_digests =
            compute_table_digests_for_version(&mut cat, BACKUP_FORMAT_VERSION_V1).expect("v1");
        assert_ne!(
            v1_digests["legacy_t"].schema_sha256,
            manifest_v2.table_digests["legacy_t"].schema_sha256
        );
        let mut manifest_v1 = manifest_v2.clone();
        manifest_v1.format_version = BACKUP_FORMAT_VERSION_V1;
        manifest_v1.table_digests = v1_digests;
        fs::write(
            bkp_v1.path().join(BACKUP_MANIFEST_FILE),
            serialize_manifest_json(&manifest_v1),
        )
        .expect("write v1 manifest");

        let v1_rep = verify_backup(bkp_v1.path()).expect("verify v1 backup");
        assert!(v1_rep.verified);
        let restored = restore_backup(bkp_v1.path(), restore_v1.path()).expect("restore v1");
        assert_eq!(restored.total_rows, 2);
    }

    /// An older version may have computed other values for `VIRTUAL` columns than this one.
    #[test]
    fn older_backups_with_virtual_columns_restore() {
        let src = TestTempDir::new("virtual_src");
        let bkp = TestTempDir::new("virtual_bkp");
        let dst = TestTempDir::new("virtual_dst");
        let refused = TestTempDir::new("virtual_refused");
        let mut session = Session::open(src.path()).unwrap();
        for sql in [
            "CREATE TABLE v (id INT PRIMARY KEY, d INT AS (id * 2) VIRTUAL, KEY d (d))",
            "CREATE TABLE p (id INT PRIMARY KEY)",
            "INSERT INTO v (id) VALUES (1), (2)",
            "INSERT INTO p VALUES (1)",
        ] {
            session.execute_one(sql).unwrap();
        }
        session.flush().unwrap();
        drop(session);
        let mut manifest = backup_data_dir(src.path(), bkp.path()).unwrap();
        let mut catalog = Catalog::open(src.path()).unwrap();
        let old = compute_table_digests_for_version(&mut catalog, BACKUP_FORMAT_VERSION_V3);
        drop(catalog);
        let old = old.unwrap();
        // Only the table with the computed column has another digest than in the current format.
        assert_eq!(old["p"], manifest.table_digests["p"]);
        assert_ne!(old["v"], manifest.table_digests["v"]);
        manifest.format_version = BACKUP_FORMAT_VERSION_V3;
        manifest.table_digests = old;
        let write = |manifest: &BackupManifest| {
            let json = serialize_manifest_json(manifest);
            fs::write(bkp.path().join(BACKUP_MANIFEST_FILE), json).unwrap();
        };
        let other = "0".repeat(64);
        manifest.table_digests.get_mut("v").unwrap().rows_sha256 = other.clone();
        write(&manifest);
        assert_eq!(
            restore_backup(bkp.path(), dst.path()).unwrap().total_rows,
            3
        );
        manifest.table_digests.get_mut("p").unwrap().rows_sha256 = other;
        write(&manifest);
        let err = restore_backup(bkp.path(), refused.path()).unwrap_err();
        assert!(err.message.contains("digests do not match"), "{err}");
    }

    #[test]
    fn logical_dump_and_import_preserve_auto_increment_after_deleting_highest_id() {
        let src_dir = TestTempDir::new("ai_src");
        let dst_dir = TestTempDir::new("ai_dst");

        let sql_dump = {
            let mut session = Session::open(src_dir.path()).expect("open src");
            session
                .execute_one(
                    "CREATE TABLE seq_t (id BIGINT PRIMARY KEY AUTO_INCREMENT, label VARCHAR(32))",
                )
                .expect("create");
            session
                .execute_one("INSERT INTO seq_t (label) VALUES ('one'), ('two')")
                .expect("insert");
            session
                .execute_one("DELETE FROM seq_t WHERE id = 2")
                .expect("delete highest");
            session.flush().expect("flush");
            drop(session);
            let mut cat = Catalog::open(src_dir.path()).expect("reopen cat");
            export_logical_sql(&mut cat).expect("export")
        };
        assert!(
            sql_dump.contains("AUTO_INCREMENT=3"),
            "logical dump must preserve next_auto_inc=3 after deleting id=2:\n{sql_dump}"
        );

        let mut restored = Session::open(dst_dir.path()).expect("open dst");
        import_logical_sql(&mut restored, &sql_dump).expect("import");
        restored
            .execute_one("INSERT INTO seq_t (label) VALUES ('three')")
            .expect("insert post-restore");
        assert_eq!(restored.last_insert_id(), 3);
    }

    #[test]
    fn paths_overlap_catches_nonexistent_subpaths_and_parent_traversal() {
        let root = TestTempDir::new("overlap");
        let backup = root.path().join("backup");
        let sibling = root.path().join("backup_2");
        fs::create_dir_all(&backup).expect("create backup");
        fs::create_dir_all(&sibling).expect("create sibling");

        // Existing vs nonexistent child subpath inside it.
        assert!(paths_overlap(&backup, &backup.join("nonexistent/nested")));
        assert!(paths_overlap(&backup.join("nonexistent/nested"), &backup));
        // Nonexistent path traversing back into backup via `..`.
        assert!(paths_overlap(
            &backup,
            &sibling.join("..").join("backup").join("sub")
        ));
        // Nonexistent subpath escaping backup via `..` into sibling does NOT overlap backup.
        assert!(!paths_overlap(
            &backup,
            &backup
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("backup_2")
        ));
        // Sibling with shared prefix string does NOT overlap.
        assert!(!paths_overlap(&backup, &sibling));
        assert!(!paths_overlap(&backup, &sibling.join("sub")));
    }

    #[test]
    fn pitr_to_time_us_default_and_report_iso_utc_format() {
        let ts = parse_pitr_timestamp_utc("2026-12-18T12:34:56.789012Z").expect("parse");
        let opts = PitrRestoreOptions::to_time_us(ts, true);
        assert!(opts.require_target_reached);

        let report = PitrRestoreReport {
            backup_dir: PathBuf::from("backup"),
            archive_dir: PathBuf::from("archive"),
            target_dir: PathBuf::from("target"),
            base_files_verified: 2,
            recovery: PitrRecoveryReport {
                base_checkpoint_lsn: 1,
                segments_scanned: 1,
                segments_replayed: 1,
                replayed_txs: 1,
                replayed_pages: 1,
                skipped_txs_after_target: 0,
                discarded_uncommitted_txs: 0,
                stopped_at_lsn: 5,
                stopped_at_tx_id: 1,
                stopped_at_ts_us: Some(ts),
                target_reached: true,
                next_wal_generation: 3,
            },
            new_timeline_id: "0123456789abcdef0123456789abcdef".to_owned(),
            tables_verified: 0,
            total_rows: 0,
            table_digests: BTreeMap::new(),
            integrity_ok: true,
            fk_integrity_ok: true,
            broken_foreign_keys: Vec::new(),
            verified: true,
        };
        let rendered = report.to_string();
        assert!(
            rendered.contains("stopped_at_time_utc: 2026-12-18T12:34:56.789012Z"),
            "unexpected display:\n{rendered}"
        );
        assert!(
            rendered.contains("new_timeline_id: 0123456789abcdef0123456789abcdef"),
            "unexpected display:\n{rendered}"
        );
    }

    #[test]
    fn backup_with_wal_archive_rejects_overlaps_and_archives_pending_wal() {
        let root = TestTempDir::new("bkp_arch");
        let data = root.path().join("data");
        let backup = root.path().join("backup");
        let archive = root.path().join("archive");

        {
            let mut s = Session::open(&data).expect("open");
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.execute_one("INSERT INTO t VALUES (1)").expect("insert");
            // Intentionally drop without flush so WAL has uncheckpointed frames!
        }

        // Nonexistent nested overlap checks fail closed before touching disk.
        let err = backup_data_dir_with_wal_archive(&data, data.join("sub/bkp"), None)
            .expect_err("dst inside src must fail");
        assert!(err.message.contains("overlap"), "{}", err.message);

        let err2 = backup_data_dir_with_wal_archive(&data, &backup, Some(&data.join("arch")))
            .expect_err("arch inside src must fail");
        assert!(err2.message.contains("overlap"), "{}", err2.message);

        let err3 = backup_data_dir_with_wal_archive(&data, &backup, Some(&backup.join("arch")))
            .expect_err("arch inside dst must fail");
        assert!(err3.message.contains("overlap"), "{}", err3.message);

        let err4 = archive_live_wal_snapshot(&data, data.join("nested_arch"))
            .expect_err("archive_live_wal_snapshot overlap must fail");
        assert!(err4.message.contains("overlap"), "{}", err4.message);

        // Valid backup with wal_archive_dir archives the pending WAL generation cleanly.
        let manifest = backup_data_dir_with_wal_archive(&data, &backup, Some(&archive))
            .expect("backup with wal archive");
        assert!(manifest.backup_lsn.is_some());
        assert!(manifest.wal_generation.is_some());
        assert!(manifest.timeline_id.is_some());
        assert!(
            !backup.join(WAL_ARCHIVE_CONFIG_FILE).exists(),
            "backup must not copy rustsql.archive.json"
        );

        let report = verify_wal_archive_dir(&archive).expect("verify archive");
        assert!(report.verified);
        assert_eq!(report.segments.len(), 1);
    }

    #[test]
    fn pitr_restore_enforces_live_wal_overlap_timeline_mismatch_and_min_next_gen() {
        let root = TestTempDir::new("pitr_harden");
        let data_a = root.path().join("data_a");
        let backup_a = root.path().join("backup_a");
        let arch_a = root.path().join("arch_a");
        let data_b = root.path().join("data_b");
        let arch_b = root.path().join("arch_b");

        // Advance DB A to wal_generation >= 3 with small LSN, archiving gens 1 & 2.
        {
            let mut s = Session::with_owned_catalog(
                SessionConfig::default(),
                Catalog::open_with_config(
                    &data_a,
                    PersistentStoreConfig {
                        wal_archive_dir: Some(arch_a.clone()),
                        ..PersistentStoreConfig::default()
                    },
                )
                .expect("open A"),
            );
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.flush().expect("cp 1");
            s.execute_one("INSERT INTO t VALUES (1)").expect("insert");
            s.flush().expect("cp 2");
        }
        let manifest_a =
            backup_data_dir_with_wal_archive(&data_a, &backup_a, Some(&arch_a)).expect("backup A");
        let base_gen_a = manifest_a.wal_generation.expect("wal_generation");
        assert!(base_gen_a >= 3);

        // 1. Live WAL overlap check rejects target inside live WAL's parent dir.
        let overlap_err = restore_backup_pitr(
            &backup_a,
            &arch_a,
            data_a.join("nested_restore"),
            &PitrRestoreOptions::latest().with_live_wal(data_a.join(WAL_FILE_NAME)),
        )
        .expect_err("target inside live WAL parent must fail");
        assert!(
            overlap_err.message.contains("live WAL directory"),
            "{}",
            overlap_err.message
        );

        // 2. M2: Restoring with 0 post-backup segments still advances next_wal_generation >= base_gen + 1.
        let target_zero = root.path().join("target_zero");
        let rep = restore_backup_pitr(
            &backup_a,
            &arch_a,
            &target_zero,
            &PitrRestoreOptions::latest(),
        )
        .expect("restore with only pre-backup segments");
        assert_eq!(rep.recovery.segments_replayed, 0);
        assert!(rep.recovery.next_wal_generation > base_gen_a);
        assert!(!rep.new_timeline_id.is_empty());
        assert_ne!(
            Some(rep.new_timeline_id.as_str()),
            manifest_a.timeline_id.as_deref()
        );
        let post_hdr =
            WalHeader::decode_and_verify(&fs::read(target_zero.join(WAL_FILE_NAME)).expect("wal"))
                .expect("hdr");
        assert_eq!(post_hdr.wal_generation, rep.recovery.next_wal_generation);

        // 3. H2: Separate timeline DB B (wal_generation = 1) committing past A's backup_lsn must fail closed!
        {
            let mut s = Session::with_owned_catalog(
                SessionConfig::default(),
                Catalog::open_with_config(
                    &data_b,
                    PersistentStoreConfig {
                        wal_archive_dir: Some(arch_b.clone()),
                        ..PersistentStoreConfig::default()
                    },
                )
                .expect("open B"),
            );
            s.execute_one("CREATE TABLE other (id INT PRIMARY KEY)")
                .expect("create B");
            for i in 1..=12 {
                s.execute_one(&format!("INSERT INTO other VALUES ({i})"))
                    .expect("insert B");
            }
            // Test live WAL mismatch BEFORE flushing gen 1 of B.
            let target_live_mismatch = root.path().join("target_live_mismatch");
            let live_err = restore_backup_pitr(
                &backup_a,
                &arch_a,
                &target_live_mismatch,
                &PitrRestoreOptions::latest().with_live_wal(data_b.join(WAL_FILE_NAME)),
            )
            .expect_err("wrong-timeline live WAL must fail");
            assert!(
                live_err.message.contains("timeline mismatch"),
                "{}",
                live_err.message
            );
            assert!(!target_live_mismatch.exists());

            // Flush B so gen 1 is archived in arch_b with last_commit_lsn > A's backup_lsn.
            s.flush().expect("flush B");
        }
        let target_arch_mismatch = root.path().join("target_arch_mismatch");
        let arch_err = restore_backup_pitr(
            &backup_a,
            &arch_b,
            &target_arch_mismatch,
            &PitrRestoreOptions::latest(),
        )
        .expect_err("wrong-timeline archived WAL must fail");
        assert!(
            arch_err.message.contains("timeline mismatch"),
            "{}",
            arch_err.message
        );
        assert!(!target_arch_mismatch.exists());
    }

    #[test]
    fn manifest_timeline_id_roundtrip_and_legacy_target_time_rejection() {
        let root = TestTempDir::new("manifest_tid");
        let data = root.path().join("data");
        let backup = root.path().join("backup");
        let arch = root.path().join("arch");
        let target = root.path().join("target");

        {
            let mut s = Session::open(&data).expect("open");
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.execute_one("INSERT INTO t VALUES (1)").expect("insert");
            s.flush().expect("flush");
        }
        let manifest = backup_data_dir(&data, &backup).expect("backup");
        let tid = manifest.timeline_id.clone().expect("timeline_id");
        assert_eq!(tid.len(), 32);

        let parsed = parse_manifest_json(&serialize_manifest_json(&manifest)).expect("roundtrip");
        assert_eq!(parsed, manifest);

        // Corrupt / zero timeline_id must be rejected on parse.
        let bad_hex = serialize_manifest_json(&manifest).replace(&tid, "not-a-valid-hex");
        assert!(parse_manifest_json(&bad_hex).is_err());
        let zero_hex =
            serialize_manifest_json(&manifest).replace(&tid, "00000000000000000000000000000000");
        assert!(parse_manifest_json(&zero_hex).is_err());

        // Legacy manifest without backup_ts_us must fail closed on TargetTimeUs.
        let mut legacy_manifest = manifest.clone();
        legacy_manifest.backup_ts_us = None;
        fs::write(
            backup.join(BACKUP_MANIFEST_FILE),
            serialize_manifest_json(&legacy_manifest),
        )
        .expect("write legacy manifest");
        fs::create_dir_all(&arch).expect("arch dir");
        let err = restore_backup_pitr(
            &backup,
            &arch,
            &target,
            &PitrRestoreOptions::to_time_us(current_utc_datetime_us_precise(), true),
        )
        .expect_err("legacy backup without backup_ts_us must reject TargetTimeUs");
        assert!(
            err.message.contains("legacy backup without backup_ts_us"),
            "unexpected error: {}",
            err.message
        );
        assert!(!target.exists());
    }

    #[test]
    fn disable_wal_archiving_flushes_or_forces_cleanly() {
        let root = TestTempDir::new("disable_arch");
        let data = root.path().join("data");
        let arch = root.path().join("arch");

        // Uninitialized dir fails cleanly.
        assert!(disable_wal_archiving(&data, false).is_err());

        {
            let mut s = Session::open(&data).expect("open");
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.flush().expect("flush");
        }
        // Idempotent when archiving is not enabled.
        let noop = disable_wal_archiving(&data, false).expect("noop disable");
        assert!(!noop.disabled);
        assert!(noop.previous_archive_dir.is_none());

        // Enable archiving via open_with_config, write without flushing, then disable cleanly.
        {
            let mut s = Session::with_owned_catalog(
                SessionConfig::default(),
                Catalog::open_with_config(
                    &data,
                    PersistentStoreConfig {
                        wal_archive_dir: Some(arch.clone()),
                        ..PersistentStoreConfig::default()
                    },
                )
                .expect("open archiving"),
            );
            s.execute_one("INSERT INTO t VALUES (1)").expect("insert");
            // Drop without flushing so pending WAL must be archived by disable_wal_archiving.
        }
        assert!(data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
        let rep = disable_wal_archiving(&data, false).expect("clean disable");
        assert!(rep.disabled);
        assert!(!rep.forced);
        assert!(rep.previous_archive_dir.is_some());
        assert!(!data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
        let arch_rep = verify_wal_archive_dir(&arch).expect("verify arch");
        assert!(arch_rep.verified);
        assert!(!arch_rep.segments.is_empty());

        // Re-enable archiving and test --force break-glass disable.
        {
            let _cat = Catalog::open_with_config(
                &data,
                PersistentStoreConfig {
                    wal_archive_dir: Some(arch.clone()),
                    ..PersistentStoreConfig::default()
                },
            )
            .expect("re-enable archiving");
        }
        assert!(data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
        let forced = disable_wal_archiving(&data, true).expect("force disable");
        assert!(forced.disabled);
        assert!(forced.forced);
        assert!(!data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
    }

    #[test]
    fn restore_backup_forks_timeline_and_resets_wal() {
        let root = TestTempDir::new("restore_fork");
        let src = root.path().join("src");
        let backup = root.path().join("backup");
        let target = root.path().join("target");

        {
            let mut s = Session::open(&src).expect("open src");
            s.execute_one("CREATE TABLE items (id INT PRIMARY KEY, label VARCHAR(32))")
                .expect("create");
            s.execute_one("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta')")
                .expect("insert");
            s.flush().expect("flush");
        }

        let manifest = backup_data_dir(&src, &backup).expect("backup");
        let orig_tid = manifest.timeline_id.clone().expect("source timeline_id");
        let orig_wal_gen = manifest.wal_generation.expect("source wal_generation");

        let report = restore_backup(&backup, &target).expect("restore");
        assert!(report.verified);
        assert_eq!(report.total_rows, 2);

        let restored_sb = read_db_superblock(&target.join(DB_FILE_NAME)).expect("restored sb");
        let restored_tid = format_timeline_id_hex(restored_sb.timeline_id)
            .expect("restored DB must have non-zero timeline_id");
        assert_ne!(
            restored_tid, orig_tid,
            "plain restore_backup must fork onto a distinct timeline_id"
        );

        let wal_bytes = fs::read(target.join(WAL_FILE_NAME)).expect("read restored wal");
        assert_eq!(wal_bytes.len(), WAL_HEADER_SIZE);
        let wal_hdr = WalHeader::decode_and_verify(&wal_bytes).expect("valid fresh WAL header");
        assert!(wal_hdr.wal_generation >= 2);
        assert!(wal_hdr.wal_generation > orig_wal_gen);

        let mut reopened = Catalog::open(&target).expect("reopen restored");
        reopened.verify_integrity().expect("integrity ok");
        assert_eq!(
            scan_catalog_table_rows(&mut reopened, "items")
                .expect("scan")
                .len(),
            2
        );
    }

    #[test]
    fn open_locked_readonly_catalog_enforces_shared_lock_and_zero_writes() {
        let root = TestTempDir::new("locked_ro");
        let data = root.path().join("data");

        {
            let mut s = Session::open(&data).expect("open");
            s.execute_one("CREATE TABLE kv (k INT PRIMARY KEY, v VARCHAR(32))")
                .expect("create");
            s.execute_one("INSERT INTO kv VALUES (1, 'checkpointed')")
                .expect("insert 1");
            s.flush().expect("flush");
            // Leave an uncheckpointed committed row in rustsql.wal to exercise the overlay!
            s.execute_one("INSERT INTO kv VALUES (2, 'wal_only')")
                .expect("insert 2");
        }

        let db_sha_before = sha256_file_hex(&data.join(DB_FILE_NAME)).expect("db sha");
        let wal_sha_before = sha256_file_hex(&data.join(WAL_FILE_NAME)).expect("wal sha");

        // Two concurrent shared read-only snapshots coexist and see both checkpointed and WAL rows.
        {
            let (mut cat1, rep1) =
                open_locked_readonly_catalog(&data, 16).expect("first shared readonly open");
            assert!(rep1.replayed_pages > 0);
            let (mut cat2, _) =
                open_locked_readonly_catalog(&data, 16).expect("second shared readonly open");
            assert_eq!(
                scan_catalog_table_rows(&mut cat1, "kv")
                    .expect("scan 1")
                    .len(),
                2
            );
            assert_eq!(
                scan_catalog_table_rows(&mut cat2, "kv")
                    .expect("scan 2")
                    .len(),
                2
            );

            // Exclusive writer must fail closed while shared readers hold the lock.
            let writer_err =
                Catalog::open(&data).expect_err("exclusive writer must block on shared lock");
            assert!(
                writer_err.message.contains("already locked"),
                "unexpected error: {}",
                writer_err.message
            );
        }

        // Source files must be byte-for-byte untouched.
        assert_eq!(
            sha256_file_hex(&data.join(DB_FILE_NAME)).expect("db sha after"),
            db_sha_before
        );
        assert_eq!(
            sha256_file_hex(&data.join(WAL_FILE_NAME)).expect("wal sha after"),
            wal_sha_before
        );

        // Shared reader must fail closed while an exclusive writer holds the lock.
        {
            let _writer = Catalog::open(&data).expect("exclusive writer after readers dropped");
            let ro_err = open_locked_readonly_catalog(&data, 16)
                .expect_err("shared readonly open must block on exclusive lock");
            assert!(
                ro_err.message.contains("already locked"),
                "unexpected error: {}",
                ro_err.message
            );
        }

        // Shared reader succeeds again once the exclusive writer drops.
        let (mut cat3, _) =
            open_locked_readonly_catalog(&data, 16).expect("shared open after writer drop");
        assert_eq!(
            scan_catalog_table_rows(&mut cat3, "kv")
                .expect("scan 3")
                .len(),
            2
        );
    }

    #[test]
    fn backup_rejects_overlap_with_persisted_wal_archive_under_lock() {
        let root = TestTempDir::new("bkp_persisted_overlap");
        let data = root.path().join("data");
        let arch = root.path().join("arch");
        let nested_in_arch = arch.join("nested_backup");
        let disjoint_backup = root.path().join("backup_ok");

        {
            let mut s = Session::with_owned_catalog(
                SessionConfig::default(),
                Catalog::open_with_config(
                    &data,
                    PersistentStoreConfig {
                        wal_archive_dir: Some(arch.clone()),
                        ..PersistentStoreConfig::default()
                    },
                )
                .expect("open archiving"),
            );
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.execute_one("INSERT INTO t VALUES (1)").expect("insert");
            // Drop without flushing so pending WAL remains unarchived before backup runs.
        }
        assert!(data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
        let wal_sha_before = sha256_file_hex(&data.join(WAL_FILE_NAME)).expect("wal sha");

        // Plain `backup_data_dir` (wal_archive_dir = None) must load persisted rustsql.archive.json
        // under the exclusive lock and reject overlap with `arch` BEFORE WAL recovery/recycle or creating dst!
        let err = backup_data_dir(&data, &nested_in_arch)
            .expect_err("backup inside persisted WAL archive must fail");
        assert!(
            err.message.contains("overlap"),
            "unexpected error: {}",
            err.message
        );
        assert!(
            !nested_in_arch.exists(),
            "rejected backup must not create output directory"
        );
        assert_eq!(
            sha256_file_hex(&data.join(WAL_FILE_NAME)).expect("wal sha unchanged"),
            wal_sha_before,
            "rejected backup must not touch or recycle source WAL"
        );

        let err_same =
            backup_data_dir(&data, &arch).expect_err("backup equal to persisted archive must fail");
        assert!(
            err_same.message.contains("overlap"),
            "unexpected error: {}",
            err_same.message
        );

        // Disjoint backup target succeeds and archives pending WAL into persisted `arch`.
        let manifest = backup_data_dir(&data, &disjoint_backup).expect("disjoint backup");
        assert_eq!(manifest.total_rows, 1);
        let arch_rep = verify_wal_archive_dir(&arch).expect("verify archive");
        assert!(arch_rep.verified);
        assert_eq!(arch_rep.segments.len(), 1);
    }

    #[test]
    fn finalize_restore_marker_sync_failure_preserves_full_file_set_and_stays_consistent() {
        let root = TestTempDir::new("finalize_marker_fail");
        let src = root.path().join("src");
        let dir = root.path().join("target");
        fs::create_dir_all(&dir).expect("create target");

        {
            let mut srv = crate::server::LoopbackServer::bind(
                crate::server::ServerConfig::new(0, "root", "rootpw", "app")
                    .with_data_dir(src.clone()),
            )
            .expect("start seed server");
            let mut s =
                Session::with_shared_catalog(SessionConfig::default(), srv.catalog().clone());
            s.execute_one("CREATE TABLE t (id INT PRIMARY KEY)")
                .expect("create");
            s.execute_one("INSERT INTO t VALUES (42)").expect("insert");
            s.flush().expect("flush");
            srv.shutdown();
        }
        for name in ["rustsql.auth", WAL_FILE_NAME, DB_FILE_NAME] {
            fs::copy(src.join(name), dir.join(name)).expect("copy file");
        }

        let marker_path = dir.join(RESTORE_IN_PROGRESS_MARKER);
        let mut marker_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&marker_path)
            .expect("create marker");
        marker_file
            .write_all(RESTORE_MARKER_IN_PROGRESS)
            .expect("write in-progress");
        marker_file.sync_all().expect("sync in-progress");

        // Injected sync failure during final completion marker write must return Err AND leave
        // every published file untouched.
        let err = finalize_restore_marker(&marker_path, marker_file, |_| {
            Err(std::io::Error::other("injected marker sync failure"))
        })
        .expect_err("marker sync failure must return Err");
        assert!(
            err.message
                .contains("failed to durably mark restore completion"),
            "unexpected error: {}",
            err.message
        );
        for name in ["rustsql.auth", WAL_FILE_NAME, DB_FILE_NAME] {
            assert!(
                dir.join(name).exists(),
                "published file '{name}' must never be deleted on marker sync failure"
            );
        }

        // Complete marker bytes match the intact file set; non-complete bytes still fail closed.
        let store =
            crate::auth::AccountStore::open_existing(dir.join("rustsql.auth")).expect("accounts");
        assert!(store.has_super_or_admin("root", crate::auth::DEFAULT_ACCOUNT_HOST));
        let mut s = Session::open(&dir).expect("complete intact database opens cleanly");
        let rows = s.execute_one("SELECT id FROM t").expect("select");
        match rows {
            QueryOutput::Rows { rows, .. } => assert_eq!(rows, vec![vec![Value::Int(42)]]),
            other => panic!("unexpected output: {other:?}"),
        }

        for non_complete in [RESTORE_MARKER_IN_PROGRESS, b"comp".as_slice()] {
            fs::write(&marker_path, non_complete).expect("write non-complete marker");
            let check_err =
                check_restore_marker(&dir, false).expect_err("non-complete marker must fail");
            assert!(
                check_err.to_string().contains("incomplete restore"),
                "unexpected check error: {check_err}"
            );
        }
    }
}
