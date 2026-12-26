//! Block O: `performance_schema` virtual table schemas, materialization, canonical virtual-schema
//! table lists, per-session status counters, and `SHOW [GLOBAL|SESSION] STATUS` row builders.
//!
//! Designed so schema inspection (`DESCRIBE` / `SHOW COLUMNS` / `PREPARE`) never materializes rows
//! or acquires storage/observability locks, and `performance_schema` reads never acquire `L2`
//! (`SharedCatalog::lock`) when there are no active row locks or lock waits.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use crate::catalog::{
    Catalog, ColumnDef, SharedCatalog, Table, TableSchema, split_storage_table_key,
};
use crate::observability::{MAX_PS_LOCK_ROWS, ObservabilityRegistry, SimpleCommand, StatementKind};
use crate::storage::RecoveryMetrics;
use crate::storage::lock_mgr::{LockIndex, LockManagerMetrics, LockMode, LockShape};
use crate::storage::mvcc::MvccMetrics;
use crate::storage::pager::PagerMetrics;
use crate::storage::tx::WalMetrics;
use crate::types::{ColumnType, Value};

/// Canonical alphabetically sorted list of `INFORMATION_SCHEMA` virtual tables.
pub const INFO_SCHEMA_TABLES: &[&str] = &[
    "CHARACTER_SETS",
    "CHECK_CONSTRAINTS",
    "COLLATIONS",
    "COLLATION_CHARACTER_SET_APPLICABILITY",
    "COLUMNS",
    "COLUMN_PRIVILEGES",
    "COLUMN_STATISTICS",
    "ENGINES",
    "EVENTS",
    "FILES",
    "KEY_COLUMN_USAGE",
    "PARAMETERS",
    "PARTITIONS",
    "PLUGINS",
    "REFERENTIAL_CONSTRAINTS",
    "ROUTINES",
    "SCHEMATA",
    "SCHEMA_PRIVILEGES",
    "STATISTICS",
    "TABLES",
    "TABLE_CONSTRAINTS",
    "TABLE_PRIVILEGES",
    "TRIGGERS",
    "USER_PRIVILEGES",
    "VIEWS",
    "VIEW_TABLE_USAGE",
];

/// Canonical alphabetically sorted list of `performance_schema` virtual tables.
pub const PERF_SCHEMA_TABLES: &[&str] = &[
    "data_lock_waits",
    "data_locks",
    "events_statements_summary_by_digest",
    "global_status",
    "global_variables",
    "persisted_variables",
    "rustsql_storage_metrics",
    "session_status",
    "session_variables",
];

/// Per-session counters backing `SHOW SESSION STATUS` and `performance_schema.session_status`.
#[derive(Debug, Clone)]
pub struct SessionStatusCounters {
    pub questions: u64,
    pub queries: u64,
    pub slow_queries: u64,
    pub errors: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub com: [u64; StatementKind::COUNT],
    pub com_stmt_prepare: u64,
    pub com_stmt_execute: u64,
    pub created_tmp_disk_tables: u64,
    pub plan_cache_hits: u64,
    pub plan_cache_misses: u64,
    pub sort_merge_passes: u64,
    /// Cumulative microseconds this session's statements spent blocked on row locks.
    pub session_lock_wait_us: u64,
    pub started_at: Instant,
}

impl Default for SessionStatusCounters {
    fn default() -> Self {
        Self {
            questions: 0,
            queries: 0,
            slow_queries: 0,
            errors: 0,
            bytes_received: 0,
            bytes_sent: 0,
            com: [0; StatementKind::COUNT],
            com_stmt_prepare: 0,
            com_stmt_execute: 0,
            created_tmp_disk_tables: 0,
            plan_cache_hits: 0,
            plan_cache_misses: 0,
            sort_merge_passes: 0,
            session_lock_wait_us: 0,
            started_at: Instant::now(),
        }
    }
}

impl SessionStatusCounters {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn com_count(&self, kind: StatementKind) -> u64 {
        self.com[kind as usize]
    }

    /// Records one executed SQL statement (`COM_QUERY` or `COM_STMT_EXECUTE`).
    pub fn record_query(
        &mut self,
        kind: StatementKind,
        lock_wait_us: u64,
        is_error: bool,
        is_slow: bool,
    ) {
        self.questions = self.questions.saturating_add(1);
        self.queries = self.queries.saturating_add(1);
        let idx = kind as usize;
        self.com[idx] = self.com[idx].saturating_add(1);
        if is_error {
            self.errors = self.errors.saturating_add(1);
        }
        if is_slow {
            self.slow_queries = self.slow_queries.saturating_add(1);
        }
        self.session_lock_wait_us = self.session_lock_wait_us.saturating_add(lock_wait_us);
    }

    /// Records a non-`COM_QUERY` protocol command (`COM_STMT_PREPARE`, `COM_PING`, etc.).
    pub fn record_command(&mut self, cmd: SimpleCommand) {
        self.queries = self.queries.saturating_add(1);
        if matches!(cmd, SimpleCommand::StmtPrepare) {
            self.com_stmt_prepare = self.com_stmt_prepare.saturating_add(1);
        }
    }

    /// Records a `COM_STMT_EXECUTE` command.
    pub fn record_stmt_execute(&mut self) {
        self.com_stmt_execute = self.com_stmt_execute.saturating_add(1);
    }

    /// Records a prepared-statement plan cache hit.
    pub fn record_plan_cache_hit(&mut self) {
        self.plan_cache_hits = self.plan_cache_hits.saturating_add(1);
    }

    /// Records a prepared-statement plan cache miss.
    pub fn record_plan_cache_miss(&mut self) {
        self.plan_cache_misses = self.plan_cache_misses.saturating_add(1);
    }

    /// Adds spilled disk temporary-table and merge-pass counters from one query execution.
    pub fn record_spill_stats(&mut self, tmp_disk_tables: u64, merge_passes: u64) {
        self.created_tmp_disk_tables = self.created_tmp_disk_tables.saturating_add(tmp_disk_tables);
        self.sort_merge_passes = self.sort_merge_passes.saturating_add(merge_passes);
    }

    /// Increments the session error counter for a failed command.
    pub fn record_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
    }

    /// Adds row-lock wait time in microseconds to this session's cumulative lock wait total.
    pub fn record_lock_wait_us(&mut self, us: u64) {
        self.session_lock_wait_us = self.session_lock_wait_us.saturating_add(us);
    }

    /// Adds received wire payload bytes.
    pub fn record_bytes_in(&mut self, n: u64) {
        self.bytes_received = self.bytes_received.saturating_add(n);
    }

    /// Adds sent wire payload bytes.
    pub fn record_bytes_out(&mut self, n: u64) {
        self.bytes_sent = self.bytes_sent.saturating_add(n);
    }

    /// Resets all session counters and restarts the session uptime clock (`COM_RESET_CONNECTION`).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Whole seconds elapsed since session start (or last `reset`).
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

/// Point-in-time storage subsystem telemetry snapshot shared across `SHOW STATUS` and
/// `performance_schema.rustsql_storage_metrics` for both `SharedCatalog` and owned `Catalog`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageStatusSnapshot {
    pub pager: Option<PagerMetrics>,
    pub wal: Option<WalMetrics>,
    pub recovery: Option<RecoveryMetrics>,
    pub replication: crate::replication::ReplicationMetricsSnapshot,
    pub mvcc: MvccMetrics,
    pub locks: LockManagerMetrics,
    pub halted: bool,
}

/// Collects storage telemetry for a standalone owned `Catalog` (embedded mode).
pub fn collect_storage_status_owned(catalog: &Catalog) -> StorageStatusSnapshot {
    match catalog.persistent_store() {
        Some(store) => StorageStatusSnapshot {
            pager: Some(store.pager_metrics()),
            wal: Some(store.wal_coordinator().metrics()),
            recovery: Some(store.recovery_metrics()),
            replication: crate::replication::ReplicationMetricsSnapshot::default(),
            mvcc: MvccMetrics::default(),
            locks: LockManagerMetrics::default(),
            halted: store.is_halted(),
        },
        None => StorageStatusSnapshot::default(),
    }
}

/// Collects storage telemetry for a `SharedCatalog` using exclusively lock-free / non-`L2` getters.
pub fn collect_storage_status_shared(sc: &SharedCatalog) -> StorageStatusSnapshot {
    StorageStatusSnapshot {
        pager: sc.pager_metrics(),
        wal: sc.wal_metrics(),
        recovery: sc.recovery_metrics(),
        replication: sc.replication_metrics_snapshot(),
        mvcc: sc.mvcc_store_metrics(),
        locks: sc.lock_metrics(),
        halted: sc.is_halted(),
    }
}

/// Returns alphabetically sorted `SHOW SESSION STATUS` / `performance_schema.session_status`
/// `(Variable_name, Value)` pairs from per-session counters.
pub fn session_status_rows(counters: &SessionStatusCounters) -> Vec<(&'static str, String)> {
    let items: [(&'static str, u64); 28] = [
        ("Aborted_clients", 0),
        ("Aborted_connects", 0),
        ("Bytes_received", counters.bytes_received),
        ("Bytes_sent", counters.bytes_sent),
        ("Com_admin", counters.com_count(StatementKind::Admin)),
        ("Com_begin", counters.com_count(StatementKind::TxBegin)),
        ("Com_commit", counters.com_count(StatementKind::TxCommit)),
        ("Com_ddl", counters.com_count(StatementKind::Ddl)),
        ("Com_delete", counters.com_count(StatementKind::Delete)),
        ("Com_explain", counters.com_count(StatementKind::Explain)),
        ("Com_insert", counters.com_count(StatementKind::Insert)),
        (
            "Com_rollback",
            counters.com_count(StatementKind::TxRollback),
        ),
        ("Com_select", counters.com_count(StatementKind::Select)),
        ("Com_set", counters.com_count(StatementKind::Set)),
        ("Com_show", counters.com_count(StatementKind::Show)),
        ("Com_stmt_execute", counters.com_stmt_execute),
        ("Com_stmt_prepare", counters.com_stmt_prepare),
        ("Com_update", counters.com_count(StatementKind::Update)),
        ("Connections", 0),
        ("Created_tmp_disk_tables", counters.created_tmp_disk_tables),
        ("Max_used_connections", 0),
        ("Plan_cache_hits", counters.plan_cache_hits),
        ("Plan_cache_misses", counters.plan_cache_misses),
        ("Queries", counters.queries),
        ("Questions", counters.questions),
        ("Slow_queries", counters.slow_queries),
        ("Sort_merge_passes", counters.sort_merge_passes),
        ("Uptime", counters.uptime_secs()),
    ];
    items.into_iter().map(|(k, v)| (k, v.to_string())).collect()
}

/// Returns alphabetically sorted `SHOW [GLOBAL|SESSION] STATUS` `(Variable_name, Value)` rows.
///
/// - When `global` and both `obs` and `shared_cat` are attached, delegates directly to
///   `obs.global_status_rows(sc)` (single lock-free snapshot, zero duplication).
/// - When `global` in embedded mode (no registry or owned catalog), synthesizes the full global
///   catalog from `counters` and storage telemetry.
/// - When `!global`, returns [`session_status_rows`].
pub fn status_rows_for_session(
    global: bool,
    counters: &SessionStatusCounters,
    obs: Option<&ObservabilityRegistry>,
    shared_cat: Option<&SharedCatalog>,
    owned_cat: Option<&Catalog>,
) -> Vec<(&'static str, String)> {
    if !global {
        return session_status_rows(counters);
    }
    if let (Some(reg), Some(sc)) = (obs, shared_cat) {
        return reg.global_status_rows(sc);
    }

    let storage = match (shared_cat, owned_cat) {
        (Some(sc), _) => collect_storage_status_shared(sc),
        (None, Some(cat)) => collect_storage_status_owned(cat),
        (None, None) => StorageStatusSnapshot::default(),
    };
    let pager = storage.pager.unwrap_or_default();
    let wal = storage.wal.unwrap_or_default();
    let recovery = storage.recovery.unwrap_or_default();
    let rep = storage.replication;
    let mvcc = storage.mvcc;
    let locks = storage.locks;
    let uptime = obs.map_or_else(
        || counters.uptime_secs(),
        ObservabilityRegistry::uptime_secs_whole,
    );

    let mut rows = session_status_rows(counters);
    if let Some((_, val)) = rows.iter_mut().find(|(k, _)| *k == "Uptime") {
        *val = uptime.to_string();
    }
    let extra: [(&'static str, u64); 29] = [
        ("Innodb_buffer_pool_pages_data", pager.cached_pages),
        ("Innodb_buffer_pool_pages_dirty", pager.dirty_pages),
        (
            "Innodb_buffer_pool_pages_free",
            pager.max_cached_pages.saturating_sub(pager.cached_pages),
        ),
        ("Innodb_buffer_pool_pages_total", pager.max_cached_pages),
        (
            "Innodb_buffer_pool_read_requests",
            pager.cache_hits.saturating_add(pager.cache_misses),
        ),
        ("Innodb_buffer_pool_reads", pager.disk_reads),
        ("Innodb_row_lock_current_waits", locks.active_waiters as u64),
        ("Innodb_row_lock_time", locks.total_lock_wait_us / 1_000),
        ("Innodb_row_lock_waits", locks.total_lock_waits),
        (
            "Rustsql_mvcc_active_snapshots",
            mvcc.active_snapshots as u64,
        ),
        ("Rustsql_mvcc_undo_bytes", mvcc.retained_undo_bytes as u64),
        ("Rustsql_pager_evictions", pager.evictions),
        ("Rustsql_recovery_duration_ms", recovery.duration_us / 1_000),
        ("Rustsql_replication_applied_lsn", rep.applied_lsn),
        (
            "Rustsql_replication_bytes_received",
            rep.bytes_received_total,
        ),
        ("Rustsql_replication_bytes_sent", rep.bytes_sent_total),
        ("Rustsql_replication_connected", u64::from(rep.connected)),
        (
            "Rustsql_replication_connected_replicas",
            rep.connected_replicas,
        ),
        ("Rustsql_replication_is_replica", u64::from(rep.is_replica)),
        ("Rustsql_replication_lag_lsn", rep.lag_lsn),
        ("Rustsql_replication_lag_ms", rep.lag_us / 1_000),
        ("Rustsql_replication_received_lsn", rep.received_lsn),
        ("Rustsql_replication_reconnects", rep.reconnects_total),
        ("Rustsql_wal_checkpoint_age_bytes", wal.checkpoint_age_bytes),
        ("Rustsql_wal_checkpoint_age_ms", wal.checkpoint_age_ms),
        ("Rustsql_wal_checkpoints", wal.checkpoints),
        ("Rustsql_wal_size_bytes", wal.wal_len),
        ("Threads_connected", 0),
        ("Threads_running", 0),
    ];
    rows.reserve(extra.len());
    for (name, val) in extra {
        rows.push((name, val.to_string()));
    }
    rows.sort_unstable_by(|a, b| a.0.cmp(b.0));
    rows
}

fn make_perf_schema(name: &str, cols: &[(&str, ColumnType, u8, bool)]) -> TableSchema {
    let columns: Vec<ColumnDef> = cols
        .iter()
        .map(|&(cname, col_type, temporal_fsp, not_null)| ColumnDef {
            name: cname.to_owned(),
            col_type,
            temporal_fsp,
            not_null,
            primary_key: false,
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
        })
        .collect();
    let column_defaults = vec![None; columns.len()];
    TableSchema {
        name: name.to_owned(),
        columns,
        pk_index: None,
        pk_columns: Vec::new(),
        indexes: Vec::new(),
        column_defaults,
        foreign_keys: Vec::new(),
        check_constraints: Vec::new(),
        default_collation: crate::collation::Collation::Utf8mb4Bin,
        extra: None,
    }
}

/// Returns the schema-only `TableSchema` for a `performance_schema` virtual table (case-insensitive)
/// WITHOUT materializing rows or acquiring any `L1`/`L2`/`L5a` locks.
pub fn performance_schema_table_schema(table_name: &str) -> Option<TableSchema> {
    if table_name.eq_ignore_ascii_case("events_statements_summary_by_digest") {
        Some(make_perf_schema(
            "events_statements_summary_by_digest",
            &[
                ("SCHEMA_NAME", ColumnType::Varchar(64), 0, false),
                ("DIGEST", ColumnType::Varchar(64), 0, false),
                ("DIGEST_TEXT", ColumnType::Text, 0, false),
                ("COUNT_STAR", ColumnType::BigInt, 0, true),
                ("SUM_TIMER_WAIT", ColumnType::BigInt, 0, true),
                ("MIN_TIMER_WAIT", ColumnType::BigInt, 0, true),
                ("AVG_TIMER_WAIT", ColumnType::BigInt, 0, true),
                ("MAX_TIMER_WAIT", ColumnType::BigInt, 0, true),
                ("SUM_LOCK_TIME", ColumnType::BigInt, 0, true),
                ("SUM_ERRORS", ColumnType::BigInt, 0, true),
                ("SUM_ROWS_AFFECTED", ColumnType::BigInt, 0, true),
                ("SUM_ROWS_SENT", ColumnType::BigInt, 0, true),
                ("FIRST_SEEN", ColumnType::DateTime, 6, false),
                ("LAST_SEEN", ColumnType::DateTime, 6, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("data_locks") {
        Some(make_perf_schema(
            "data_locks",
            &[
                ("ENGINE", ColumnType::Varchar(32), 0, true),
                ("ENGINE_TRANSACTION_ID", ColumnType::BigInt, 0, true),
                ("OBJECT_SCHEMA", ColumnType::Varchar(64), 0, false),
                ("OBJECT_NAME", ColumnType::Varchar(64), 0, false),
                ("INDEX_NAME", ColumnType::Varchar(64), 0, false),
                ("LOCK_TYPE", ColumnType::Varchar(32), 0, true),
                ("LOCK_MODE", ColumnType::Varchar(32), 0, true),
                ("LOCK_STATUS", ColumnType::Varchar(32), 0, true),
                ("LOCK_DATA", ColumnType::Varchar(128), 0, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("data_lock_waits") {
        Some(make_perf_schema(
            "data_lock_waits",
            &[
                ("ENGINE", ColumnType::Varchar(32), 0, true),
                (
                    "REQUESTING_ENGINE_TRANSACTION_ID",
                    ColumnType::BigInt,
                    0,
                    true,
                ),
                (
                    "BLOCKING_ENGINE_TRANSACTION_ID",
                    ColumnType::BigInt,
                    0,
                    true,
                ),
                ("OBJECT_SCHEMA", ColumnType::Varchar(64), 0, false),
                ("OBJECT_NAME", ColumnType::Varchar(64), 0, false),
                ("LOCK_DATA", ColumnType::Varchar(128), 0, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("global_status") {
        Some(make_perf_schema(
            "global_status",
            &[
                ("VARIABLE_NAME", ColumnType::Varchar(64), 0, true),
                ("VARIABLE_VALUE", ColumnType::Varchar(1024), 0, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("session_status") {
        Some(make_perf_schema(
            "session_status",
            &[
                ("VARIABLE_NAME", ColumnType::Varchar(64), 0, true),
                ("VARIABLE_VALUE", ColumnType::Varchar(1024), 0, false),
            ],
        ))
    } else if let Some(name) = ["global_variables", "session_variables"]
        .into_iter()
        .find(|name| table_name.eq_ignore_ascii_case(name))
    {
        Some(make_perf_schema(
            name,
            &[
                ("VARIABLE_NAME", ColumnType::Varchar(64), 0, true),
                ("VARIABLE_VALUE", ColumnType::Varchar(1024), 0, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("persisted_variables") {
        Some(make_perf_schema(
            "persisted_variables",
            &[
                ("VARIABLE_NAME", ColumnType::Varchar(64), 0, true),
                ("VARIABLE_VALUE", ColumnType::Varchar(1024), 0, false),
            ],
        ))
    } else if table_name.eq_ignore_ascii_case("rustsql_storage_metrics") {
        Some(make_perf_schema(
            "rustsql_storage_metrics",
            &[
                ("SUBSYSTEM", ColumnType::Varchar(32), 0, true),
                ("METRIC_NAME", ColumnType::Varchar(64), 0, true),
                ("METRIC_VALUE", ColumnType::Varchar(64), 0, false),
                ("UNIT", ColumnType::Varchar(16), 0, true),
            ],
        ))
    } else {
        None
    }
}

/// `performance_schema.global_variables` or `session_variables` with its rows.
pub(crate) fn variables_table(name: &str, rows: Vec<(&'static str, String)>) -> Table {
    let rows = rows
        .into_iter()
        .map(|(n, v)| vec![Value::Text(n.to_owned()), Value::Text(v)])
        .collect();
    build_virtual_table(name, rows)
}

/// Builds empty schema-only `Table` stubs for all `performance_schema` tables (zero row
/// materialization, zero lock acquisition — used for `PREPARE` / validation).
pub fn build_performance_schema_empty_tables() -> BTreeMap<String, Table> {
    let mut out = BTreeMap::new();
    for &name in PERF_SCHEMA_TABLES {
        let schema = performance_schema_table_schema(name)
            .expect("canonical PERF_SCHEMA_TABLES entry has schema");
        out.insert(name.to_owned(), Table::new(schema));
    }
    out
}

#[inline]
fn u64_to_i64_clamped(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

#[inline]
fn format_us_seconds(us: u64) -> String {
    format!("{}.{:06}", us / 1_000_000, us % 1_000_000)
}

fn build_virtual_table(name: &str, rows: Vec<Vec<Value>>) -> Table {
    let schema = performance_schema_table_schema(name)
        .expect("canonical performance_schema table has schema");
    let mut tbl = Table::new(schema);
    for row in rows {
        debug_assert_eq!(row.len(), tbl.schema.columns.len());
        tbl.insert_row(row).expect("virtual table row insert");
    }
    tbl
}

/// The names of a table with locks.
struct LockedTable {
    db: String,
    name: String,
    /// The names of its secondary indexes, by position.
    indexes: Vec<String>,
}

fn collect_table_id_names(cat: &Catalog) -> HashMap<u32, LockedTable> {
    let eff_default = cat.effective_default_db();
    let mut map = HashMap::new();
    let mut add = |key: &str, table_id: u32, schema: &TableSchema| {
        let (db, _) = split_storage_table_key(key, eff_default);
        let table = LockedTable {
            db: db.to_owned(),
            name: schema.name.clone(),
            indexes: schema.indexes.iter().map(|i| i.name.clone()).collect(),
        };
        map.insert(table_id, table);
    };
    if let Some(tables) = cat.in_memory_tables() {
        for (k, t) in tables {
            add(k, t.table_id, &t.schema);
        }
    } else if let Some(store) = cat.persistent_store() {
        for k in store.table_names() {
            if let Some(e) = store.get_entry(k) {
                add(k, e.table_id, &e.schema);
            }
        }
    }
    map
}

/// `LOCK_MODE` as InnoDB writes it.
fn lock_mode_name(shape: LockShape, mode: LockMode) -> &'static str {
    use LockShape::{Gap, InsertAtEnd, InsertIntention, NextKey, Record, Table};
    match (shape, mode) {
        (_, LockMode::IntentExclusive) => "IX",
        (Table | NextKey, LockMode::Shared) => "S",
        (Table | NextKey, LockMode::Exclusive) => "X",
        (Record, LockMode::Shared) => "S,REC_NOT_GAP",
        (Record, LockMode::Exclusive) => "X,REC_NOT_GAP",
        (Gap, LockMode::Shared) => "S,GAP",
        (Gap, LockMode::Exclusive) => "X,GAP",
        (InsertIntention, _) => "X,GAP,INSERT_INTENTION",
        (InsertAtEnd, _) => "X,INSERT_INTENTION",
    }
}

fn push_u64_metrics(out: &mut Vec<Vec<Value>>, subsystem: &str, items: &[(&str, u64, &str)]) {
    for &(name, val, unit) in items {
        out.push(vec![
            Value::Text(subsystem.to_owned()),
            Value::Text(name.to_owned()),
            Value::Text(val.to_string()),
            Value::Text(unit.to_owned()),
        ]);
    }
}

fn push_str_metric(
    out: &mut Vec<Vec<Value>>,
    subsystem: &str,
    name: &str,
    val: String,
    unit: &str,
) {
    out.push(vec![
        Value::Text(subsystem.to_owned()),
        Value::Text(name.to_owned()),
        Value::Text(val),
        Value::Text(unit.to_owned()),
    ]);
}

fn storage_metric_rows(snap: &StorageStatusSnapshot) -> Vec<Vec<Value>> {
    let mut rows = Vec::with_capacity(50);

    if let Some(p) = snap.pager {
        push_u64_metrics(
            &mut rows,
            "pager",
            &[
                ("cache_hits", p.cache_hits, "count"),
                ("cache_misses", p.cache_misses, "count"),
                ("evictions", p.evictions, "count"),
                ("dirty_evictions", p.dirty_evictions, "count"),
                ("disk_reads", p.disk_reads, "count"),
                ("disk_writes", p.disk_writes, "count"),
                ("cached_pages", p.cached_pages, "pages"),
                ("max_cached_pages", p.max_cached_pages, "pages"),
                ("dirty_pages", p.dirty_pages, "pages"),
                ("total_pages", p.total_pages, "pages"),
                ("estimated_memory_bytes", p.estimated_memory_bytes, "bytes"),
            ],
        );
        let total = p.cache_hits.saturating_add(p.cache_misses);
        let hit_ratio = if total > 0 {
            p.cache_hits as f64 / total as f64
        } else {
            0.0
        };
        push_str_metric(
            &mut rows,
            "pager",
            "cache_hit_ratio",
            format!("{hit_ratio:.6}"),
            "ratio",
        );
    }

    if let Some(w) = snap.wal {
        push_u64_metrics(
            &mut rows,
            "wal",
            &[
                ("commits", w.commits, "count"),
                ("sync_calls", w.sync_calls, "count"),
                ("group_batches", w.group_batches, "count"),
                ("bytes_written", w.wal_bytes_written, "bytes"),
                ("fpi_frames", w.wal_fpi_frames, "count"),
                ("delta_frames", w.wal_delta_frames, "count"),
                ("checkpoints", w.checkpoints, "count"),
                ("generation", w.wal_generation, "count"),
                ("len_bytes", w.wal_len, "bytes"),
                ("synced_lsn", w.synced_lsn, "count"),
            ],
        );
        push_str_metric(
            &mut rows,
            "wal",
            "last_sync_seconds",
            format_us_seconds(w.last_sync_us),
            "seconds",
        );
        push_str_metric(
            &mut rows,
            "wal",
            "total_sync_seconds",
            format_us_seconds(w.total_sync_us),
            "seconds",
        );
        push_u64_metrics(
            &mut rows,
            "wal",
            &[
                (
                    "checkpoint_threshold_bytes",
                    w.checkpoint_threshold_bytes,
                    "bytes",
                ),
                ("checkpoint_age_bytes", w.checkpoint_age_bytes, "bytes"),
            ],
        );
        push_str_metric(
            &mut rows,
            "wal",
            "checkpoint_age_seconds",
            format_us_seconds(w.checkpoint_age_ms.saturating_mul(1_000)),
            "seconds",
        );
    }

    let l = snap.locks;
    push_u64_metrics(
        &mut rows,
        "locks",
        &[
            ("active_locks", l.active_locks as u64, "count"),
            ("active_waiters", l.active_waiters as u64, "count"),
            ("deadlocks_detected", l.deadlocks_detected, "count"),
            ("wait_timeouts", l.lock_wait_timeouts, "count"),
            ("total_waits", l.total_lock_waits, "count"),
        ],
    );
    push_str_metric(
        &mut rows,
        "locks",
        "total_wait_seconds",
        format_us_seconds(l.total_lock_wait_us),
        "seconds",
    );
    push_str_metric(
        &mut rows,
        "locks",
        "max_wait_seconds",
        format_us_seconds(l.max_lock_wait_us),
        "seconds",
    );

    let m = snap.mvcc;
    push_u64_metrics(
        &mut rows,
        "mvcc",
        &[
            ("visible_seq", m.visible_seq, "count"),
            ("next_commit_seq", m.next_commit_seq, "count"),
            ("active_snapshots", m.active_snapshots as u64, "count"),
            ("retained_chains", m.retained_chains as u64, "count"),
            (
                "retained_undo_entries",
                m.retained_undo_entries as u64,
                "count",
            ),
            ("retained_undo_bytes", m.retained_undo_bytes as u64, "bytes"),
            ("staged_commits", m.staged_commits as u64, "count"),
        ],
    );

    if let Some(r) = snap.recovery {
        push_str_metric(
            &mut rows,
            "recovery",
            "duration_seconds",
            format_us_seconds(r.duration_us),
            "seconds",
        );
        push_u64_metrics(
            &mut rows,
            "recovery",
            &[
                ("wal_generation", r.wal_generation, "count"),
                ("checkpoint_lsn", r.checkpoint_lsn, "count"),
                ("replayed_txs", r.replayed_txs, "count"),
                ("replayed_pages", r.replayed_pages, "count"),
                (
                    "discarded_uncommitted_txs",
                    r.discarded_uncommitted_txs,
                    "count",
                ),
                ("truncated_tail_bytes", r.truncated_tail_bytes, "bytes"),
            ],
        );
    }
    push_str_metric(
        &mut rows,
        "recovery",
        "halted",
        if snap.halted { "1" } else { "0" }.to_owned(),
        "bool",
    );

    let rep = snap.replication;
    push_u64_metrics(
        &mut rows,
        "replication",
        &[
            ("is_replica", u64::from(rep.is_replica), "bool"),
            ("connected", u64::from(rep.connected), "bool"),
            ("connected_replicas", rep.connected_replicas, "count"),
            ("received_lsn", rep.received_lsn, "count"),
            ("applied_lsn", rep.applied_lsn, "count"),
            ("lag_lsn", rep.lag_lsn, "count"),
            ("bytes_sent", rep.bytes_sent_total, "bytes"),
            ("bytes_received", rep.bytes_received_total, "bytes"),
            ("reconnects", rep.reconnects_total, "count"),
        ],
    );
    push_str_metric(
        &mut rows,
        "replication",
        "lag_seconds",
        format_us_seconds(rep.lag_us),
        "seconds",
    );

    rows
}

/// Materializes all `performance_schema` virtual tables from live observability, runtime
/// config, and storage state. Callers must enforce `SUPER` / admin access upstream (and set
/// `VirtualSchemas::perf_schema_denied` for unprivileged sessions).
///
/// Lock safety: skips acquiring `L2` (`SharedCatalog::lock`) completely whenever both
/// `active_locks` and `lock_waits` are empty.
pub fn build_performance_schema_tables(
    counters: &SessionStatusCounters,
    obs: Option<&ObservabilityRegistry>,
    runtime_cfg: Option<&crate::runtime_config::RuntimeConfig>,
    shared_cat: Option<&SharedCatalog>,
    owned_cat: Option<&Catalog>,
) -> BTreeMap<String, Table> {
    const PICO_PER_MICRO: u64 = 1_000_000;
    let mut out = BTreeMap::new();

    // 1. events_statements_summary_by_digest
    let digests = obs.map_or_else(Vec::new, ObservabilityRegistry::snapshot_digests);
    let mut digest_rows = Vec::with_capacity(digests.len());
    for d in digests {
        digest_rows.push(vec![
            d.schema.map_or(Value::Null, Value::Text),
            Value::Text(d.digest),
            Value::Text(d.digest_text),
            Value::BigInt(u64_to_i64_clamped(d.count_star)),
            Value::BigInt(u64_to_i64_clamped(
                d.sum_timer_us.saturating_mul(PICO_PER_MICRO),
            )),
            Value::BigInt(u64_to_i64_clamped(
                d.min_timer_us.saturating_mul(PICO_PER_MICRO),
            )),
            Value::BigInt(u64_to_i64_clamped(
                d.avg_timer_us.saturating_mul(PICO_PER_MICRO),
            )),
            Value::BigInt(u64_to_i64_clamped(
                d.max_timer_us.saturating_mul(PICO_PER_MICRO),
            )),
            Value::BigInt(u64_to_i64_clamped(
                d.sum_lock_time_us.saturating_mul(PICO_PER_MICRO),
            )),
            Value::BigInt(u64_to_i64_clamped(d.sum_errors)),
            Value::BigInt(u64_to_i64_clamped(d.sum_rows_affected)),
            Value::BigInt(u64_to_i64_clamped(d.sum_rows_sent)),
            Value::DateTime(d.first_seen_us),
            Value::DateTime(d.last_seen_us),
        ]);
    }
    out.insert(
        "events_statements_summary_by_digest".to_owned(),
        build_virtual_table("events_statements_summary_by_digest", digest_rows),
    );

    // 2 & 3. data_locks and data_lock_waits (bounded snapshots; L2 taken ONLY when non-empty).
    let (active_locks, lock_waits) = match shared_cat {
        Some(sc) => (
            sc.snapshot_active_locks(MAX_PS_LOCK_ROWS),
            sc.snapshot_lock_waits(MAX_PS_LOCK_ROWS),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let id_names: HashMap<u32, LockedTable> = if !active_locks.is_empty() || !lock_waits.is_empty()
    {
        match shared_cat {
            Some(sc) => {
                let cat = sc.lock();
                collect_table_id_names(&cat)
            }
            None => HashMap::new(),
        }
    } else {
        HashMap::new()
    };
    let resolve_obj = |table_id: u32| -> (Value, Value) {
        match id_names.get(&table_id) {
            Some(table) => (
                Value::Text(table.db.clone()),
                Value::Text(table.name.clone()),
            ),
            None => (Value::Null, Value::Null),
        }
    };

    let mut lock_rows = Vec::with_capacity(active_locks.len());
    for l in &active_locks {
        let (schema_v, name_v) = resolve_obj(l.table_id);
        let mode = lock_mode_name(l.shape, l.mode);
        let (lock_type, lock_data) = if l.shape == LockShape::Table {
            ("TABLE", Value::Null)
        } else {
            ("RECORD", Value::Text(l.pk_display.clone()))
        };
        let index_v = match l.index {
            None => Value::Null,
            Some(LockIndex::Clustered) => Value::Text("PRIMARY".to_owned()),
            Some(LockIndex::Secondary(at)) => id_names
                .get(&l.table_id)
                .and_then(|table| table.indexes.get(at as usize))
                .map_or(Value::Null, |name| Value::Text(name.clone())),
        };
        lock_rows.push(vec![
            Value::Text("RustSQL".to_owned()),
            Value::BigInt(u64_to_i64_clamped(l.tx_id)),
            schema_v,
            name_v,
            index_v,
            Value::Text(lock_type.to_owned()),
            Value::Text(mode.to_owned()),
            Value::Text(l.status.to_owned()),
            lock_data,
        ]);
    }
    out.insert(
        "data_locks".to_owned(),
        build_virtual_table("data_locks", lock_rows),
    );

    let mut wait_rows = Vec::with_capacity(lock_waits.len());
    for w in &lock_waits {
        let (schema_v, name_v) = resolve_obj(w.table_id);
        wait_rows.push(vec![
            Value::Text("RustSQL".to_owned()),
            Value::BigInt(u64_to_i64_clamped(w.requesting_tx_id)),
            Value::BigInt(u64_to_i64_clamped(w.blocking_tx_id)),
            schema_v,
            name_v,
            Value::Text(w.pk_display.clone()),
        ]);
    }
    out.insert(
        "data_lock_waits".to_owned(),
        build_virtual_table("data_lock_waits", wait_rows),
    );

    // 4 & 5. global_status & session_status
    let global_rows = status_rows_for_session(true, counters, obs, shared_cat, owned_cat)
        .into_iter()
        .map(|(n, v)| vec![Value::Text(n.to_owned()), Value::Text(v)])
        .collect();
    out.insert(
        "global_status".to_owned(),
        build_virtual_table("global_status", global_rows),
    );

    let session_rows = session_status_rows(counters)
        .into_iter()
        .map(|(n, v)| vec![Value::Text(n.to_owned()), Value::Text(v)])
        .collect();
    out.insert(
        "session_status".to_owned(),
        build_virtual_table("session_status", session_rows),
    );

    // The session fills these: their values are its own.
    for name in ["global_variables", "session_variables"] {
        out.insert(name.to_owned(), build_virtual_table(name, Vec::new()));
    }

    // 6. persisted_variables (Block N1, SUPER-only via perf_schema_denied).
    let persisted_rows = runtime_cfg
        .map(crate::runtime_config::RuntimeConfig::snapshot_persisted_variables)
        .unwrap_or_default()
        .into_iter()
        .map(|(n, v)| vec![Value::Text(n), Value::Text(v)])
        .collect();
    out.insert(
        "persisted_variables".to_owned(),
        build_virtual_table("persisted_variables", persisted_rows),
    );

    // 7. rustsql_storage_metrics (works uniformly for both Shared and Owned catalogs).
    let storage = match (shared_cat, owned_cat) {
        (Some(sc), _) => collect_storage_status_shared(sc),
        (None, Some(cat)) => collect_storage_status_owned(cat),
        (None, None) => StorageStatusSnapshot::default(),
    };
    out.insert(
        "rustsql_storage_metrics".to_owned(),
        build_virtual_table("rustsql_storage_metrics", storage_metric_rows(&storage)),
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_table_lists_are_sorted_and_complete() {
        assert_eq!(INFO_SCHEMA_TABLES.len(), 26);
        assert!(INFO_SCHEMA_TABLES.windows(2).all(|w| w[0] < w[1]));

        assert_eq!(PERF_SCHEMA_TABLES.len(), 9);
        assert!(PERF_SCHEMA_TABLES.windows(2).all(|w| w[0] < w[1]));

        for &name in PERF_SCHEMA_TABLES {
            assert!(
                performance_schema_table_schema(name).is_some(),
                "missing schema for {name}"
            );
            assert!(
                performance_schema_table_schema(&name.to_ascii_uppercase()).is_some(),
                "case-insensitive lookup failed for {name}"
            );
        }
        assert!(performance_schema_table_schema("nonexistent").is_none());
    }

    #[test]
    fn digest_schema_uses_datetime_fsp_6() {
        let schema = performance_schema_table_schema("events_statements_summary_by_digest")
            .expect("digest schema");
        let first_seen = schema
            .columns
            .iter()
            .find(|c| c.name == "FIRST_SEEN")
            .expect("FIRST_SEEN");
        let last_seen = schema
            .columns
            .iter()
            .find(|c| c.name == "LAST_SEEN")
            .expect("LAST_SEEN");
        assert_eq!(first_seen.col_type, ColumnType::DateTime);
        assert_eq!(first_seen.temporal_fsp, 6);
        assert_eq!(last_seen.col_type, ColumnType::DateTime);
        assert_eq!(last_seen.temporal_fsp, 6);
    }

    #[test]
    fn session_counters_record_reset_and_status_rows_sorted() {
        let mut c = SessionStatusCounters::new();
        c.record_query(StatementKind::Select, 500, false, true);
        c.record_query(StatementKind::Insert, 250, true, false);
        c.record_command(SimpleCommand::StmtPrepare);
        c.record_stmt_execute();
        c.record_error();
        c.record_lock_wait_us(100);
        c.record_bytes_in(128);
        c.record_bytes_out(256);

        assert_eq!(c.questions, 2);
        assert_eq!(c.queries, 3);
        assert_eq!(c.slow_queries, 1);
        assert_eq!(c.errors, 2);
        assert_eq!(c.com_count(StatementKind::Select), 1);
        assert_eq!(c.com_count(StatementKind::Insert), 1);
        assert_eq!(c.com_stmt_prepare, 1);
        assert_eq!(c.com_stmt_execute, 1);
        assert_eq!(c.session_lock_wait_us, 850);
        assert_eq!(c.bytes_received, 128);
        assert_eq!(c.bytes_sent, 256);

        let rows = session_status_rows(&c);
        assert!(rows.len() > 20);
        assert!(rows.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(rows.iter().any(|(k, v)| *k == "Com_select" && v == "1"));

        c.reset();
        assert_eq!(c.questions, 0);
        assert_eq!(c.queries, 0);
        assert_eq!(c.com_count(StatementKind::Select), 0);
        assert_eq!(c.bytes_received, 0);
    }

    #[test]
    fn u64_to_i64_clamped_never_wraps_negative() {
        assert_eq!(u64_to_i64_clamped(0), 0);
        assert_eq!(u64_to_i64_clamped(42), 42);
        assert_eq!(u64_to_i64_clamped(i64::MAX as u64), i64::MAX);
        assert_eq!(u64_to_i64_clamped((i64::MAX as u64) + 1), i64::MAX);
        assert_eq!(u64_to_i64_clamped(u64::MAX), i64::MAX);
    }

    #[test]
    fn build_performance_schema_skips_l2_when_no_active_locks() {
        let sc = SharedCatalog::new();
        let obs = ObservabilityRegistry::new_default();
        let counters = SessionStatusCounters::new();

        // Hold L2 on this same thread: if build_performance_schema_tables tried to lock L2
        // when there are no active locks or lock waits, this would deadlock.
        let _hold_l2 = sc.lock();
        let tables = build_performance_schema_tables(&counters, Some(&obs), None, Some(&sc), None);
        assert_eq!(tables.len(), PERF_SCHEMA_TABLES.len());
        assert!(tables["rustsql_storage_metrics"].row_count() > 0);
        assert!(tables["global_status"].row_count() > 20);
        assert!(tables["session_status"].row_count() > 20);
    }

    #[test]
    fn build_performance_schema_works_for_owned_catalog() {
        let cat = Catalog::new();
        let counters = SessionStatusCounters::new();
        let tables = build_performance_schema_tables(&counters, None, None, None, Some(&cat));
        assert_eq!(tables.len(), PERF_SCHEMA_TABLES.len());
        assert!(tables["rustsql_storage_metrics"].row_count() > 0);
        assert_eq!(tables["data_locks"].row_count(), 0);
        assert_eq!(tables["data_lock_waits"].row_count(), 0);
    }
}
