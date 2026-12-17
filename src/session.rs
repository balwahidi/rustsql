use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Deref;
use std::path::Path;
// Stage 7:
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

use crate::ast::{
    AutocommitValue, CreateIndexStmt, CreateTableStmt, DeleteStmt, DropIndexStmt, Expr,
    GrantTarget, Ident, InsertStmt, PrivilegeKind, SelectStmt, SetStmt, Statement, UpdateStmt,
    UserSpec,
};
// Stage 7:
use crate::auth::{AccountStore, CancelRegistry, DEFAULT_ACCOUNT_HOST, Privilege};
use crate::catalog::{Catalog, ColumnDef, IndexDef, SharedCatalog, Table, TableSchema};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::exec::{
    EvalCtx, QueryStore, SnapshotReadCtx, coerce_for_column, eval_single_table_expr,
    eval_single_table_where, execute_explain, execute_select, try_extract_dml_point_pk,
    validate_select_and_columns, validate_single_table_expr,
};
use crate::parser::{parse_statement, parse_statement_with_param_count};
use crate::storage::format::{StorageError, decode_u64_key, encode_index_prefix};
use crate::storage::lock_mgr::{
    DEFAULT_LOCK_WAIT_TIMEOUT_MS, LockKey, SchemaReadGuard, TxLockToken,
};
use crate::storage::mvcc::{
    IsolationLevel, ReadViewGuard, RowMutation, TxWriteBuffer, is_synthetic_heap_key,
};
use crate::storage::tx::{TxOverlay, WalCoordinator};
use crate::storage::{
    KeyedRow, PersistentStore, RowUpdateOp, TableLayoutMode, build_secondary_index_key,
    encode_raw_pk, encode_row_locator,
};
use crate::types::{ColumnMeta, ColumnType, QueryOutput, Value};

/// Server version string advertised in `HandshakeV10` and `SELECT @@version`.
pub const SERVER_VERSION: &str = "8.4.9-rustsql";

/// Version comment returned by `SELECT @@version_comment`.
pub const SERVER_VERSION_COMMENT: &str = "RustSQL Stage 2 (loopback prototype)";

/// A diagnostic entry returned by `SHOW WARNINGS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarningEntry {
    pub level: &'static str,
    pub code: u16,
    pub message: String,
}

/// Session configuration controlling SQL mode, row-count mode, planner oracle, and parser bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Enforce strict integer range and VARCHAR length checks (default: `true`).
    pub strict_mode: bool,
    /// When `true`, `UPDATE` reports matched rows as `affected_rows` (matching `mysql2`'s
    /// `CLIENT_FOUND_ROWS`). When `false`, `UPDATE` reports changed rows (matching MySQL CLI).
    pub found_rows: bool,
    /// When `false` (MySQL default), `\` starts an escape sequence in single-quoted strings.
    /// When `true` (`NO_BACKSLASH_ESCAPES`), `\` is a literal character.
    pub no_backslash_escapes: bool,
    /// Maximum allowed SQL statement length in bytes (default: `4096`).
    pub max_sql_bytes: usize,
    /// Maximum allowed expression nesting depth (default: `24`).
    pub max_nesting: usize,
    /// Configured database name for this session (validated by `USE` / `COM_INIT_DB`).
    pub database: Option<String>,
    /// Connection identifier assigned by the protocol server (`0` for local CLI sessions).
    pub connection_id: u32,
    /// Listening TCP port (`0` for local CLI sessions).
    pub port: u16,
    /// Active connection collation (`utf8mb4_bin` or `utf8mb4_0900_ai_ci`).
    pub collation_connection: String,
    /// Correctness oracle switch: when `true`, disables all index access paths and indexed joins,
    /// forcing full table scans (`ALL`) for differential comparison against indexed plans.
    pub force_full_scan: bool,
    /// Bounded row-lock wait timeout in milliseconds (default: `5000` ms -> `1205 / HY000`).
    pub lock_wait_timeout_ms: u64,
    /// Session transaction isolation level (default: `IsolationLevel::RepeatableRead`).
    pub isolation_level: IsolationLevel,
    // Stage 7: authenticated account identity and optional query execution time budget.
    pub current_user: Option<String>,
    pub current_host: String,
    pub max_execution_time_ms: Option<u64>,
}

impl SessionConfig {
    /// Returns the effective `@@sql_mode` string for this session.
    pub fn effective_sql_mode(&self) -> String {
        if self.no_backslash_escapes {
            "STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_BACKSLASH_ESCAPES".to_owned()
        } else {
            "STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION".to_owned()
        }
    }

    // Stage 7: formatted `CURRENT_USER()` identity (`user@host`).
    pub fn current_user_display(&self) -> String {
        match &self.current_user {
            Some(user) => format!("{user}@{}", self.current_host),
            None => format!("root@{}", self.current_host),
        }
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            strict_mode: true,
            found_rows: false,
            no_backslash_escapes: false,
            max_sql_bytes: 4096,
            max_nesting: 24,
            database: None,
            connection_id: 0,
            port: 0,
            collation_connection: "utf8mb4_bin".to_owned(),
            force_full_scan: false,
            lock_wait_timeout_ms: DEFAULT_LOCK_WAIT_TIMEOUT_MS,
            isolation_level: IsolationLevel::RepeatableRead,
            // Stage 7:
            current_user: None,
            current_host: DEFAULT_ACCOUNT_HOST.to_owned(),
            max_execution_time_ms: None,
        }
    }
}

#[derive(Debug)]
enum CatalogBackend {
    Owned(Catalog),
    Shared(SharedCatalog),
}

/// Read guard providing transparent `&Catalog` access for both owned and shared sessions.
#[derive(Debug)]
pub enum CatalogGuard<'a> {
    Owned(&'a Catalog),
    Shared(MutexGuard<'a, Catalog>),
}

impl Deref for CatalogGuard<'_> {
    type Target = Catalog;

    fn deref(&self) -> &Catalog {
        match self {
            Self::Owned(c) => c,
            Self::Shared(g) => g,
        }
    }
}

#[derive(Debug)]
struct ConcurrentTx {
    tx_id: u64,
    lock_token: TxLockToken,
    schema_read_guard: Option<SchemaReadGuard>,
    read_view: Option<ReadViewGuard>,
    write_buf: TxWriteBuffer,
    base_staged_epoch: Option<u64>,
    counted_as_writer: bool,
    wal: Option<Arc<WalCoordinator>>,
    schema_cache: HashMap<String, (u32, TableSchema, TableLayoutMode)>,
}

impl ConcurrentTx {
    fn new(sc: &SharedCatalog) -> Self {
        let tx_id = sc.lock_mgr().alloc_tx_id();
        Self {
            tx_id,
            lock_token: TxLockToken::new(tx_id, Arc::clone(sc.lock_mgr())),
            schema_read_guard: None,
            read_view: None,
            write_buf: TxWriteBuffer::default(),
            base_staged_epoch: None,
            counted_as_writer: false,
            wal: sc.wal_coordinator().cloned(),
            schema_cache: HashMap::new(),
        }
    }

    fn ensure_schema_read(&mut self, sc: &SharedCatalog) {
        if self.schema_read_guard.is_none() {
            self.schema_read_guard = Some(sc.schema_lock().read());
        }
    }

    fn mark_writer(&mut self) {
        if !self.counted_as_writer {
            self.counted_as_writer = true;
            if let Some(ref wal) = self.wal {
                wal.inc_active_tx_writers();
            }
        }
    }

    fn release_writer_slot(&mut self) {
        if self.counted_as_writer {
            self.counted_as_writer = false;
            if let Some(ref wal) = self.wal {
                wal.dec_active_tx_writers();
            }
        }
    }

    fn observe_staged_epoch(&mut self, cat: &Catalog) {
        if let Some(store) = cat.persistent_store()
            && store.has_staged_commits()
        {
            self.base_staged_epoch.get_or_insert(store.staged_epoch());
        }
    }

    fn get_or_load_table_meta(
        &mut self,
        sc: &SharedCatalog,
        table_name: &str,
        span: Option<Span>,
    ) -> Result<(u32, TableSchema, TableLayoutMode), SqlError> {
        if let Some(cached) = self.schema_cache.get(table_name) {
            return Ok(cached.clone());
        }
        let meta = {
            let cat = sc.lock();
            if let Some(store) = cat.persistent_store() {
                let e = store
                    .get_latest_entry(table_name)
                    .ok_or_else(|| SqlError::unknown_table(table_name, span))?;
                (e.table_id, e.schema.clone(), e.layout_mode)
            } else {
                let tbl = cat
                    .in_memory_tables()
                    .expect("in-memory catalog")
                    .get(table_name)
                    .ok_or_else(|| SqlError::unknown_table(table_name, span))?;
                (tbl.table_id, tbl.schema.clone(), tbl.layout_mode)
            }
        };
        self.schema_cache
            .insert(table_name.to_owned(), meta.clone());
        Ok(meta)
    }
}

impl Drop for ConcurrentTx {
    fn drop(&mut self) {
        self.lock_token.release_now();
        self.release_writer_slot();
    }
}

#[derive(Debug)]
enum ActiveTxState {
    ReadOnly,
    Persistent {
        overlay: Box<TxOverlay>,
    },
    InMemory {
        tables: BTreeMap<String, Table>,
        has_writes: bool,
    },
    Concurrent(Box<ConcurrentTx>),
}

#[derive(Debug)]
struct ActiveTx {
    state: ActiveTxState,
}

impl ActiveTx {
    fn read_only() -> Self {
        Self {
            state: ActiveTxState::ReadOnly,
        }
    }

    fn concurrent(sc: &SharedCatalog) -> Self {
        Self {
            state: ActiveTxState::Concurrent(Box::new(ConcurrentTx::new(sc))),
        }
    }
}

/// Stateful SQL execution session backed by either an in-memory or persistent `Catalog`.
///
/// CLI, native Rust callers, and protocol adapters all execute statements through this API.
#[derive(Debug)]
pub struct Session {
    config: SessionConfig,
    catalog: CatalogBackend,
    autocommit: bool,
    active_tx: Option<ActiveTx>,
    last_warnings: Vec<WarningEntry>,
    last_info: Option<String>,
    // Stage 7: optional account store, cancellation flag, and cancel registry.
    account_store: Option<AccountStore>,
    cancel_flag: Option<Arc<AtomicBool>>,
    cancel_registry: Option<CancelRegistry>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self::with_config(SessionConfig::default())
    }

    pub fn with_config(config: SessionConfig) -> Self {
        Self {
            config,
            catalog: CatalogBackend::Owned(Catalog::new()),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
        }
    }

    pub fn with_owned_catalog(config: SessionConfig, catalog: Catalog) -> Self {
        Self {
            config,
            catalog: CatalogBackend::Owned(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
        }
    }

    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Self::open_with_config(SessionConfig::default(), data_dir)
    }

    pub fn open_with_config(
        config: SessionConfig,
        data_dir: impl AsRef<Path>,
    ) -> Result<Self, SqlError> {
        let catalog = Catalog::open(data_dir)?;
        Ok(Self::with_owned_catalog(config, catalog))
    }

    pub fn with_shared_catalog(config: SessionConfig, catalog: SharedCatalog) -> Self {
        Self {
            config,
            catalog: CatalogBackend::Shared(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
        }
    }

    // Stage 7: attach server auth store and query cancellation handles.
    pub fn with_account_store(mut self, store: AccountStore) -> Self {
        self.account_store = Some(store);
        self
    }

    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }

    pub fn with_cancel_registry(mut self, registry: CancelRegistry) -> Self {
        self.cancel_registry = Some(registry);
        self
    }

    fn compute_deadline(&self) -> Option<Instant> {
        self.config
            .max_execution_time_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms))
    }

    fn make_eval_ctx(&self) -> EvalCtx<'_> {
        EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline: self.compute_deadline(),
        }
    }

    // Stage 7: `COM_RESET_CONNECTION` — rolls back open tx and resets session state while keeping
    // the catalog, database, user identity, and socket intact.
    pub fn reset_connection(&mut self) {
        self.active_tx = None;
        self.autocommit = true;
        self.config.isolation_level = IsolationLevel::RepeatableRead;
        self.config.no_backslash_escapes = false;
        self.config.collation_connection = "utf8mb4_bin".to_owned();
        self.config.lock_wait_timeout_ms = DEFAULT_LOCK_WAIT_TIMEOUT_MS;
        self.last_warnings.clear();
        self.last_info = None;
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut SessionConfig {
        &mut self.config
    }

    pub fn autocommit(&self) -> bool {
        self.autocommit
    }

    pub fn in_transaction(&self) -> bool {
        self.active_tx.is_some()
    }

    pub fn with_catalog<R>(&self, f: impl FnOnce(&Catalog) -> R) -> R {
        match &self.catalog {
            CatalogBackend::Owned(c) => f(c),
            CatalogBackend::Shared(sc) => {
                let guard = sc.lock();
                f(&guard)
            }
        }
    }

    pub fn with_catalog_mut<R>(&mut self, f: impl FnOnce(&mut Catalog) -> R) -> R {
        match &mut self.catalog {
            CatalogBackend::Owned(c) => f(c),
            CatalogBackend::Shared(sc) => {
                let mut guard = sc.lock();
                f(&mut guard)
            }
        }
    }

    pub fn flush(&mut self) -> Result<(), SqlError> {
        match &mut self.catalog {
            CatalogBackend::Owned(c) => c.flush(),
            CatalogBackend::Shared(sc) => {
                if self.active_tx.is_some() {
                    return Ok(());
                }
                sc.flush()
            }
        }
    }

    pub fn catalog(&self) -> CatalogGuard<'_> {
        match &self.catalog {
            CatalogBackend::Owned(c) => CatalogGuard::Owned(c),
            CatalogBackend::Shared(sc) => CatalogGuard::Shared(sc.lock()),
        }
    }

    pub fn shared_catalog(&self) -> Option<&SharedCatalog> {
        match &self.catalog {
            CatalogBackend::Owned(_) => None,
            CatalogBackend::Shared(sc) => Some(sc),
        }
    }

    pub fn last_warnings(&self) -> &[WarningEntry] {
        &self.last_warnings
    }

    pub fn last_info(&self) -> Option<&str> {
        self.last_info.as_deref()
    }

    pub fn reset(&mut self) {
        self.active_tx = None;
        self.autocommit = true;
        match &mut self.catalog {
            CatalogBackend::Owned(c) => c.clear(),
            CatalogBackend::Shared(sc) => sc.clear(),
        }
        self.last_warnings.clear();
        self.last_info = None;
    }

    fn commit_active_tx(&mut self) -> Result<(), SqlError> {
        let Some(tx) = self.active_tx.take() else {
            return Ok(());
        };
        match tx.state {
            ActiveTxState::ReadOnly => Ok(()),
            ActiveTxState::InMemory { tables, has_writes } => {
                if has_writes
                    && let CatalogBackend::Owned(c) = &mut self.catalog
                    && let Some(dst) = c.in_memory_tables_mut()
                {
                    *dst = tables;
                }
                Ok(())
            }
            ActiveTxState::Persistent { overlay } => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!("ActiveTxState::Persistent is used only for Owned catalogs");
                };
                cat.persistent_store_mut()
                    .expect("persistent tx implies persistent catalog")
                    .commit_overlay_owned(*overlay)
                    .map_err(SqlError::from)
            }
            ActiveTxState::Concurrent(ctx) => {
                let CatalogBackend::Shared(sc) = &self.catalog else {
                    unreachable!("ActiveTxState::Concurrent implies SharedCatalog");
                };
                commit_concurrent_tx(*ctx, sc)
            }
        }
    }

    fn ensure_tx_overlay(&mut self) -> Result<(), SqlError> {
        let needs_init = matches!(
            self.active_tx.as_ref().map(|t| &t.state),
            Some(ActiveTxState::ReadOnly)
        );
        if !needs_init {
            return Ok(());
        }

        let CatalogBackend::Owned(cat) = &self.catalog else {
            unreachable!("ensure_tx_overlay is only used for Owned catalogs");
        };
        let new_state = if let Some(store) = cat.persistent_store() {
            let overlay = store.begin_overlay().map_err(SqlError::from)?;
            ActiveTxState::Persistent {
                overlay: Box::new(overlay),
            }
        } else {
            let tables = cat.in_memory_tables().expect("in-memory catalog").clone();
            ActiveTxState::InMemory {
                tables,
                has_writes: false,
            }
        };

        if let Some(tx) = self.active_tx.as_mut() {
            tx.state = new_state;
        }
        Ok(())
    }

    pub fn use_database(&mut self, db: &str, span: Option<Span>) -> Result<QueryOutput, SqlError> {
        self.last_info = None;
        if self.config.database.as_deref() == Some(db) {
            self.last_warnings.clear();
            Ok(QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            })
        } else {
            let err = SqlError::unknown_database(db, span);
            self.record_error_warning(&err);
            Err(err)
        }
    }

    fn record_error_warning(&mut self, err: &SqlError) {
        self.last_warnings.clear();
        self.last_warnings.push(WarningEntry {
            level: "Error",
            code: err.errno,
            message: err.message.clone(),
        });
    }

    pub fn execute_one(&mut self, sql: &str) -> Result<QueryOutput, SqlError> {
        self.execute_with_params(sql, &[])
    }

    pub fn execute_with_params(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let stmt = match parse_statement(sql, &self.config) {
            Ok(s) => s,
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(&err);
                return Err(err);
            }
        };
        self.execute_statement(&stmt, params)
    }

    // Stage 7: prepares a SQL statement for `COM_STMT_PREPARE`, performing syntax parsing,
    // privilege checks, and prepare-time table/column validation (returning `1054 / 42S22` on
    // unknown columns), and returning `(num_params, result_columns)`.
    pub fn prepare_statement(&mut self, sql: &str) -> Result<(usize, Vec<ColumnMeta>), SqlError> {
        let (stmt, num_params) = match parse_statement_with_param_count(sql, &self.config) {
            Ok(pair) => pair,
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(&err);
                return Err(err);
            }
        };

        let res = (|| -> Result<Vec<ColumnMeta>, SqlError> {
            self.check_stmt_privileges(&stmt)?;
            self.validate_prepared_stmt(&stmt, num_params)
        })();

        match res {
            Ok(cols) => {
                self.last_warnings.clear();
                Ok((num_params, cols))
            }
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(&err);
                Err(err)
            }
        }
    }

    fn resolve_grant_scope<'a>(
        target: &'a GrantTarget<'a>,
        session_db: Option<&'a str>,
    ) -> (Option<&'a str>, Option<&'a str>) {
        match (target.database.as_deref(), target.table.as_deref()) {
            (None, None) => (None, None),
            (Some(db), None) => (Some(db), None),
            (Some(db), Some(tbl)) => (Some(db), Some(tbl)),
            (None, Some(tbl)) => (session_db, Some(tbl)),
        }
    }

    fn check_stmt_privileges(&self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let host = self.config.current_host.as_str();
        let db = self.config.database.as_deref();

        match stmt {
            Statement::Select(s) | Statement::Explain(s) => {
                if let Some(ref from) = s.from {
                    store.check_privilege(
                        user,
                        host,
                        db,
                        Some(from.name.name.as_ref()),
                        Privilege::SELECT,
                        "SELECT",
                    )?;
                    for j in &s.joins {
                        store.check_privilege(
                            user,
                            host,
                            db,
                            Some(j.table.name.name.as_ref()),
                            Privilege::SELECT,
                            "SELECT",
                        )?;
                    }
                }
                Ok(())
            }
            Statement::Insert(i) => store.check_privilege(
                user,
                host,
                db,
                Some(i.table.name.as_ref()),
                Privilege::INSERT,
                "INSERT",
            ),
            Statement::Update(u) => store.check_privilege(
                user,
                host,
                db,
                Some(u.table.name.as_ref()),
                Privilege::UPDATE,
                "UPDATE",
            ),
            Statement::Delete(d) => store.check_privilege(
                user,
                host,
                db,
                Some(d.table.name.as_ref()),
                Privilege::DELETE,
                "DELETE",
            ),
            Statement::CreateTable(c) => store.check_privilege(
                user,
                host,
                db,
                Some(c.table.name.as_ref()),
                Privilege::CREATE,
                "CREATE",
            ),
            Statement::CreateIndex(ci) => store.check_privilege(
                user,
                host,
                db,
                Some(ci.table.name.as_ref()),
                Privilege::INDEX,
                "INDEX",
            ),
            Statement::DropIndex(di) => store.check_privilege(
                user,
                host,
                db,
                Some(di.table.name.as_ref()),
                Privilege::INDEX,
                "DROP",
            ),
            Statement::ShowCreateTable(t) => store.check_privilege(
                user,
                host,
                db,
                Some(t.name.as_ref()),
                Privilege::SELECT,
                "SHOW CREATE TABLE",
            ),
            Statement::CreateUser { .. } => store.check_privilege(
                user,
                host,
                None,
                None,
                Privilege::GRANT_OPTION,
                "CREATE USER",
            ),
            Statement::AlterUser { .. } => store.check_privilege(
                user,
                host,
                None,
                None,
                Privilege::GRANT_OPTION,
                "ALTER USER",
            ),
            Statement::DropUser { .. } => {
                store.check_privilege(user, host, None, None, Privilege::GRANT_OPTION, "DROP USER")
            }
            Statement::Grant { target, .. } => {
                let (tdb, ttbl) = Self::resolve_grant_scope(target, db);
                store.check_privilege(user, host, tdb, ttbl, Privilege::GRANT_OPTION, "GRANT")
            }
            Statement::Revoke { target, .. } => {
                let (tdb, ttbl) = Self::resolve_grant_scope(target, db);
                store.check_privilege(user, host, tdb, ttbl, Privilege::GRANT_OPTION, "REVOKE")
            }
            Statement::ShowGrants { for_user } => {
                if let Some(spec) = for_user
                    && spec.username.as_ref() != user
                {
                    store.check_privilege(
                        user,
                        host,
                        None,
                        None,
                        Privilege::GRANT_OPTION,
                        "SHOW GRANTS",
                    )?;
                }
                Ok(())
            }
            Statement::Set(_)
            | Statement::ShowWarnings
            | Statement::ShowTables
            | Statement::Use(_)
            | Statement::Begin
            | Statement::Commit
            | Statement::Rollback
            | Statement::KillQuery { .. } => Ok(()),
        }
    }

    fn lookup_table_schema(&self, name: &str, span: Option<Span>) -> Result<TableSchema, SqlError> {
        let schema_opt: Option<TableSchema> = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                tables.get(name).map(|t| t.schema.clone())
            }
            Some(ActiveTxState::Persistent { overlay }) => {
                overlay.staged_entries.get(name).map(|e| e.schema.clone())
            }
            _ => self.with_catalog(|cat| cat.get_schema(name).ok().cloned()),
        };
        schema_opt.ok_or_else(|| SqlError::unknown_table(name, span))
    }

    fn validate_prepared_stmt(
        &mut self,
        stmt: &Statement<'_>,
        num_params: usize,
    ) -> Result<Vec<ColumnMeta>, SqlError> {
        let dummy_params = vec![Value::Null; num_params];
        match stmt {
            Statement::Select(s) => self.validate_select_stmt_prepare(s, num_params),
            Statement::Explain(s) => {
                let _ = self.validate_select_stmt_prepare(s, num_params)?;
                Ok(vec![
                    ColumnMeta::new("id", "", ColumnType::BigInt, true, false),
                    ColumnMeta::new("select_type", "", ColumnType::Varchar(32), true, false),
                    ColumnMeta::new("table", "", ColumnType::Varchar(64), false, false),
                    ColumnMeta::new("type", "", ColumnType::Varchar(16), false, false),
                    ColumnMeta::new("possible_keys", "", ColumnType::Varchar(256), false, false),
                    ColumnMeta::new("key", "", ColumnType::Varchar(64), false, false),
                    ColumnMeta::new("key_len", "", ColumnType::Varchar(32), false, false),
                    ColumnMeta::new("ref", "", ColumnType::Varchar(128), false, false),
                    ColumnMeta::new("rows", "", ColumnType::BigInt, false, false),
                    ColumnMeta::new("Extra", "", ColumnType::Varchar(256), false, false),
                ])
            }
            Statement::Insert(ins) => {
                let schema =
                    self.lookup_table_schema(ins.table.name.as_ref(), Some(ins.table.span))?;
                let ctx = self.make_eval_ctx();
                let expected_cols = if ins.columns.is_empty() {
                    schema.columns.len()
                } else {
                    let mut seen: HashSet<usize> = HashSet::with_capacity(ins.columns.len());
                    for col_ident in &ins.columns {
                        let (idx, _) =
                            schema.find_column(col_ident.name.as_ref()).ok_or_else(|| {
                                SqlError::unknown_column(
                                    col_ident.name.as_ref(),
                                    "field list",
                                    Some(col_ident.span),
                                )
                            })?;
                        if !seen.insert(idx) {
                            return Err(SqlError::duplicate_insert_column(
                                col_ident.name.as_ref(),
                                Some(col_ident.span),
                            ));
                        }
                    }
                    ins.columns.len()
                };
                for (r_idx, row_exprs) in ins.rows.iter().enumerate() {
                    if row_exprs.len() != expected_cols {
                        return Err(SqlError::column_count_mismatch(r_idx + 1));
                    }
                    for expr in row_exprs {
                        validate_single_table_expr(expr, None, ctx, &dummy_params, "field list")?;
                    }
                }
                Ok(Vec::new())
            }
            Statement::Update(upd) => {
                let schema =
                    self.lookup_table_schema(upd.table.name.as_ref(), Some(upd.table.span))?;
                let ctx = self.make_eval_ctx();
                for assign in &upd.assignments {
                    if schema.find_column(assign.column.name.as_ref()).is_none() {
                        return Err(SqlError::unknown_column(
                            assign.column.name.as_ref(),
                            "field list",
                            Some(assign.column.span),
                        ));
                    }
                    validate_single_table_expr(
                        &assign.value,
                        Some(&schema),
                        ctx,
                        &dummy_params,
                        "field list",
                    )?;
                }
                if let Some(ref w) = upd.where_clause {
                    validate_single_table_expr(
                        w,
                        Some(&schema),
                        ctx,
                        &dummy_params,
                        "where clause",
                    )?;
                }
                Ok(Vec::new())
            }
            Statement::Delete(del) => {
                let schema =
                    self.lookup_table_schema(del.table.name.as_ref(), Some(del.table.span))?;
                let ctx = self.make_eval_ctx();
                if let Some(ref w) = del.where_clause {
                    validate_single_table_expr(
                        w,
                        Some(&schema),
                        ctx,
                        &dummy_params,
                        "where clause",
                    )?;
                }
                Ok(Vec::new())
            }
            Statement::ShowWarnings => Ok(vec![
                ColumnMeta::new("Level", "", ColumnType::Varchar(7), true, false),
                ColumnMeta::new("Code", "", ColumnType::Int, true, false),
                ColumnMeta::new("Message", "", ColumnType::Varchar(512), true, false),
            ]),
            Statement::ShowCreateTable(ident) => {
                let _ = self.lookup_table_schema(ident.name.as_ref(), Some(ident.span))?;
                Ok(vec![
                    ColumnMeta::new("Table", "", ColumnType::Varchar(64), true, false),
                    ColumnMeta::new("Create Table", "", ColumnType::Varchar(1024), true, false),
                ])
            }
            Statement::ShowTables => {
                let db = self.config.database.as_deref().unwrap_or("default");
                Ok(vec![ColumnMeta::new(
                    format!("Tables_in_{db}"),
                    "",
                    ColumnType::Varchar(64),
                    true,
                    false,
                )])
            }
            Statement::ShowGrants { for_user } => {
                let header = match for_user {
                    Some(spec) => format!(
                        "Grants for {}@{}",
                        spec.username,
                        spec.host.as_deref().unwrap_or(DEFAULT_ACCOUNT_HOST)
                    ),
                    None => format!("Grants for {}", self.config.current_user_display()),
                };
                Ok(vec![ColumnMeta::new(
                    header,
                    "",
                    ColumnType::Varchar(512),
                    true,
                    false,
                )])
            }
            _ => Ok(Vec::new()),
        }
    }

    fn validate_select_stmt_prepare(
        &mut self,
        stmt: &SelectStmt<'_>,
        num_params: usize,
    ) -> Result<Vec<ColumnMeta>, SqlError> {
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
        };
        if stmt.from.is_none() {
            let empty = BTreeMap::new();
            let qs = QueryStore::InMemory {
                tables: &empty,
                snapshot: None,
            };
            return validate_select_and_columns(&qs, stmt, ctx, num_params);
        }
        match &mut self.catalog {
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let _schema_guard = sc.schema_lock().read();
                let mut cat = sc.lock();
                if let Some(store) = cat.persistent_store_mut() {
                    let qs = QueryStore::Persistent {
                        store,
                        overlay: None,
                        snapshot: None,
                    };
                    validate_select_and_columns(&qs, stmt, ctx, num_params)
                } else {
                    let tables = cat.in_memory_tables().expect("in-memory catalog");
                    let qs = QueryStore::InMemory {
                        tables,
                        snapshot: None,
                    };
                    validate_select_and_columns(&qs, stmt, ctx, num_params)
                }
            }
            CatalogBackend::Owned(cat) => match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let qs = QueryStore::InMemory {
                        tables,
                        snapshot: None,
                    };
                    validate_select_and_columns(&qs, stmt, ctx, num_params)
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                        snapshot: None,
                    };
                    validate_select_and_columns(&qs, stmt, ctx, num_params)
                }
                _ => {
                    if let Some(store) = cat.persistent_store_mut() {
                        let qs = QueryStore::Persistent {
                            store,
                            overlay: None,
                            snapshot: None,
                        };
                        validate_select_and_columns(&qs, stmt, ctx, num_params)
                    } else {
                        let tables = cat.in_memory_tables().expect("in-memory catalog");
                        let qs = QueryStore::InMemory {
                            tables,
                            snapshot: None,
                        };
                        validate_select_and_columns(&qs, stmt, ctx, num_params)
                    }
                }
            },
        }
    }

    pub fn execute_statement(
        &mut self,
        stmt: &Statement<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.last_info = None;
        if matches!(stmt, Statement::ShowWarnings) {
            return Ok(self.exec_show_warnings());
        }

        // Stage 7: check cancellation & privileges BEFORE executing DML/DDL/queries.
        if let Err(err) = self
            .make_eval_ctx()
            .check_cancelled()
            .and_then(|()| self.check_stmt_privileges(stmt))
        {
            self.record_error_warning(&err);
            return Err(err);
        }

        let result = match stmt {
            Statement::Select(s) => self.exec_query_stmt(s, params, false),
            Statement::Explain(s) => self.exec_query_stmt(s, params, true),
            Statement::CreateTable(c) => self.exec_create_table_stmt(c),
            Statement::CreateIndex(ci) => self.exec_create_index_stmt(ci),
            Statement::DropIndex(di) => self.exec_drop_index_stmt(di),
            Statement::Insert(i) => self.exec_insert_stmt(i, params),
            Statement::Update(u) => {
                let res = self.exec_update_stmt(u, params);
                if let Ok(QueryOutput::Exec {
                    matched_rows,
                    changed_rows,
                    ..
                }) = &res
                {
                    self.last_info = Some(format!(
                        "Rows matched: {matched_rows}  Changed: {changed_rows}  Warnings: 0"
                    ));
                }
                res
            }
            Statement::Delete(d) => self.exec_delete_stmt(d, params),
            Statement::Set(s) => self.exec_set(s),
            Statement::ShowWarnings => unreachable!(),
            Statement::ShowCreateTable(ident) => self.exec_show_create_table(ident),
            Statement::Use(ident) => {
                return self.use_database(ident.name.as_ref(), Some(ident.span));
            }
            Statement::Begin => {
                if self.active_tx.is_some() {
                    self.commit_active_tx()?;
                }
                self.active_tx = Some(match &self.catalog {
                    CatalogBackend::Owned(_) => ActiveTx::read_only(),
                    CatalogBackend::Shared(sc) => ActiveTx::concurrent(sc),
                });
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            Statement::Commit => {
                self.commit_active_tx()?;
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            Statement::Rollback => {
                self.active_tx = None;
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            // Stage 7: accounts, grants, metadata, and query cancellation.
            Statement::CreateUser {
                if_not_exists,
                user,
                password,
                password_span,
            } => self.exec_create_user(*if_not_exists, user, password.as_ref(), *password_span),
            Statement::AlterUser {
                if_exists,
                user,
                password,
                password_span,
            } => self.exec_alter_user(*if_exists, user, password.as_ref(), *password_span),
            Statement::DropUser { if_exists, user } => self.exec_drop_user(*if_exists, user),
            Statement::Grant {
                privileges,
                target,
                user,
                with_grant_option,
            } => self.exec_grant(privileges, target, user, *with_grant_option),
            Statement::Revoke {
                privileges,
                target,
                user,
            } => self.exec_revoke(privileges, target, user),
            Statement::ShowGrants { for_user } => self.exec_show_grants(for_user.as_ref()),
            Statement::ShowTables => Ok(self.exec_show_tables()),
            Statement::KillQuery { connection_id, .. } => self.exec_kill_query(*connection_id),
        };

        match &result {
            Ok(_) => self.last_warnings.clear(),
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(err);
            }
        }
        result
    }

    fn exec_show_warnings(&self) -> QueryOutput {
        let rows = self
            .last_warnings
            .iter()
            .map(|w| {
                vec![
                    Value::Text(w.level.to_owned()),
                    Value::Int(i32::from(w.code)),
                    Value::Text(w.message.clone()),
                ]
            })
            .collect();
        QueryOutput::Rows {
            columns: vec![
                ColumnMeta::new("Level", "", ColumnType::Varchar(7), true, false),
                ColumnMeta::new("Code", "", ColumnType::Int, true, false),
                ColumnMeta::new("Message", "", ColumnType::Varchar(512), true, false),
            ],
            rows,
        }
    }

    fn exec_set(&mut self, stmt: &SetStmt<'_>) -> Result<QueryOutput, SqlError> {
        match stmt {
            SetStmt::SqlMode { value, span } => {
                let raw = value.as_ref();
                if raw.trim().is_empty() {
                    return Err(SqlError::invalid_setting(
                        "sql_mode",
                        raw,
                        "strict mode (STRICT_ALL_TABLES) is required",
                        Some(*span),
                    ));
                }
                let mut has_strict = false;
                let mut has_no_backslash_escapes = false;
                for part in raw.split(',') {
                    let mode = part.trim();
                    if mode.eq_ignore_ascii_case("STRICT_ALL_TABLES") {
                        has_strict = true;
                    } else if mode.eq_ignore_ascii_case("NO_ENGINE_SUBSTITUTION") {
                        // Accepted default mode.
                    } else if mode.eq_ignore_ascii_case("NO_BACKSLASH_ESCAPES") {
                        has_no_backslash_escapes = true;
                    } else {
                        return Err(SqlError::invalid_setting(
                            "sql_mode",
                            raw,
                            &format!("unsupported SQL mode '{mode}'"),
                            Some(*span),
                        ));
                    }
                }
                if !has_strict {
                    return Err(SqlError::invalid_setting(
                        "sql_mode",
                        raw,
                        "strict mode (STRICT_ALL_TABLES) is required",
                        Some(*span),
                    ));
                }
                self.config.strict_mode = true;
                self.config.no_backslash_escapes = has_no_backslash_escapes;
            }
            SetStmt::TimeZone { value, span } => {
                let tz = value.as_ref();
                if tz != "+00:00" && !tz.eq_ignore_ascii_case("UTC") {
                    return Err(SqlError::invalid_setting(
                        "time_zone",
                        tz,
                        "only '+00:00' or 'UTC' is supported",
                        Some(*span),
                    ));
                }
            }
            SetStmt::Names {
                charset,
                collation,
                span,
            } => {
                if !charset.eq_ignore_ascii_case("utf8mb4") {
                    return Err(SqlError::invalid_setting(
                        "character_set_client",
                        charset.as_ref(),
                        "only 'utf8mb4' is supported",
                        Some(*span),
                    ));
                }
                match collation.as_deref() {
                    None => {
                        self.config.collation_connection = "utf8mb4_0900_ai_ci".to_owned();
                    }
                    Some(c) if c.eq_ignore_ascii_case("utf8mb4_bin") => {
                        self.config.collation_connection = "utf8mb4_bin".to_owned();
                    }
                    Some(c) if c.eq_ignore_ascii_case("utf8mb4_0900_ai_ci") => {
                        self.config.collation_connection = "utf8mb4_0900_ai_ci".to_owned();
                    }
                    Some(other) => {
                        return Err(SqlError::invalid_setting(
                            "collation_connection",
                            other,
                            "supported collations: utf8mb4_bin, utf8mb4_0900_ai_ci",
                            Some(*span),
                        ));
                    }
                }
            }
            SetStmt::TransactionIsolation { level, span } => match level.as_str() {
                "REPEATABLE READ" => {
                    self.config.isolation_level = IsolationLevel::RepeatableRead;
                }
                "READ COMMITTED" => {
                    self.config.isolation_level = IsolationLevel::ReadCommitted;
                }
                _ => {
                    return Err(SqlError::invalid_setting(
                        "transaction_isolation",
                        level,
                        "supported isolation levels: REPEATABLE READ, READ COMMITTED",
                        Some(*span),
                    ));
                }
            },
            SetStmt::LockWaitTimeout { value, span } => match value {
                AutocommitValue::Int(n) if *n >= 1 && *n <= 1_073_741_824 => {
                    self.config.lock_wait_timeout_ms = (*n as u64).saturating_mul(1000);
                }
                _ => {
                    let display = match value {
                        AutocommitValue::Int(n) => n.to_string(),
                        AutocommitValue::Ident(w) => (*w).to_owned(),
                        AutocommitValue::Str(s) => s.as_ref().to_owned(),
                    };
                    return Err(SqlError::invalid_setting(
                        "innodb_lock_wait_timeout",
                        &display,
                        "expected integer seconds between 1 and 1073741824",
                        Some(*span),
                    ));
                }
            },
            SetStmt::Autocommit { value, span } => {
                let parsed = match value {
                    AutocommitValue::Int(1) => Some(true),
                    AutocommitValue::Int(0) => Some(false),
                    AutocommitValue::Ident(w)
                        if w.eq_ignore_ascii_case("ON") || w.eq_ignore_ascii_case("TRUE") =>
                    {
                        Some(true)
                    }
                    AutocommitValue::Ident(w)
                        if w.eq_ignore_ascii_case("OFF") || w.eq_ignore_ascii_case("FALSE") =>
                    {
                        Some(false)
                    }
                    _ => None,
                };
                let Some(new_ac) = parsed else {
                    let display = match value {
                        AutocommitValue::Int(n) => n.to_string(),
                        AutocommitValue::Ident(w) => (*w).to_owned(),
                        AutocommitValue::Str(s) => s.as_ref().to_owned(),
                    };
                    return Err(SqlError::invalid_setting(
                        "autocommit",
                        &display,
                        "expected 0, 1, ON, OFF, TRUE, or FALSE",
                        Some(*span),
                    ));
                };
                if !self.autocommit && new_ac && self.active_tx.is_some() {
                    self.commit_active_tx()?;
                }
                self.autocommit = new_ac;
            }
            // Stage 7:
            SetStmt::MaxExecutionTime { value, span } => match value {
                AutocommitValue::Int(0) => {
                    self.config.max_execution_time_ms = None;
                }
                AutocommitValue::Int(n) if *n > 0 && *n <= i128::from(u64::MAX) => {
                    self.config.max_execution_time_ms = Some(*n as u64);
                }
                _ => {
                    let display = match value {
                        AutocommitValue::Int(n) => n.to_string(),
                        AutocommitValue::Ident(w) => (*w).to_owned(),
                        AutocommitValue::Str(s) => s.as_ref().to_owned(),
                    };
                    return Err(SqlError::invalid_setting(
                        "max_execution_time",
                        &display,
                        "expected non-negative integer milliseconds",
                        Some(*span),
                    ));
                }
            },
        }
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    // Stage 7: account / grant / metadata / cancellation executors.
    fn exec_create_user(
        &self,
        if_not_exists: bool,
        user: &UserSpec<'_>,
        password: &str,
        password_span: Span,
    ) -> Result<QueryOutput, SqlError> {
        let Some(ref store) = self.account_store else {
            return Err(SqlError::unsupported(
                "User management requires server AccountStore",
                Some(user.span),
            ));
        };
        store.create_user(
            user.username.as_ref(),
            user.host.as_deref(),
            password,
            if_not_exists,
            Some(user.span),
            Some(password_span),
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_alter_user(
        &self,
        if_exists: bool,
        user: &UserSpec<'_>,
        password: &str,
        password_span: Span,
    ) -> Result<QueryOutput, SqlError> {
        let Some(ref store) = self.account_store else {
            return Err(SqlError::unsupported(
                "User management requires server AccountStore",
                Some(user.span),
            ));
        };
        store.alter_user(
            user.username.as_ref(),
            user.host.as_deref(),
            password,
            if_exists,
            Some(user.span),
            Some(password_span),
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_drop_user(
        &self,
        if_exists: bool,
        user: &UserSpec<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let Some(ref store) = self.account_store else {
            return Err(SqlError::unsupported(
                "User management requires server AccountStore",
                Some(user.span),
            ));
        };
        store.drop_user(
            user.username.as_ref(),
            user.host.as_deref(),
            if_exists,
            Some(user.span),
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_grant(
        &self,
        privileges: &[PrivilegeKind],
        target: &GrantTarget<'_>,
        user: &UserSpec<'_>,
        with_grant_option: bool,
    ) -> Result<QueryOutput, SqlError> {
        let Some(ref store) = self.account_store else {
            return Err(SqlError::unsupported(
                "GRANT requires server AccountStore",
                Some(user.span),
            ));
        };
        let mask = Privilege::from_kinds(privileges, with_grant_option);
        let (db, tbl) = Self::resolve_grant_scope(target, self.config.database.as_deref());
        store.grant(
            user.username.as_ref(),
            user.host.as_deref(),
            db,
            tbl,
            mask,
            Some(user.span),
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_revoke(
        &self,
        privileges: &[PrivilegeKind],
        target: &GrantTarget<'_>,
        user: &UserSpec<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let Some(ref store) = self.account_store else {
            return Err(SqlError::unsupported(
                "REVOKE requires server AccountStore",
                Some(user.span),
            ));
        };
        let mask = Privilege::from_kinds(privileges, false);
        let (db, tbl) = Self::resolve_grant_scope(target, self.config.database.as_deref());
        store.revoke(
            user.username.as_ref(),
            user.host.as_deref(),
            db,
            tbl,
            mask,
            Some(user.span),
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_show_grants(&self, for_user: Option<&UserSpec<'_>>) -> Result<QueryOutput, SqlError> {
        if let Some(ref store) = self.account_store {
            let (uname, uhost, span) = match for_user {
                Some(spec) => (
                    spec.username.as_ref(),
                    spec.host.as_deref(),
                    Some(spec.span),
                ),
                None => (
                    self.config.current_user.as_deref().unwrap_or("root"),
                    Some(self.config.current_host.as_str()),
                    None,
                ),
            };
            let (header, lines) = store.show_grants(uname, uhost, span)?;
            let rows = lines.into_iter().map(|s| vec![Value::Text(s)]).collect();
            return Ok(QueryOutput::Rows {
                columns: vec![ColumnMeta::new(
                    header,
                    "",
                    ColumnType::Varchar(512),
                    true,
                    false,
                )],
                rows,
            });
        }
        let user_display = self.config.current_user_display();
        Ok(QueryOutput::Rows {
            columns: vec![ColumnMeta::new(
                format!("Grants for {user_display}"),
                "",
                ColumnType::Varchar(512),
                true,
                false,
            )],
            rows: vec![vec![Value::Text(format!(
                "GRANT ALL PRIVILEGES ON *.* TO '{}'@'{}' WITH GRANT OPTION",
                self.config.current_user.as_deref().unwrap_or("root"),
                self.config.current_host
            ))]],
        })
    }

    fn exec_show_tables(&self) -> QueryOutput {
        let db_name = self.config.database.as_deref().unwrap_or("default");
        let mut names: Vec<String> = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => tables.keys().cloned().collect(),
            Some(ActiveTxState::Persistent { overlay }) => {
                overlay.staged_entries.keys().cloned().collect()
            }
            _ => self.with_catalog(|cat| cat.table_names().map(str::to_owned).collect()),
        };
        names.sort();
        if let (Some(store), Some(user)) =
            (&self.account_store, self.config.current_user.as_deref())
        {
            let host = self.config.current_host.as_str();
            names.retain(|tbl| store.has_any_table_privilege(user, host, db_name, tbl));
        }
        let rows = names.into_iter().map(|n| vec![Value::Text(n)]).collect();
        QueryOutput::Rows {
            columns: vec![ColumnMeta::new(
                format!("Tables_in_{db_name}"),
                "",
                ColumnType::Varchar(64),
                true,
                false,
            )],
            rows,
        }
    }

    fn exec_kill_query(&self, connection_id: u32) -> Result<QueryOutput, SqlError> {
        let Some(ref registry) = self.cancel_registry else {
            return Err(SqlError::unknown_thread_id(connection_id));
        };
        let caller_is_admin = match (&self.account_store, self.config.current_user.as_deref()) {
            (Some(store), Some(user)) => {
                store.has_grant_option(user, &self.config.current_host, None, None)
            }
            _ => true,
        };
        registry.cancel_query(
            connection_id,
            self.config.current_user.as_deref(),
            caller_is_admin,
        )?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_show_create_table(&self, ident: &Ident<'_>) -> Result<QueryOutput, SqlError> {
        let name = ident.name.as_ref();
        let schema_opt: Option<TableSchema> = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                tables.get(name).map(|t| t.schema.clone())
            }
            Some(ActiveTxState::Persistent { overlay, .. }) => {
                overlay.staged_entries.get(name).map(|e| e.schema.clone())
            }
            _ => self.with_catalog(|cat| cat.get_schema(name).ok().cloned()),
        };
        let schema = schema_opt.ok_or_else(|| SqlError::unknown_table(name, Some(ident.span)))?;
        let ddl = schema.render_create_table_ddl();
        Ok(QueryOutput::Rows {
            columns: vec![
                ColumnMeta::new("Table", "", ColumnType::Varchar(64), true, false),
                ColumnMeta::new("Create Table", "", ColumnType::Varchar(1024), true, false),
            ],
            rows: vec![vec![Value::Text(schema.name), Value::Text(ddl)]],
        })
    }

    fn exec_query_stmt(
        &mut self,
        stmt: &SelectStmt<'_>,
        params: &[Value],
        is_explain: bool,
    ) -> Result<QueryOutput, SqlError> {
        // Stage 7: carry cancel_flag & deadline into EvalCtx.
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
        };
        let run = |qs: &mut QueryStore<'_>| -> Result<QueryOutput, SqlError> {
            if is_explain {
                execute_explain(qs, stmt, ctx, params)
            } else {
                execute_select(qs, stmt, ctx, params)
            }
        };

        // SharedCatalog path: non-locking consistent MVCC ReadView snapshot + TxWriteBuffer overlay!
        if let CatalogBackend::Shared(sc) = &self.catalog {
            let sc = sc.clone();
            if stmt.from.is_none() {
                // Table-less expression/sysvar query (`SELECT 1`, `SELECT @@version`): zero locks!
                let empty = BTreeMap::new();
                let mut qs = QueryStore::InMemory {
                    tables: &empty,
                    snapshot: None,
                };
                return run(&mut qs);
            }

            // If autocommit=0 and no active tx yet, start an implicit transaction on first read
            // (MySQL 8.4 parity for consistent reads under autocommit=0).
            if self.active_tx.is_none() && !self.autocommit && !is_explain {
                self.active_tx = Some(ActiveTx::concurrent(&sc));
            }

            if let Some(ActiveTx {
                state: ActiveTxState::Concurrent(tx),
            }) = self.active_tx.as_mut()
            {
                tx.ensure_schema_read(&sc);
                let stmt_rv: Option<ReadViewGuard> = if is_explain {
                    None
                } else if self.config.isolation_level == IsolationLevel::RepeatableRead {
                    if tx.read_view.is_none() {
                        tx.read_view = Some(sc.mvcc().register_snapshot());
                    }
                    None
                } else {
                    Some(sc.mvcc().register_snapshot())
                };
                let snap_seq = stmt_rv
                    .as_ref()
                    .or(tx.read_view.as_ref())
                    .map_or_else(|| sc.mvcc().visible_seq(), ReadViewGuard::snap_seq);
                let snap_ctx = SnapshotReadCtx {
                    mvcc: sc.mvcc(),
                    snap_seq,
                    write_buf: Some(&tx.write_buf),
                };

                let mut cat = sc.lock();
                return if let Some(store) = cat.persistent_store_mut() {
                    let mut qs = QueryStore::Persistent {
                        store,
                        overlay: None,
                        snapshot: Some(snap_ctx),
                    };
                    run(&mut qs)
                } else {
                    let tables = cat.in_memory_tables().expect("in-memory catalog");
                    let mut qs = QueryStore::InMemory {
                        tables,
                        snapshot: Some(snap_ctx),
                    };
                    run(&mut qs)
                };
            }

            // Autocommit SELECT / EXPLAIN on SharedCatalog: statement-scoped SchemaLock::read + ReadView!
            let _schema_guard = sc.schema_lock().read();
            let stmt_rv = sc.mvcc().register_snapshot();
            let snap_ctx = SnapshotReadCtx {
                mvcc: sc.mvcc(),
                snap_seq: stmt_rv.snap_seq(),
                write_buf: None,
            };
            let mut cat = sc.lock();
            return if let Some(store) = cat.persistent_store_mut() {
                let mut qs = QueryStore::Persistent {
                    store,
                    overlay: None,
                    snapshot: Some(snap_ctx),
                };
                run(&mut qs)
            } else {
                let tables = cat.in_memory_tables().expect("in-memory catalog");
                let mut qs = QueryStore::InMemory {
                    tables,
                    snapshot: Some(snap_ctx),
                };
                run(&mut qs)
            };
        }

        // Owned single-session catalog path (Stage 1-5 single-owner CLI / FaultDisk tests).
        match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                let mut qs = QueryStore::InMemory {
                    tables,
                    snapshot: None,
                };
                run(&mut qs)
            }
            Some(ActiveTxState::Persistent { overlay }) => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!();
                };
                let store = cat.persistent_store_mut().expect("persistent catalog");
                let mut qs = QueryStore::Persistent {
                    store,
                    overlay: Some(overlay),
                    snapshot: None,
                };
                run(&mut qs)
            }
            _ => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!();
                };
                if let Some(store) = cat.persistent_store_mut() {
                    let mut qs = QueryStore::Persistent {
                        store,
                        overlay: None,
                        snapshot: None,
                    };
                    run(&mut qs)
                } else {
                    let tables = cat.in_memory_tables().expect("in-memory catalog");
                    let mut qs = QueryStore::InMemory {
                        tables,
                        snapshot: None,
                    };
                    run(&mut qs)
                }
            }
        }
    }

    fn exec_create_table_stmt(
        &mut self,
        stmt: &CreateTableStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let schema = validate_create_table_schema(stmt)?;

        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                if cat.has_table(&schema.name) {
                    return Err(SqlError::duplicate_table(
                        &schema.name,
                        Some(stmt.table.span),
                    ));
                }
                cat.create_table(schema)?;
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let maybe_ticket = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        if overlay.staged_entries.contains_key(&schema.name) {
                            return Err(SqlError::duplicate_table(
                                &schema.name,
                                Some(stmt.table.span),
                            ));
                        }
                        store
                            .create_table_in_tx(&mut overlay, schema)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        if cat.has_table(&schema.name) {
                            return Err(SqlError::duplicate_table(
                                &schema.name,
                                Some(stmt.table.span),
                            ));
                        }
                        cat.create_table(schema)?;
                        None
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
        }
    }

    fn exec_create_index_stmt(
        &mut self,
        stmt: &CreateIndexStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        // Implicitly commit active tx first (MySQL DDL boundary).
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let index = validate_and_check_create_index_persistent(store, &overlay, stmt)?;
                    store
                        .create_index_in_tx(&mut overlay, stmt.table.name.as_ref(), index)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                    exec_create_index_in_memory(tables, stmt)?;
                }
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let maybe_ticket = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let index =
                            validate_and_check_create_index_persistent(store, &overlay, stmt)?;
                        store
                            .create_index_in_tx(&mut overlay, stmt.table.name.as_ref(), index)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                        exec_create_index_in_memory(tables, stmt)?;
                        None
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
        }
    }

    fn exec_drop_index_stmt(&mut self, stmt: &DropIndexStmt<'_>) -> Result<QueryOutput, SqlError> {
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let idx_pos = validate_drop_index_pos(
                        overlay
                            .staged_entries
                            .get(stmt.table.name.as_ref())
                            .map(|e| &e.schema),
                        stmt,
                    )?;
                    store
                        .drop_index_in_tx(&mut overlay, stmt.table.name.as_ref(), idx_pos)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                    let idx_pos = validate_drop_index_pos(
                        tables.get(stmt.table.name.as_ref()).map(|t| &t.schema),
                        stmt,
                    )?;
                    tables
                        .get_mut(stmt.table.name.as_ref())
                        .expect("validated table")
                        .drop_index(idx_pos);
                }
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let maybe_ticket = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let idx_pos = validate_drop_index_pos(
                            overlay
                                .staged_entries
                                .get(stmt.table.name.as_ref())
                                .map(|e| &e.schema),
                            stmt,
                        )?;
                        store
                            .drop_index_in_tx(&mut overlay, stmt.table.name.as_ref(), idx_pos)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                        let idx_pos = validate_drop_index_pos(
                            tables.get(stmt.table.name.as_ref()).map(|t| &t.schema),
                            stmt,
                        )?;
                        tables
                            .get_mut(stmt.table.name.as_ref())
                            .expect("validated table")
                            .drop_index(idx_pos);
                        None
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
        }
    }

    fn exec_insert_stmt(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let strict_mode = self.config.strict_mode;

        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            return self.exec_shared_dml(|tx, sc, ctx| {
                exec_insert_concurrent(tx, sc, ctx, strict_mode, stmt, params)
            });
        }

        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml_owned(
                |tables, ctx| exec_insert_in_memory(tables, ctx, strict_mode, stmt, params),
                |store, overlay, ctx| {
                    exec_insert_persistent(store, overlay, ctx, strict_mode, stmt, params)
                },
            );
        }

        self.exec_tx_dml_owned(
            |tables, ctx| exec_insert_in_memory(tables, ctx, strict_mode, stmt, params),
            |store, overlay, ctx| {
                exec_insert_persistent(store, overlay, ctx, strict_mode, stmt, params)
            },
        )
    }

    fn exec_update_stmt(
        &mut self,
        stmt: &UpdateStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            return self
                .exec_shared_dml(|tx, sc, ctx| exec_update_concurrent(tx, sc, ctx, stmt, params));
        }

        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml_owned(
                |tables, ctx| exec_update_in_memory(tables, ctx, stmt, params),
                |store, overlay, ctx| exec_update_persistent(store, overlay, ctx, stmt, params),
            );
        }

        self.exec_tx_dml_owned(
            |tables, ctx| exec_update_in_memory(tables, ctx, stmt, params),
            |store, overlay, ctx| exec_update_persistent(store, overlay, ctx, stmt, params),
        )
    }

    fn exec_delete_stmt(
        &mut self,
        stmt: &DeleteStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            return self
                .exec_shared_dml(|tx, sc, ctx| exec_delete_concurrent(tx, sc, ctx, stmt, params));
        }

        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml_owned(
                |tables, ctx| exec_delete_in_memory(tables, ctx, stmt, params),
                |store, overlay, ctx| exec_delete_persistent(store, overlay, ctx, stmt, params),
            );
        }

        self.exec_tx_dml_owned(
            |tables, ctx| exec_delete_in_memory(tables, ctx, stmt, params),
            |store, overlay, ctx| exec_delete_persistent(store, overlay, ctx, stmt, params),
        )
    }

    fn exec_shared_dml<F>(&mut self, f: F) -> Result<QueryOutput, SqlError>
    where
        F: FnOnce(&mut ConcurrentTx, &SharedCatalog, EvalCtx<'_>) -> Result<QueryOutput, SqlError>,
    {
        let CatalogBackend::Shared(sc_ref) = &self.catalog else {
            unreachable!("exec_shared_dml requires SharedCatalog");
        };
        let sc = sc_ref.clone();
        // Stage 7:
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
        };

        // Single-statement autocommit transaction on SharedCatalog: lock rows -> buffer -> commit + ELR!
        if self.active_tx.is_none() && self.autocommit {
            let mut tx = ConcurrentTx::new(&sc);
            tx.ensure_schema_read(&sc);
            tx.mark_writer();
            tx.write_buf.begin_statement();
            let output = match f(&mut tx, &sc, ctx) {
                Ok(out) => {
                    tx.write_buf.commit_statement();
                    out
                }
                Err(err) => {
                    drop(tx);
                    return Err(err);
                }
            };
            commit_concurrent_tx(tx, &sc)?;
            return Ok(output);
        }

        // Explicit transaction (`BEGIN`) or `autocommit = 0`.
        if self.active_tx.is_none() {
            self.active_tx = Some(ActiveTx::concurrent(&sc));
        }

        let res = {
            let Some(ActiveTx {
                state: ActiveTxState::Concurrent(tx),
            }) = self.active_tx.as_mut()
            else {
                unreachable!("SharedCatalog active_tx is always Concurrent");
            };
            tx.ensure_schema_read(&sc);
            tx.mark_writer();
            tx.write_buf.begin_statement();
            match f(tx, &sc, ctx) {
                Ok(out) => {
                    tx.write_buf.commit_statement();
                    Ok(out)
                }
                Err(err) => {
                    if err.category != ErrorCategory::Deadlock {
                        tx.write_buf.rollback_statement(tx.tx_id, sc.lock_mgr());
                    }
                    Err(err)
                }
            }
        };

        // MySQL InnoDB parity: Deadlock (1213/40001) rolls back the ENTIRE transaction!
        if let Err(ref err) = res
            && err.category == ErrorCategory::Deadlock
        {
            self.active_tx = None;
        }
        res
    }

    fn exec_autocommit_dml_owned<FMem, FPers>(
        &mut self,
        f_mem: FMem,
        f_pers: FPers,
    ) -> Result<QueryOutput, SqlError>
    where
        FMem: FnOnce(&mut BTreeMap<String, Table>, EvalCtx<'_>) -> Result<QueryOutput, SqlError>,
        FPers: FnOnce(
            &mut PersistentStore,
            &mut TxOverlay,
            EvalCtx<'_>,
        ) -> Result<QueryOutput, SqlError>,
    {
        // Stage 7:
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
        };
        let CatalogBackend::Owned(cat) = &mut self.catalog else {
            unreachable!();
        };
        if let Some(store) = cat.persistent_store_mut() {
            let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
            let output = f_pers(store, &mut overlay, ctx)?;
            store
                .commit_overlay_owned(overlay)
                .map_err(SqlError::from)?;
            Ok(output)
        } else {
            let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
            f_mem(tables, ctx)
        }
    }

    fn exec_tx_dml_owned<FMem, FPers>(
        &mut self,
        f_mem: FMem,
        f_pers: FPers,
    ) -> Result<QueryOutput, SqlError>
    where
        FMem: FnOnce(&mut BTreeMap<String, Table>, EvalCtx<'_>) -> Result<QueryOutput, SqlError>,
        FPers: FnOnce(
            &mut PersistentStore,
            &mut TxOverlay,
            EvalCtx<'_>,
        ) -> Result<QueryOutput, SqlError>,
    {
        if self.active_tx.is_none() {
            self.active_tx = Some(ActiveTx::read_only());
        }
        self.ensure_tx_overlay()?;

        // Stage 7:
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
        };
        let res = match &mut self.active_tx.as_mut().expect("active tx").state {
            ActiveTxState::Persistent { overlay } => {
                overlay.begin_statement();
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!();
                };
                let store = cat.persistent_store_mut().expect("persistent catalog");
                match f_pers(store, overlay, ctx) {
                    Ok(out) => {
                        overlay.commit_statement();
                        Ok(out)
                    }
                    Err(err) => {
                        overlay.rollback_statement();
                        Err(err)
                    }
                }
            }
            ActiveTxState::InMemory { tables, has_writes } => {
                let backup = tables.clone();
                match f_mem(tables, ctx) {
                    Ok(out) => {
                        *has_writes = true;
                        Ok(out)
                    }
                    Err(err) => {
                        *tables = backup;
                        Err(err)
                    }
                }
            }
            ActiveTxState::ReadOnly | ActiveTxState::Concurrent(_) => {
                unreachable!("ensure_tx_overlay initialized owned state")
            }
        };

        if res.is_err() {
            let should_downgrade = match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::Persistent { overlay }) => overlay.is_clean(),
                Some(ActiveTxState::InMemory { has_writes, .. }) => !*has_writes,
                _ => false,
            };
            if should_downgrade {
                self.active_tx = Some(ActiveTx::read_only());
            }
        }
        res
    }
}

// ============================================================================
// DDL Validation Helpers (CREATE TABLE, CREATE INDEX, DROP INDEX)
// ============================================================================

fn allocate_auto_index_name(base: &str, existing: &[IndexDef]) -> String {
    if !existing
        .iter()
        .any(|idx| idx.name.eq_ignore_ascii_case(base))
    {
        return base.to_owned();
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base}_{n}");
        if !existing
            .iter()
            .any(|idx| idx.name.eq_ignore_ascii_case(&cand))
        {
            return cand;
        }
        n += 1;
    }
}

fn validate_create_table_schema(stmt: &CreateTableStmt<'_>) -> Result<TableSchema, SqlError> {
    let mut seen_cols: Vec<String> = Vec::with_capacity(stmt.columns.len());
    let mut columns: Vec<ColumnDef> = Vec::with_capacity(stmt.columns.len());
    let mut pk_index: Option<usize> = None;
    let mut inline_uniques: Vec<usize> = Vec::new();

    for (idx, col) in stmt.columns.iter().enumerate() {
        let name = col.name.name.as_ref();
        if seen_cols.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            return Err(SqlError::duplicate_column(name, Some(col.name.span)));
        }
        if col.primary_key {
            if pk_index.is_some() {
                return Err(SqlError::multiple_primary_keys(Some(col.name.span)));
            }
            pk_index = Some(idx);
        }
        if col.unique && !col.primary_key {
            inline_uniques.push(idx);
        }
        seen_cols.push(name.to_owned());
        columns.push(ColumnDef {
            name: name.to_owned(),
            col_type: col.col_type,
            not_null: col.not_null,
            primary_key: col.primary_key,
        });
    }

    if let Some(ref pk_ident) = stmt.table_pk {
        if pk_index.is_some() {
            return Err(SqlError::multiple_primary_keys(Some(pk_ident.span)));
        }
        let found = columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(pk_ident.name.as_ref()))
            .ok_or_else(|| {
                SqlError::unknown_column(pk_ident.name.as_ref(), "primary key", Some(pk_ident.span))
            })?;
        columns[found].primary_key = true;
        columns[found].not_null = true;
        pk_index = Some(found);
    }

    let mut indexes: Vec<IndexDef> = Vec::new();

    // Inline column `UNIQUE` constraints become unique secondary indexes.
    for col_idx in inline_uniques {
        let name = allocate_auto_index_name(&columns[col_idx].name, &indexes);
        indexes.push(IndexDef {
            name,
            columns: vec![col_idx],
            unique: true,
            root_page_id: 0,
        });
    }

    // Table-level `[UNIQUE] INDEX|KEY [<name>] (<cols...>)` definitions.
    for tidx in &stmt.table_indexes {
        let mut col_indices = Vec::with_capacity(tidx.columns.len());
        for c_ident in &tidx.columns {
            let pos = columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(c_ident.name.as_ref()))
                .ok_or_else(|| {
                    SqlError::unknown_column(c_ident.name.as_ref(), "key list", Some(c_ident.span))
                })?;
            if col_indices.contains(&pos) {
                return Err(SqlError::duplicate_column(
                    c_ident.name.as_ref(),
                    Some(c_ident.span),
                ));
            }
            col_indices.push(pos);
        }
        let idx_name = match &tidx.name {
            Some(ident) => {
                if ident.name.eq_ignore_ascii_case("PRIMARY")
                    || indexes
                        .iter()
                        .any(|i| i.name.eq_ignore_ascii_case(ident.name.as_ref()))
                {
                    return Err(SqlError::duplicate_key_name(
                        ident.name.as_ref(),
                        Some(ident.span),
                    ));
                }
                ident.name.as_ref().to_owned()
            }
            None => allocate_auto_index_name(&columns[col_indices[0]].name, &indexes),
        };
        indexes.push(IndexDef {
            name: idx_name,
            columns: col_indices,
            unique: tidx.unique,
            root_page_id: 0,
        });
    }

    Ok(TableSchema {
        name: stmt.table.name.as_ref().to_owned(),
        columns,
        pk_index,
        indexes,
    })
}

fn build_validated_index_def(
    schema: &TableSchema,
    stmt: &CreateIndexStmt<'_>,
) -> Result<IndexDef, SqlError> {
    let idx_name = stmt.name.name.as_ref();
    if idx_name.eq_ignore_ascii_case("PRIMARY") || schema.find_index(idx_name).is_some() {
        return Err(SqlError::duplicate_key_name(idx_name, Some(stmt.name.span)));
    }
    let mut cols = Vec::with_capacity(stmt.columns.len());
    for c_ident in &stmt.columns {
        let (pos, _) = schema.find_column(c_ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(c_ident.name.as_ref(), "key list", Some(c_ident.span))
        })?;
        if cols.contains(&pos) {
            return Err(SqlError::duplicate_column(
                c_ident.name.as_ref(),
                Some(c_ident.span),
            ));
        }
        cols.push(pos);
    }
    Ok(IndexDef {
        name: idx_name.to_owned(),
        columns: cols,
        unique: stmt.unique,
        root_page_id: 0,
    })
}

fn format_index_tuple_display(row: &[Value], cols: &[usize]) -> String {
    cols.iter()
        .map(|&c| row[c].to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn validate_unique_backfill_rows(
    schema: &TableSchema,
    index: &IndexDef,
    rows: &[Vec<Value>],
) -> Result<(), SqlError> {
    if !index.unique {
        return Ok(());
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(rows.len());
    for row in rows {
        let (prefix, has_null) =
            encode_index_prefix(row, &schema.columns, &index.columns).map_err(SqlError::from)?;
        // MySQL 8.4: multiple NULLs in any unique-index column are allowed!
        if !has_null && !seen.insert(prefix) {
            return Err(SqlError::duplicate_key(
                &schema.name,
                &index.name,
                &format_index_tuple_display(row, &index.columns),
            ));
        }
    }
    Ok(())
}

fn validate_and_check_create_index_persistent(
    store: &mut PersistentStore,
    overlay: &TxOverlay,
    stmt: &CreateIndexStmt<'_>,
) -> Result<IndexDef, SqlError> {
    let schema = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| e.schema.clone())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let index = build_validated_index_def(&schema, stmt)?;
    if index.unique {
        let existing: Vec<Vec<Value>> = store
            .scan_rows_in_tx(Some(overlay), &schema.name)
            .map_err(SqlError::from)?
            .into_iter()
            .map(|(_, r)| r)
            .collect();
        validate_unique_backfill_rows(&schema, &index, &existing)?;
    }
    Ok(index)
}

fn exec_create_index_in_memory(
    tables: &mut BTreeMap<String, Table>,
    stmt: &CreateIndexStmt<'_>,
) -> Result<(), SqlError> {
    let table = tables
        .get(stmt.table.name.as_ref())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let index = build_validated_index_def(&table.schema, stmt)?;
    if index.unique {
        let rows: Vec<Vec<Value>> = table.rows.values().cloned().collect();
        validate_unique_backfill_rows(&table.schema, &index, &rows)?;
    }
    let table_mut = tables
        .get_mut(stmt.table.name.as_ref())
        .expect("validated table exists");
    table_mut.add_index(index).map_err(SqlError::from)?;
    Ok(())
}

fn validate_drop_index_pos(
    schema: Option<&TableSchema>,
    stmt: &DropIndexStmt<'_>,
) -> Result<usize, SqlError> {
    let schema = schema
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let (pos, _) = schema
        .find_index(stmt.name.name.as_ref())
        .ok_or_else(|| SqlError::unknown_index(stmt.name.name.as_ref(), Some(stmt.name.span)))?;
    Ok(pos)
}

// ============================================================================
// DML Execution (INSERT / UPDATE / DELETE) with Atomic PK + UNIQUE Enforcement
// ============================================================================

fn resolve_insert_targets(
    schema: &TableSchema,
    stmt: &InsertStmt<'_>,
) -> Result<Vec<usize>, SqlError> {
    if stmt.columns.is_empty() {
        return Ok((0..schema.columns.len()).collect());
    }
    let mut target_indices = Vec::with_capacity(stmt.columns.len());
    let mut col_present = vec![false; schema.columns.len()];
    for ident in &stmt.columns {
        let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
        })?;
        if col_present[idx] {
            return Err(SqlError::duplicate_insert_column(
                ident.name.as_ref(),
                Some(ident.span),
            ));
        }
        col_present[idx] = true;
        target_indices.push(idx);
    }

    for (idx, col) in schema.columns.iter().enumerate() {
        if col.not_null && !col_present[idx] {
            return Err(SqlError::missing_required_field(&col.name));
        }
    }
    Ok(target_indices)
}

type StagedInsertRow = (Option<Vec<u8>>, Vec<Value>);

fn stage_and_validate_insert_rows(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<Vec<StagedInsertRow>, SqlError> {
    let target_indices = resolve_insert_targets(schema, stmt)?;
    let mut staged_rows: Vec<StagedInsertRow> = Vec::with_capacity(stmt.rows.len());
    let mut batch_pks: HashSet<Vec<u8>> = HashSet::new();
    let mut batch_uniques: Vec<HashSet<Vec<u8>>> =
        schema.indexes.iter().map(|_| HashSet::new()).collect();

    for (row_offset, exprs) in stmt.rows.iter().enumerate() {
        let row_num = row_offset + 1;
        if exprs.len() != target_indices.len() {
            return Err(SqlError::column_count_mismatch(row_num));
        }

        let mut row = vec![Value::Null; schema.columns.len()];
        for (&col_idx, expr) in target_indices.iter().zip(exprs.iter()) {
            let eval_val = eval_single_table_expr(expr, None, None, ctx, params, "field list")?;
            row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], row_num, strict_mode)?;
        }

        let maybe_pk = encode_raw_pk(schema, &row).map_err(SqlError::from)?;
        if let (Some(pk_col), Some(pk_bytes)) = (schema.pk_index, maybe_pk.as_ref())
            && stmt.rows.len() > 1
            && !batch_pks.insert(pk_bytes.clone())
        {
            return Err(SqlError::duplicate_primary_key(
                &schema.name,
                &row[pk_col].to_string(),
            ));
        }

        // Validate secondary key sizes and intra-batch unique constraints BEFORE mutating anything!
        let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
        for (i, idx) in schema.indexes.iter().enumerate() {
            let (_, prefix, has_null) =
                build_secondary_index_key(layout_mode, schema, &idx.columns, &row, dummy_rid)
                    .map_err(SqlError::from)?;
            if idx.unique && !has_null && stmt.rows.len() > 1 && !batch_uniques[i].insert(prefix) {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(&row, &idx.columns),
                ));
            }
        }

        staged_rows.push((maybe_pk, row));
    }

    Ok(staged_rows)
}

fn exec_insert_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (schema, layout_mode) = {
        let table = tables.get(stmt.table.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
        })?;
        (table.schema.clone(), table.layout_mode)
    };

    let staged =
        stage_and_validate_insert_rows(&schema, layout_mode, ctx, strict_mode, stmt, params)?;

    // Check existing PK and UNIQUE indexes before mutating!
    {
        let table = tables
            .get(stmt.table.name.as_ref())
            .expect("validated table");
        for (maybe_pk, row) in &staged {
            if let (Some(pk_col), Some(pk_bytes)) = (schema.pk_index, maybe_pk.as_ref())
                && table.contains_pk(pk_bytes)
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &row[pk_col].to_string(),
                ));
            }
            for (i, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let (prefix, has_null) = encode_index_prefix(row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
                if !has_null && table.unique_prefix_locator(i, &prefix).is_some() {
                    return Err(SqlError::duplicate_key(
                        &schema.name,
                        &idx.name,
                        &format_index_tuple_display(row, &idx.columns),
                    ));
                }
            }
        }
    }

    let inserted = staged.len() as u64;
    let table_mut = tables
        .get_mut(stmt.table.name.as_ref())
        .expect("validated table");
    for (_, row) in staged {
        table_mut.insert_row(row).map_err(SqlError::from)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows: inserted,
        changed_rows: inserted,
        affected_rows: inserted,
    })
}

fn exec_insert_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (schema, layout_mode) = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| (e.schema.clone(), e.layout_mode))
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;

    let staged =
        stage_and_validate_insert_rows(&schema, layout_mode, ctx, strict_mode, stmt, params)?;

    // Check existing PK and UNIQUE secondary indexes BEFORE mutating any B+ tree!
    for (maybe_pk, row) in &staged {
        if let (Some(pk_col), Some(pk_bytes)) = (schema.pk_index, maybe_pk.as_ref())
            && store
                .contains_key_in_tx(Some(&*overlay), &schema.name, pk_bytes)
                .map_err(SqlError::from)?
        {
            return Err(SqlError::duplicate_primary_key(
                &schema.name,
                &row[pk_col].to_string(),
            ));
        }
        for (i, idx) in schema.indexes.iter().enumerate() {
            if !idx.unique {
                continue;
            }
            let (prefix, has_null) =
                encode_index_prefix(row, &schema.columns, &idx.columns).map_err(SqlError::from)?;
            if !has_null
                && store
                    .unique_prefix_locator_in_tx(Some(&*overlay), &schema.name, i, &prefix)
                    .map_err(SqlError::from)?
                    .is_some()
            {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(row, &idx.columns),
                ));
            }
        }
    }

    let inserted = staged.len() as u64;
    store
        .insert_rows_in_tx(overlay, &schema.name, staged)
        .map_err(SqlError::from)?;

    Ok(QueryOutput::Exec {
        matched_rows: inserted,
        changed_rows: inserted,
        affected_rows: inserted,
    })
}

fn collect_dml_matches_in_memory(
    table: &Table,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<KeyedRow>, SqlError> {
    if let Some(w) = where_clause {
        validate_single_table_expr(w, Some(&table.schema), ctx, params, "where clause")?;
        if let Some(opt_pk) = try_extract_dml_point_pk(w, &table.schema, ctx, params)? {
            return Ok(opt_pk
                .and_then(|pk| table.get_keyed_by_pk(&pk))
                .into_iter()
                .collect());
        }
    }
    let all = table.scan_all_keyed();
    let Some(w) = where_clause else {
        return Ok(all);
    };
    let mut matched = Vec::new();
    for (k, row) in all {
        if eval_single_table_where(w, &table.schema, &row, ctx, params)? {
            matched.push((k, row));
        }
    }
    Ok(matched)
}

fn collect_dml_matches_persistent(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    schema: &TableSchema,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<KeyedRow>, SqlError> {
    if let Some(w) = where_clause {
        validate_single_table_expr(w, Some(schema), ctx, params, "where clause")?;
        if let Some(opt_pk) = try_extract_dml_point_pk(w, schema, ctx, params)? {
            let mut out = Vec::new();
            if let Some(raw_pk) = opt_pk
                && let Some(kr) = store
                    .get_keyed_row_by_pk_in_tx(overlay, &schema.name, &raw_pk)
                    .map_err(SqlError::from)?
            {
                out.push(kr);
            }
            return Ok(out);
        }
    }
    let all = store
        .scan_rows_in_tx(overlay, &schema.name)
        .map_err(SqlError::from)?;
    let Some(w) = where_clause else {
        return Ok(all);
    };
    let mut matched = Vec::new();
    for (k, row) in all {
        if eval_single_table_where(w, schema, &row, ctx, params)? {
            matched.push((k, row));
        }
    }
    Ok(matched)
}

struct PreparedUpdate {
    old_primary_key: Vec<u8>,
    old_locator: Vec<u8>,
    old_raw_pk: Option<Vec<u8>>,
    new_raw_pk: Option<Vec<u8>>,
    old_row: Vec<Value>,
    new_row: Vec<Value>,
    changed: bool,
}

fn prepare_updates(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    stmt: &UpdateStmt<'_>,
    matched: Vec<KeyedRow>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(Vec<PreparedUpdate>, bool), SqlError> {
    let mut target_cols = Vec::with_capacity(stmt.assignments.len());
    for assign in &stmt.assignments {
        let (idx, _) = schema
            .find_column(assign.column.name.as_ref())
            .ok_or_else(|| {
                SqlError::unknown_column(
                    assign.column.name.as_ref(),
                    "field list",
                    Some(assign.column.span),
                )
            })?;
        validate_single_table_expr(&assign.value, Some(schema), ctx, params, "field list")?;
        target_cols.push(idx);
    }

    let strict_mode = ctx.config.strict_mode;
    let mut prepared = Vec::with_capacity(matched.len());
    let mut pk_changed_any = false;

    for (i, (old_primary_key, old_row)) in matched.into_iter().enumerate() {
        let mut new_row = old_row.clone();
        for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
            let eval_val = eval_single_table_expr(
                &assign.value,
                Some(schema),
                Some(old_row.as_slice()),
                ctx,
                params,
                "field list",
            )?;
            new_row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], i + 1, strict_mode)?;
        }

        let old_raw_pk = encode_raw_pk(schema, &old_row).map_err(SqlError::from)?;
        let new_raw_pk = encode_raw_pk(schema, &new_row).map_err(SqlError::from)?;
        if old_raw_pk != new_raw_pk {
            pk_changed_any = true;
        }
        let row_id = if layout_mode == TableLayoutMode::RowId {
            Some(decode_u64_key(&old_primary_key).map_err(SqlError::from)?)
        } else {
            None
        };
        let old_locator =
            encode_row_locator(layout_mode, schema, &old_row, row_id).map_err(SqlError::from)?;

        // Check secondary index key lengths up front before any mutation.
        for idx in &schema.indexes {
            let _ = build_secondary_index_key(layout_mode, schema, &idx.columns, &new_row, row_id)
                .map_err(SqlError::from)?;
        }

        let changed = new_row != old_row;
        prepared.push(PreparedUpdate {
            old_primary_key,
            old_locator,
            old_raw_pk,
            new_raw_pk,
            old_row,
            new_row,
            changed,
        });
    }

    Ok((prepared, pk_changed_any))
}

fn validate_update_constraints<FPk, FUniq>(
    schema: &TableSchema,
    prepared: &[PreparedUpdate],
    pk_changed_any: bool,
    mut pk_exists: FPk,
    mut unique_locator: FUniq,
) -> Result<(), SqlError>
where
    FPk: FnMut(&[u8]) -> Result<bool, SqlError>,
    FUniq: FnMut(usize, &[u8]) -> Result<Option<Vec<u8>>, SqlError>,
{
    if pk_changed_any {
        let pk_col = schema.pk_index.expect("pk_changed_any implies pk_index");
        let removed_pks: HashSet<&[u8]> = prepared
            .iter()
            .filter_map(|u| u.old_raw_pk.as_deref())
            .collect();
        let mut new_pk_set: HashSet<&[u8]> = HashSet::with_capacity(prepared.len());
        for u in prepared {
            let new_pk = u.new_raw_pk.as_deref().expect("pk present");
            if !new_pk_set.insert(new_pk) || (!removed_pks.contains(new_pk) && pk_exists(new_pk)?) {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &u.new_row[pk_col].to_string(),
                ));
            }
        }
    }

    let removed_locators: HashSet<&[u8]> =
        prepared.iter().map(|u| u.old_locator.as_slice()).collect();

    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
        if !idx.unique {
            continue;
        }
        let mut batch_seen: HashSet<Vec<u8>> = HashSet::with_capacity(prepared.len());
        for u in prepared {
            let (new_prefix, has_null) =
                encode_index_prefix(&u.new_row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
            if has_null {
                continue;
            }
            if !batch_seen.insert(new_prefix.clone()) {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(&u.new_row, &idx.columns),
                ));
            }
            if let Some(existing_loc) = unique_locator(idx_pos, &new_prefix)?
                && !removed_locators.contains(existing_loc.as_slice())
            {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(&u.new_row, &idx.columns),
                ));
            }
        }
    }

    Ok(())
}

fn exec_update_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (schema, layout_mode, matched) = {
        let table = tables.get(stmt.table.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
        })?;
        // Validate assignment targets even if 0 rows match.
        for assign in &stmt.assignments {
            if table
                .schema
                .find_column(assign.column.name.as_ref())
                .is_none()
            {
                return Err(SqlError::unknown_column(
                    assign.column.name.as_ref(),
                    "field list",
                    Some(assign.column.span),
                ));
            }
            validate_single_table_expr(
                &assign.value,
                Some(&table.schema),
                ctx,
                params,
                "field list",
            )?;
        }
        let m = collect_dml_matches_in_memory(table, stmt.where_clause.as_ref(), ctx, params)?;
        (table.schema.clone(), table.layout_mode, m)
    };

    let (prepared, pk_changed_any) =
        prepare_updates(&schema, layout_mode, stmt, matched, ctx, params)?;

    {
        let table = tables
            .get(stmt.table.name.as_ref())
            .expect("validated table");
        validate_update_constraints(
            &schema,
            &prepared,
            pk_changed_any,
            |pk| Ok(table.contains_pk(pk)),
            |idx_pos, prefix| Ok(table.unique_prefix_locator(idx_pos, prefix)),
        )?;
    }

    let matched_rows = prepared.len() as u64;
    let changed_rows = prepared.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    if changed_rows > 0 {
        let ops: Vec<crate::catalog::TableUpdateOp> = prepared
            .into_iter()
            .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
            .collect();
        tables
            .get_mut(stmt.table.name.as_ref())
            .expect("validated table")
            .apply_updates(ops)
            .map_err(SqlError::from)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows,
        changed_rows,
        affected_rows,
    })
}

fn exec_update_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (schema, layout_mode) = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| (e.schema.clone(), e.layout_mode))
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;

    for assign in &stmt.assignments {
        if schema.find_column(assign.column.name.as_ref()).is_none() {
            return Err(SqlError::unknown_column(
                assign.column.name.as_ref(),
                "field list",
                Some(assign.column.span),
            ));
        }
        validate_single_table_expr(&assign.value, Some(&schema), ctx, params, "field list")?;
    }

    let matched = collect_dml_matches_persistent(
        store,
        Some(&*overlay),
        &schema,
        stmt.where_clause.as_ref(),
        ctx,
        params,
    )?;

    let (prepared, pk_changed_any) =
        prepare_updates(&schema, layout_mode, stmt, matched, ctx, params)?;

    // Pre-validate PK & UNIQUE constraints before mutating any tree!
    if pk_changed_any {
        let pk_col = schema.pk_index.expect("pk_changed_any implies pk_index");
        let removed_pks: HashSet<&[u8]> = prepared
            .iter()
            .filter_map(|u| u.old_raw_pk.as_deref())
            .collect();
        let mut new_pk_set: HashSet<&[u8]> = HashSet::with_capacity(prepared.len());
        for u in &prepared {
            let new_pk = u.new_raw_pk.as_deref().expect("pk present");
            if !new_pk_set.insert(new_pk)
                || (!removed_pks.contains(new_pk)
                    && store
                        .contains_key_in_tx(Some(&*overlay), &schema.name, new_pk)
                        .map_err(SqlError::from)?)
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &u.new_row[pk_col].to_string(),
                ));
            }
        }
    }

    let removed_locators: HashSet<&[u8]> =
        prepared.iter().map(|u| u.old_locator.as_slice()).collect();
    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
        if !idx.unique {
            continue;
        }
        let mut batch_seen: HashSet<Vec<u8>> = HashSet::with_capacity(prepared.len());
        for u in &prepared {
            let (new_prefix, has_null) =
                encode_index_prefix(&u.new_row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
            if has_null {
                continue;
            }
            if !batch_seen.insert(new_prefix.clone()) {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(&u.new_row, &idx.columns),
                ));
            }
            if let Some(existing_loc) = store
                .unique_prefix_locator_in_tx(Some(&*overlay), &schema.name, idx_pos, &new_prefix)
                .map_err(SqlError::from)?
                && !removed_locators.contains(existing_loc.as_slice())
            {
                return Err(SqlError::duplicate_key(
                    &schema.name,
                    &idx.name,
                    &format_index_tuple_display(&u.new_row, &idx.columns),
                ));
            }
        }
    }

    let matched_rows = prepared.len() as u64;
    let changed_rows = prepared.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    if changed_rows > 0 {
        let ops: Vec<RowUpdateOp> = prepared
            .into_iter()
            .map(|u| RowUpdateOp {
                old_primary_key: u.old_primary_key,
                old_row: u.old_row,
                new_row: u.new_row,
                changed: u.changed,
            })
            .collect();
        store
            .apply_row_updates_in_tx(overlay, &schema.name, ops)
            .map_err(SqlError::from)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows,
        changed_rows,
        affected_rows,
    })
}

fn exec_delete_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let matched = {
        let table = tables.get(stmt.table.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span))
        })?;
        collect_dml_matches_in_memory(table, stmt.where_clause.as_ref(), ctx, params)?
    };
    let count = matched.len() as u64;
    if count > 0 {
        tables
            .get_mut(stmt.table.name.as_ref())
            .expect("validated table")
            .delete_rows(&matched)
            .map_err(SqlError::from)?;
    }
    Ok(QueryOutput::Exec {
        matched_rows: count,
        changed_rows: count,
        affected_rows: count,
    })
}

fn exec_delete_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let schema = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| e.schema.clone())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;

    let matched = collect_dml_matches_persistent(
        store,
        Some(&*overlay),
        &schema,
        stmt.where_clause.as_ref(),
        ctx,
        params,
    )?;
    let count = matched.len() as u64;
    if count > 0 {
        store
            .delete_rows_in_tx(overlay, &schema.name, &matched)
            .map_err(SqlError::from)?;
    }
    Ok(QueryOutput::Exec {
        matched_rows: count,
        changed_rows: count,
        affected_rows: count,
    })
}

// ============================================================================
// Stage 6 Concurrent Execution (Per-Row Locking, Logical Write Buffer, ELR Commit)
// ============================================================================

fn commit_concurrent_tx(mut tx: ConcurrentTx, sc: &SharedCatalog) -> Result<(), SqlError> {
    if tx.write_buf.is_empty() {
        tx.lock_token.release_now();
        tx.release_writer_slot();
        drop(tx);
        return Ok(());
    }

    let maybe_ticket = {
        let _cp_read = sc.checkpoint_gate().read();
        let mut cat = sc.lock();
        if let Some(store) = cat.persistent_store_mut() {
            sc.mvcc()
                .check_undo_budget(tx.write_buf.approx_bytes)
                .map_err(SqlError::from)?;
            if let Some(expected_epoch) = tx.base_staged_epoch
                && store.staged_epoch() != expected_epoch
            {
                return Err(SqlError::from(StorageError::DiskFull(
                    "transaction aborted because an earlier staged WAL batch failed".to_owned(),
                )));
            }
            let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
            let before_images = store
                .apply_logical_write_buffer_in_tx(&mut overlay, &tx.write_buf)
                .map_err(SqlError::from)?;
            let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
            if let Some(ref t) = ticket {
                sc.mvcc().stage_commit(t.commit_lsn, before_images);
            }
            ticket
        } else {
            sc.mvcc()
                .check_undo_budget(tx.write_buf.approx_bytes)
                .map_err(SqlError::from)?;
            let before_images = cat
                .apply_logical_write_buffer_in_memory(&tx.write_buf)
                .map_err(SqlError::from)?;
            if !before_images.is_empty() {
                sc.mvcc().commit_immediate(before_images);
            }
            None
        }
    }; // L2 and L1.5 released!

    // Early Lock Release (ELR): release per-row locks right after FIFO WAL enqueue and BEFORE
    // blocking on `wal.sync_data()`!
    tx.lock_token.release_now();
    tx.release_writer_slot();

    let needs_cp = if let Some(ticket) = maybe_ticket {
        sc.commit_staged_ticket_no_checkpoint(ticket)
            .map_err(SqlError::from)?
    } else {
        false
    };

    // Unregister ReadView (reclaiming undo) and drop SchemaLock::read BEFORE auto-checkpoint.
    drop(tx);
    if needs_cp {
        sc.try_checkpoint().map_err(SqlError::from)?;
    }
    Ok(())
}

fn acquire_tx_lock(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    key: LockKey,
    timeout: Duration,
) -> Result<(), SqlError> {
    let newly_acquired = sc.lock_mgr().acquire(tx.tx_id, key.clone(), timeout)?;
    if newly_acquired {
        tx.write_buf.record_stmt_lock(key);
    }
    Ok(())
}

fn get_latest_row_by_canonical_key(
    cat: &mut Catalog,
    schema: &TableSchema,
    ck: &[u8],
) -> Result<Option<Vec<Value>>, SqlError> {
    if is_synthetic_heap_key(ck) {
        return Ok(None);
    }
    if schema.pk_index.is_some() {
        if let Some(store) = cat.persistent_store_mut() {
            Ok(store
                .get_latest_keyed_row_by_pk(&schema.name, ck)
                .map_err(SqlError::from)?
                .map(|(_, row)| row))
        } else {
            Ok(cat
                .in_memory_tables()
                .expect("in-memory catalog")
                .get(&schema.name)
                .and_then(|t| t.get_by_pk(ck))
                .cloned())
        }
    } else if let Some(store) = cat.persistent_store_mut() {
        store
            .get_latest_row_by_primary_key(&schema.name, ck)
            .map_err(SqlError::from)
    } else {
        Ok(cat
            .in_memory_tables()
            .expect("in-memory catalog")
            .get(&schema.name)
            .and_then(|t| t.rows.get(ck))
            .cloned())
    }
}

fn get_latest_row_overlaid(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    schema: &TableSchema,
    ck: &[u8],
) -> Result<Option<Vec<Value>>, SqlError> {
    if let Some(m) = tx.write_buf.get_mutation(table_id, ck) {
        return Ok(match m {
            RowMutation::Upsert { row, .. } => Some(row.clone()),
            RowMutation::Delete => None,
        });
    }
    get_latest_row_by_canonical_key(cat, schema, ck)
}

fn scan_latest_canonical_rows(
    cat: &mut Catalog,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    table_id: u32,
    write_buf: &TxWriteBuffer,
) -> Result<Vec<KeyedRow>, SqlError> {
    let raw = if let Some(store) = cat.persistent_store_mut() {
        store
            .scan_latest_rows(&schema.name)
            .map_err(SqlError::from)?
    } else {
        cat.in_memory_tables()
            .expect("in-memory catalog")
            .get(&schema.name)
            .ok_or_else(|| SqlError::unknown_table(&schema.name, None))?
            .scan_all_keyed()
    };
    let needs_pk_rekey = schema.pk_index.is_some() && layout_mode == TableLayoutMode::RowId;
    let mut map: BTreeMap<Vec<u8>, Vec<Value>> = BTreeMap::new();
    for (k, row) in raw {
        let ck = if needs_pk_rekey {
            encode_raw_pk(schema, &row)
                .map_err(SqlError::from)?
                .unwrap_or(k)
        } else {
            k
        };
        map.insert(ck, row);
    }
    if let Some(muts) = write_buf.table_mutations(table_id) {
        for (k, m) in muts {
            match m {
                RowMutation::Upsert { row, .. } => {
                    map.insert(k.clone(), row.clone());
                }
                RowMutation::Delete => {
                    map.remove(k);
                }
            }
        }
    }
    Ok(map.into_iter().collect())
}

fn pk_exists_in_concurrent_tx(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    schema: &TableSchema,
    raw_pk: &[u8],
    excluded_cks: &HashSet<&[u8]>,
) -> Result<bool, SqlError> {
    if excluded_cks.contains(raw_pk) {
        return Ok(false);
    }
    if let Some(m) = tx.write_buf.get_mutation(table_id, raw_pk) {
        return Ok(matches!(m, RowMutation::Upsert { .. }));
    }
    if let Some(store) = cat.persistent_store_mut() {
        store
            .latest_contains_key(&schema.name, raw_pk)
            .map_err(SqlError::from)
    } else {
        Ok(cat
            .in_memory_tables()
            .expect("in-memory catalog")
            .get(&schema.name)
            .is_some_and(|t| t.contains_pk(raw_pk)))
    }
}

fn unique_key_exists_in_concurrent_tx(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    schema: &TableSchema,
    idx_pos: usize,
    prefix: &[u8],
    excluded_cks: &HashSet<&[u8]>,
) -> Result<bool, SqlError> {
    let idx = &schema.indexes[idx_pos];
    if let Some(muts) = tx.write_buf.table_mutations(table_id) {
        for (buf_ck, m) in muts {
            if excluded_cks.contains(buf_ck.as_slice()) {
                continue;
            }
            if let RowMutation::Upsert { row: buf_row, .. } = m {
                let (buf_prefix, buf_null) =
                    encode_index_prefix(buf_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !buf_null && buf_prefix == prefix {
                    return Ok(true);
                }
            }
        }
    }

    let owner_ck = if let Some(store) = cat.persistent_store_mut() {
        store
            .latest_unique_prefix_canonical_key(&schema.name, idx_pos, prefix)
            .map_err(SqlError::from)?
    } else {
        cat.in_memory_tables()
            .expect("in-memory catalog")
            .get(&schema.name)
            .map(|t| t.unique_prefix_canonical_key(idx_pos, prefix))
            .transpose()
            .map_err(SqlError::from)?
            .flatten()
    };

    if let Some(ck) = owner_ck {
        if excluded_cks.contains(ck.as_slice()) {
            return Ok(false);
        }
        // If this tx deleted or updated `ck`, its current state was already checked in write_buf!
        if tx.write_buf.get_mutation(table_id, &ck).is_some() {
            return Ok(false);
        }
        return Ok(true);
    }
    Ok(false)
}

fn exec_insert_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (table_id, schema, layout_mode) =
        tx.get_or_load_table_meta(sc, stmt.table.name.as_ref(), Some(stmt.table.span))?;

    let staged =
        stage_and_validate_insert_rows(&schema, layout_mode, ctx, strict_mode, stmt, params)?;

    // Collect all primary-row & unique-key locks required by this INSERT batch (with L2 NOT held!).
    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    let mut lock_keys: Vec<LockKey> = Vec::with_capacity(staged.len());
    for (maybe_pk, row) in &staged {
        if let Some(raw_pk) = maybe_pk {
            lock_keys.push(LockKey::PrimaryRow {
                table_id,
                key: raw_pk.clone(),
            });
        }
        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
            if !idx.unique {
                continue;
            }
            let (prefix, has_null) =
                encode_index_prefix(row, &schema.columns, &idx.columns).map_err(SqlError::from)?;
            if !has_null {
                lock_keys.push(LockKey::UniqueKey {
                    table_id,
                    index_id: idx_pos as u32,
                    key: prefix,
                });
            }
        }
    }

    for lk in lock_keys {
        acquire_tx_lock(tx, sc, lk, lock_timeout)?;
    }

    // Brief L2 locking check for PK & UNIQUE conflicts against latest committed/staged + write_buf.
    {
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        let empty_excl: HashSet<&[u8]> = HashSet::new();
        for (maybe_pk, row) in &staged {
            if let (Some(pk_col), Some(pk_bytes)) = (schema.pk_index, maybe_pk.as_ref())
                && pk_exists_in_concurrent_tx(
                    &mut cat,
                    tx,
                    table_id,
                    &schema,
                    pk_bytes,
                    &empty_excl,
                )?
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &row[pk_col].to_string(),
                ));
            }
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let (prefix, has_null) = encode_index_prefix(row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
                if !has_null
                    && unique_key_exists_in_concurrent_tx(
                        &mut cat,
                        tx,
                        table_id,
                        &schema,
                        idx_pos,
                        &prefix,
                        &empty_excl,
                    )?
                {
                    return Err(SqlError::duplicate_key(
                        &schema.name,
                        &idx.name,
                        &format_index_tuple_display(row, &idx.columns),
                    ));
                }
            }
        }
    } // Release L2!

    let inserted = staged.len() as u64;
    for (maybe_pk, row) in staged {
        match maybe_pk {
            Some(raw_pk) => {
                tx.write_buf.record_upsert(table_id, raw_pk, row, false)?;
            }
            None => {
                tx.write_buf.record_synthetic_heap_insert(table_id, row)?;
            }
        }
    }

    Ok(QueryOutput::Exec {
        matched_rows: inserted,
        changed_rows: inserted,
        affected_rows: inserted,
    })
}

struct PreparedConcurrentUpdate {
    old_ck: Vec<u8>,
    new_ck: Vec<u8>,
    new_row: Vec<Value>,
    changed: bool,
    pk_changed: bool,
}

fn exec_update_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (table_id, schema, layout_mode) =
        tx.get_or_load_table_meta(sc, stmt.table.name.as_ref(), Some(stmt.table.span))?;

    // Validate SET columns & expressions and WHERE upfront (zero locks needed).
    let mut target_cols = Vec::with_capacity(stmt.assignments.len());
    for assign in &stmt.assignments {
        let (idx, _) = schema
            .find_column(assign.column.name.as_ref())
            .ok_or_else(|| {
                SqlError::unknown_column(
                    assign.column.name.as_ref(),
                    "field list",
                    Some(assign.column.span),
                )
            })?;
        validate_single_table_expr(&assign.value, Some(&schema), ctx, params, "field list")?;
        target_cols.push(idx);
    }
    if let Some(ref w) = stmt.where_clause {
        validate_single_table_expr(w, Some(&schema), ctx, params, "where clause")?;
    }

    // 1. Identify candidate canonical keys (O(1) point-PK fast path skips pre-scan completely!).
    let (candidates, is_point_pk): (Vec<Vec<u8>>, bool) = if let Some(ref w) = stmt.where_clause
        && let Some(opt_pk) = try_extract_dml_point_pk(w, &schema, ctx, params)?
    {
        match opt_pk {
            None => {
                return Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                });
            }
            Some(raw_pk) => (vec![raw_pk], true),
        }
    } else {
        let all = {
            let mut cat = sc.lock();
            scan_latest_canonical_rows(&mut cat, &schema, layout_mode, table_id, &tx.write_buf)?
        };
        let mut cands = Vec::new();
        for (ck, row) in all {
            let keep = match stmt.where_clause.as_ref() {
                Some(w) => eval_single_table_where(w, &schema, &row, ctx, params)?,
                None => true,
            };
            if keep {
                cands.push(ck);
            }
        }
        (cands, false)
    };

    // 2. Acquire per-row exclusive write locks in L1 (with L2 NOT held!).
    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    for ck in &candidates {
        if !is_synthetic_heap_key(ck) {
            acquire_tx_lock(
                tx,
                sc,
                LockKey::PrimaryRow {
                    table_id,
                    key: ck.clone(),
                },
                lock_timeout,
            )?;
        }
    }

    // 3. Brief L2 locking current re-read (seeing ELR staged writes -> 0 lost updates!).
    let matched: Vec<(Vec<u8>, Vec<Value>)> = {
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        let mut out = Vec::with_capacity(candidates.len());
        for ck in candidates {
            if let Some(latest_row) = get_latest_row_overlaid(&mut cat, tx, table_id, &schema, &ck)?
            {
                let still_matches = match stmt.where_clause.as_ref() {
                    Some(w) if !is_point_pk => {
                        eval_single_table_where(w, &schema, &latest_row, ctx, params)?
                    }
                    _ => true,
                };
                if still_matches {
                    out.push((ck, latest_row));
                }
            }
        }
        out
    }; // Release L2!

    // 4. Evaluate SET assignments & coerce values (zero locks held).
    let strict_mode = ctx.config.strict_mode;
    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
    let mut prepared: Vec<PreparedConcurrentUpdate> = Vec::with_capacity(matched.len());
    let mut pk_changed_any = false;
    let mut unique_changed_any = false;

    for (i, (old_ck, old_row)) in matched.into_iter().enumerate() {
        let mut new_row = old_row.clone();
        for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
            let eval_val = eval_single_table_expr(
                &assign.value,
                Some(&schema),
                Some(old_row.as_slice()),
                ctx,
                params,
                "field list",
            )?;
            new_row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], i + 1, strict_mode)?;
        }

        let new_ck = if schema.pk_index.is_some() {
            encode_raw_pk(&schema, &new_row)
                .map_err(SqlError::from)?
                .expect("table with PK encodes PK")
        } else {
            old_ck.clone()
        };
        let pk_changed = new_ck != old_ck;
        if pk_changed {
            pk_changed_any = true;
        }

        // Validate secondary key sizes up front and detect UNIQUE column changes.
        let changed = new_row != old_row;
        for idx in &schema.indexes {
            let (_, new_prefix, new_null) =
                build_secondary_index_key(layout_mode, &schema, &idx.columns, &new_row, dummy_rid)
                    .map_err(SqlError::from)?;
            if changed && idx.unique {
                let (old_prefix, old_null) =
                    encode_index_prefix(&old_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if new_null != old_null || new_prefix != old_prefix {
                    unique_changed_any = true;
                }
            }
        }

        prepared.push(PreparedConcurrentUpdate {
            old_ck,
            new_ck,
            new_row,
            changed,
            pk_changed,
        });
    }

    let matched_rows = prepared.len() as u64;
    let changed_rows = prepared.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    // 5. If PK or any UNIQUE column changed, lock new keys in L1 and validate under brief L2!
    if changed_rows > 0 && (pk_changed_any || unique_changed_any) {
        let mut extra_locks: Vec<LockKey> = Vec::new();
        for u in &prepared {
            if !u.changed {
                continue;
            }
            if u.pk_changed {
                extra_locks.push(LockKey::PrimaryRow {
                    table_id,
                    key: u.new_ck.clone(),
                });
            }
            if unique_changed_any {
                for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                    if !idx.unique {
                        continue;
                    }
                    let (new_prefix, new_null) =
                        encode_index_prefix(&u.new_row, &schema.columns, &idx.columns)
                            .map_err(SqlError::from)?;
                    if !new_null {
                        extra_locks.push(LockKey::UniqueKey {
                            table_id,
                            index_id: idx_pos as u32,
                            key: new_prefix,
                        });
                    }
                }
            }
        }
        for lk in extra_locks {
            acquire_tx_lock(tx, sc, lk, lock_timeout)?;
        }

        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        let removed_cks: HashSet<&[u8]> = prepared.iter().map(|u| u.old_ck.as_slice()).collect();

        if pk_changed_any {
            let pk_col = schema.pk_index.expect("pk_changed_any implies pk_index");
            let mut new_pk_set: HashSet<&[u8]> = HashSet::with_capacity(prepared.len());
            for u in &prepared {
                if !new_pk_set.insert(u.new_ck.as_slice())
                    || (!removed_cks.contains(u.new_ck.as_slice())
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            &schema,
                            &u.new_ck,
                            &removed_cks,
                        )?)
                {
                    return Err(SqlError::duplicate_primary_key(
                        &schema.name,
                        &u.new_row[pk_col].to_string(),
                    ));
                }
            }
        }

        if unique_changed_any {
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let mut batch_seen: HashSet<Vec<u8>> = HashSet::with_capacity(prepared.len());
                for u in &prepared {
                    let (new_prefix, has_null) =
                        encode_index_prefix(&u.new_row, &schema.columns, &idx.columns)
                            .map_err(SqlError::from)?;
                    if has_null {
                        continue;
                    }
                    if !batch_seen.insert(new_prefix.clone())
                        || unique_key_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            &schema,
                            idx_pos,
                            &new_prefix,
                            &removed_cks,
                        )?
                    {
                        return Err(SqlError::duplicate_key(
                            &schema.name,
                            &idx.name,
                            &format_index_tuple_display(&u.new_row, &idx.columns),
                        ));
                    }
                }
            }
        }
    }

    // 6. Buffer validated row changes into private `TxWriteBuffer`!
    if changed_rows > 0 {
        if pk_changed_any {
            let new_ck_set: HashSet<Vec<u8>> = prepared
                .iter()
                .filter(|u| u.changed)
                .map(|u| u.new_ck.clone())
                .collect();
            for u in &prepared {
                if u.changed && u.pk_changed && !new_ck_set.contains(&u.old_ck) {
                    tx.write_buf.record_delete(table_id, u.old_ck.clone())?;
                }
            }
        }
        for u in prepared {
            if u.changed {
                let is_synth = is_synthetic_heap_key(&u.new_ck);
                tx.write_buf
                    .record_upsert(table_id, u.new_ck, u.new_row, is_synth)?;
            }
        }
    }

    Ok(QueryOutput::Exec {
        matched_rows,
        changed_rows,
        affected_rows,
    })
}

fn exec_delete_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let (table_id, schema, layout_mode) =
        tx.get_or_load_table_meta(sc, stmt.table.name.as_ref(), Some(stmt.table.span))?;

    if let Some(ref w) = stmt.where_clause {
        validate_single_table_expr(w, Some(&schema), ctx, params, "where clause")?;
    }

    let (candidates, is_point_pk): (Vec<Vec<u8>>, bool) = if let Some(ref w) = stmt.where_clause
        && let Some(opt_pk) = try_extract_dml_point_pk(w, &schema, ctx, params)?
    {
        match opt_pk {
            None => {
                return Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                });
            }
            Some(raw_pk) => (vec![raw_pk], true),
        }
    } else {
        let all = {
            let mut cat = sc.lock();
            scan_latest_canonical_rows(&mut cat, &schema, layout_mode, table_id, &tx.write_buf)?
        };
        let mut cands = Vec::new();
        for (ck, row) in all {
            let keep = match stmt.where_clause.as_ref() {
                Some(w) => eval_single_table_where(w, &schema, &row, ctx, params)?,
                None => true,
            };
            if keep {
                cands.push(ck);
            }
        }
        (cands, false)
    };

    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    for ck in &candidates {
        if !is_synthetic_heap_key(ck) {
            acquire_tx_lock(
                tx,
                sc,
                LockKey::PrimaryRow {
                    table_id,
                    key: ck.clone(),
                },
                lock_timeout,
            )?;
        }
    }

    let to_delete: Vec<Vec<u8>> = {
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        let mut out = Vec::with_capacity(candidates.len());
        for ck in candidates {
            if let Some(latest_row) = get_latest_row_overlaid(&mut cat, tx, table_id, &schema, &ck)?
            {
                let still_matches = match stmt.where_clause.as_ref() {
                    Some(w) if !is_point_pk => {
                        eval_single_table_where(w, &schema, &latest_row, ctx, params)?
                    }
                    _ => true,
                };
                if still_matches {
                    out.push(ck);
                }
            }
        }
        out
    };

    let count = to_delete.len() as u64;
    for ck in to_delete {
        tx.write_buf.record_delete(table_id, ck)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows: count,
        changed_rows: count,
        affected_rows: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCategory;

    #[test]
    fn order_by_desc_and_non_projected_column() {
        let mut s = Session::new();
        s.execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(32) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();
        s.execute_one(
            "INSERT INTO stock (id, item, qty) VALUES (1, 'A', 10), (2, 'B', 30), (3, 'C', 20);",
        )
        .unwrap();

        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT item FROM stock ORDER BY qty DESC;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Text("B".into())],
                vec![Value::Text("C".into())],
                vec![Value::Text("A".into())],
            ]
        );
    }

    #[test]
    fn pk_update_collision_rolls_back_atomically() {
        let mut s = Session::new();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);")
            .unwrap();
        s.execute_one("INSERT INTO items (id, name) VALUES (1, 'One'), (2, 'Two');")
            .unwrap();

        let err = s
            .execute_one("UPDATE items SET id = 2 WHERE id = 1;")
            .unwrap_err();
        assert_eq!(err.category, ErrorCategory::Constraint);
        assert_eq!(err.errno, 1062);

        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT id, name FROM items ORDER BY id;")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::Text("One".into())],
                vec![Value::Int(2), Value::Text("Two".into())],
            ]
        );
    }

    #[test]
    fn varchar_pk_and_heap_tables_work() {
        let mut s = Session::new();
        s.execute_one("CREATE TABLE kv (k VARCHAR(16) PRIMARY KEY, v INT NOT NULL);")
            .unwrap();
        s.execute_one("INSERT INTO kv (k, v) VALUES ('alpha', 1), ('beta', 2);")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO kv (k, v) VALUES ('alpha', 9);")
                .unwrap_err()
                .errno,
            1062
        );
        s.execute_one("UPDATE kv SET v = v + 10 WHERE k = 'alpha';")
            .unwrap();
        let QueryOutput::Rows { rows, .. } = s
            .execute_one("SELECT v FROM kv WHERE k = 'alpha';")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Value::Int(11)]]);

        // Heap table (no primary key, nullable column allowed).
        s.execute_one("CREATE TABLE log (tag VARCHAR(16) NOT NULL, note VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO log (tag) VALUES ('init');")
            .unwrap();
        s.execute_one("UPDATE log SET note = 'ok' WHERE tag = 'init';")
            .unwrap();
        s.execute_one("DELETE FROM log WHERE tag = 'init';")
            .unwrap();
        let QueryOutput::Rows { rows, .. } = s.execute_one("SELECT tag, note FROM log;").unwrap()
        else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());
    }
}
